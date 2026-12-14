// src/wsstream.rs
//
// WebSocket byte-stream adapter for the WSS transport.
//
// The rest of the agent/server protocol machinery (DataMolder length-prefixed
// frames, session loop, pivoting) works on AsyncRead + AsyncWrite streams.
// This module adapts a tokio-tungstenite WebSocketStream to that shape so the
// WSS transport reuses every protocol layer above it unchanged:
//
// - each flush() of buffered bytes becomes one binary WebSocket message
// - incoming binary/text messages are flattened back into a byte stream
// - Close becomes EOF; Ping/Pong is handled by tungstenite
//
// Server-speaks-first opening (anti-probing posture, OverLord-style):
// immediately after the WebSocket upgrade the server sends one DataMolder
// frame carrying WSS_OPEN_MAGIC. The agent must wait for and validate that
// opening frame before it sends anything. A scanner that completes the TLS
// and WebSocket handshakes but does not know the magic learns nothing beyond
// a single fixed banner; the agent side drops the connection on any mismatch.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use futures::{Sink, Stream};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_tungstenite::tungstenite::{
    self, Message,
    protocol::WebSocketConfig,
    handshake::server::{Request, Response, ErrorResponse},
};
use tokio_tungstenite::WebSocketStream;

use crate::strcrypt_rt;
use strcrypt::aes_str;

/// REST-like upgrade path the agent requests and the server expects.
/// Requests for any other path are rejected during the upgrade, before the
/// opening frame is sent. Encrypted with aes_str! at each use site so the
/// plaintext path never lands in the agent binary.

/// Magic opening frame payload sent by the server right after the upgrade.
/// Encrypted with aes_str! at each use site for the same reason.

/// Milliseconds the agent waits for the server opening frame before giving up.
pub const WSS_OPEN_TIMEOUT_MS: u64 = 10_000;

/// Object-safe byte-stream trait so one WsByteStream type covers both the
/// client TLS stream and the server TLS stream.
pub trait IoStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T> IoStream for T where T: AsyncRead + AsyncWrite + Unpin + Send {}

/// WebSocket message size limits. One DataMolder frame is capped at
/// max_frame_bytes (10 MB); 64 MiB leaves ample headroom for wrapping.
fn ws_config() -> WebSocketConfig {
    let mut cfg = WebSocketConfig::default();
    cfg.max_message_size = Some(64 << 20);
    cfg.max_frame_size = Some(64 << 20);
    cfg
}

/// Byte stream over a WebSocket connection. See the module docs for the
/// framing contract.
pub struct WsByteStream {
    inner: WebSocketStream<Box<dyn IoStream>>,
    read_buf: Vec<u8>,
    read_pos: usize,
    eof: bool,
    write_buf: Vec<u8>,
}

impl WsByteStream {
    fn new(inner: WebSocketStream<Box<dyn IoStream>>) -> Self {
        Self {
            inner,
            read_buf: Vec::new(),
            read_pos: 0,
            eof: false,
            write_buf: Vec::new(),
        }
    }
}

impl AsyncRead for WsByteStream {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if this.read_pos < this.read_buf.len() {
                let n = std::cmp::min(buf.remaining(), this.read_buf.len() - this.read_pos);
                buf.put_slice(&this.read_buf[this.read_pos..this.read_pos + n]);
                this.read_pos += n;
                if this.read_pos >= this.read_buf.len() {
                    this.read_buf = Vec::new();
                    this.read_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if this.eof {
                return Poll::Ready(Ok(())); // empty read = EOF
            }
            match Pin::new(&mut this.inner).poll_next(cx) {
                Poll::Ready(Some(Ok(Message::Binary(b)))) => {
                    if b.is_empty() { continue; }
                    this.read_buf = b;
                    this.read_pos = 0;
                }
                Poll::Ready(Some(Ok(Message::Text(t)))) => {
                    if t.is_empty() { continue; }
                    this.read_buf = t.into_bytes();
                    this.read_pos = 0;
                }
                // Ping/Pong: tungstenite has already queued the Pong reply;
                // drive the sink so it actually goes out, then keep reading.
                Poll::Ready(Some(Ok(Message::Ping(_)))) | Poll::Ready(Some(Ok(Message::Pong(_)))) => {
                    match Pin::new(&mut this.inner).poll_flush(cx) {
                        Poll::Ready(_) => continue,
                        Poll::Pending => return Poll::Pending,
                    }
                }
                Poll::Ready(Some(Ok(Message::Close(_)))) => {
                    this.eof = true;
                    return Poll::Ready(Ok(()));
                }
                // Raw frame access is not enabled; ignore defensively.
                Poll::Ready(Some(Ok(Message::Frame(_)))) => continue,
                Poll::Ready(Some(Err(e))) => {
                    return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, e.to_string())));
                }
                Poll::Ready(None) => {
                    this.eof = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for WsByteStream {
    fn poll_write(self: Pin<&mut Self>, _cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        // Buffer only; bytes go out as one binary message on flush. This
        // matches the DataMolder usage pattern (write_all + flush per frame).
        let this = self.get_mut();
        this.write_buf.extend_from_slice(buf);
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.write_buf.is_empty() {
            match Pin::new(&mut this.inner).poll_ready(cx) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => return Poll::Ready(Err(io::Error::new(io::ErrorKind::Other, e.to_string()))),
                Poll::Pending => return Poll::Pending,
            }
            let msg = Message::Binary(std::mem::take(&mut this.write_buf));
            if let Err(e) = Pin::new(&mut this.inner).start_send(msg) {
                return Poll::Ready(Err(io::Error::new(io::ErrorKind::Other, e.to_string())));
            }
        }
        match Pin::new(&mut this.inner).poll_flush(cx) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
            Poll::Ready(Err(e)) => Poll::Ready(Err(io::Error::new(io::ErrorKind::Other, e.to_string()))),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match Pin::new(&mut this.inner).poll_close(cx) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
            Poll::Ready(Err(e)) => Poll::Ready(Err(io::Error::new(io::ErrorKind::Other, e.to_string()))),
            Poll::Pending => Poll::Pending,
        }
    }
}

/// Server side: complete the WebSocket upgrade over an already-accepted TLS
/// stream. Requests for a path other than WSS_PATH are rejected before any
/// C2 byte is sent.
pub async fn accept<S>(stream: S) -> io::Result<WsByteStream>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let callback = |req: &Request, resp: Response| -> Result<Response, ErrorResponse> {
        if req.uri().path() == aes_str!("/api/v1/stream").as_str() {
            Ok(resp)
        } else {
            Err(ErrorResponse::new(Some(aes_str!("not found").to_string())))
        }
    };
    let boxed: Box<dyn IoStream> = Box::new(stream);
    let ws = tokio_tungstenite::accept_hdr_async_with_config(boxed, callback, Some(ws_config()))
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
    Ok(WsByteStream::new(ws))
}

/// Client side: request the WebSocket upgrade over an already-connected TLS
/// stream. `host_header` supplies the Host/SNI-shaped authority for the
/// upgrade request (use the SNI override when one is configured).
pub async fn connect<S>(stream: S, host_header: &str) -> io::Result<WsByteStream>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let url = format!("{}://{}{}", aes_str!("wss"), host_header, aes_str!("/api/v1/stream"));
    let request = tungstenite::client::IntoClientRequest::into_client_request(url.as_str())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
    let boxed: Box<dyn IoStream> = Box::new(stream);
    let (ws, _resp) = tokio_tungstenite::client_async_with_config(request, boxed, Some(ws_config()))
        .await
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
    Ok(WsByteStream::new(ws))
}

/// Validate a server opening frame. Anything that does not start with the
/// magic is a mismatch - the caller must drop the connection.
pub fn opening_frame_valid(data: &[u8]) -> bool {
    data.starts_with(aes_str!("RCM-WSS/1 OPEN").as_bytes())
}

/// Server-speaks-first: send the opening frame on a fresh WSS stream.
pub async fn send_opening(stream: &mut WsByteStream) -> io::Result<()> {
    crate::traffic::DataMolder::send(stream, aes_str!("RCM-WSS/1 OPEN").as_bytes(), &crate::common::MalleableProfile::default()).await
}

/// Client-side counterpart of send_opening: wait for the server opening
/// frame (bounded by WSS_OPEN_TIMEOUT_MS) and validate the magic.
pub async fn await_opening(stream: &mut WsByteStream) -> io::Result<()> {
    let profile = crate::common::MalleableProfile::default();
    let frame = tokio::time::timeout(
        std::time::Duration::from_millis(WSS_OPEN_TIMEOUT_MS),
        crate::traffic::DataMolder::recv(stream, &profile),
    )
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, aes_str!("WSS opening timeout")))?
    ?;
    if opening_frame_valid(&frame) {
        Ok(())
    } else {
        Err(io::Error::new(io::ErrorKind::InvalidData, aes_str!("WSS opening mismatch")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::MalleableProfile;
    use crate::traffic::DataMolder;
    use tokio::io::duplex;

    /// Pair of WsByteStreams connected over an in-memory duplex link
    /// (WebSocket handshake without TLS - pure codec test).
    async fn ws_pair() -> (WsByteStream, WsByteStream) {
        let (a, b) = tokio::io::duplex(1 << 20);
        let server = tokio::spawn(async move { accept(b).await.expect("server upgrade") });
        let client = connect(a, "cdn.example.com").await.expect("client upgrade");
        let server = server.await.expect("server task");
        (client, server)
    }

    #[tokio::test]
    async fn test_ws_codec_frame_roundtrip() {
        let (mut client, mut server) = ws_pair().await;
        let profile = MalleableProfile::default();
        let server_profile = profile.clone();

        // Server speaks first.
        let server_task = tokio::spawn(async move {
            DataMolder::send(&mut server, b"wss-frame-one", &server_profile).await.expect("send");
            let mut buf = Vec::new();
            // Echo back whatever arrives, one frame.
            let got = DataMolder::recv(&mut server, &server_profile).await.expect("recv");
            buf.extend_from_slice(&got);
            DataMolder::send(&mut server, &buf, &server_profile).await.expect("echo");
            buf
        });

        let first = DataMolder::recv(&mut client, &profile).await.expect("client recv");
        assert_eq!(first, b"wss-frame-one");
        DataMolder::send(&mut client, b"client-answer", &profile).await.expect("client send");
        let echo = DataMolder::recv(&mut client, &profile).await.expect("client echo");
        assert_eq!(echo, b"client-answer");
        assert_eq!(server_task.await.unwrap(), b"client-answer");
    }

    #[tokio::test]
    async fn test_ws_codec_large_and_multiple_frames() {
        let (mut client, mut server) = ws_pair().await;
        let profile = MalleableProfile::default();
        let server_profile = profile.clone();
        // Larger than one WebSocket frame/WS buffer: 200 KiB payload.
        let big: Vec<u8> = (0..200 * 1024).map(|i| (i % 251) as u8).collect();

        let server_task = tokio::spawn(async move {
            let mut out = Vec::new();
            for _ in 0..3 {
                out.push(DataMolder::recv(&mut server, &server_profile).await.expect("recv"));
            }
            out
        });

        let big2 = big.clone();
        let client_task = tokio::spawn(async move {
            DataMolder::send(&mut client, &big2, &profile).await.expect("big");
            DataMolder::send(&mut client, b"", &profile).await.expect("empty");
            DataMolder::send(&mut client, b"tail", &profile).await.expect("tail");
        });

        client_task.await.unwrap();
        let got = server_task.await.unwrap();
        assert_eq!(got[0], big);
        assert_eq!(got[1], b"");
        assert_eq!(got[2], b"tail");
    }

    #[tokio::test]
    async fn test_server_speaks_first_opening() {
        let (mut client, mut server) = ws_pair().await;

        let server_task = tokio::spawn(async move {
            send_opening(&mut server).await.expect("opening send");
        });
        // The client must not send anything before the opening arrives;
        // await_opening blocks until it does.
        await_opening(&mut client).await.expect("opening valid");
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn test_opening_mismatch_rejected() {
        let (mut client, mut server) = ws_pair().await;
        let profile = MalleableProfile::default();
        let server_task = tokio::spawn(async move {
            DataMolder::send(&mut server, b"HTTP/1.1 200 OK\r\n", &profile).await.expect("send");
        });
        let err = await_opening(&mut client).await.expect_err("must reject non-magic");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        server_task.await.unwrap();
    }

    #[tokio::test]
    async fn test_server_rejects_wrong_upgrade_path() {
        let (a, b) = tokio::io::duplex(4096);
        let server = tokio::spawn(async move { accept(b).await });
        let req = tungstenite::client::IntoClientRequest::into_client_request("wss://x.example/robots.txt")
            .expect("request");
        let boxed: Box<dyn IoStream> = Box::new(a);
        let res = tokio_tungstenite::client_async(req, boxed).await;
        assert!(res.is_err(), "wrong path must fail the upgrade");
        assert!(server.await.unwrap().is_err());
    }
}
