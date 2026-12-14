use crate::strcrypt_rt;
use strcrypt::aes_str;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use std::net::{Ipv4Addr, Ipv6Addr};

pub async fn handle_socks5_stream<T>(mut stream: T) -> Result<(), Box<dyn std::error::Error>>
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    // 1. Handshake
    let mut header = [0u8; 2];
    if stream.read_exact(&mut header).await.is_err() { return Err(aes_str!("Read error").into()); }
    
    if header[0] != 0x05 { return Err(aes_str!("Not SOCKS5").into()); }

    let n_methods = header[1] as usize;
    let mut methods = vec![0u8; n_methods];
    stream.read_exact(&mut methods).await?;

    // Respond per RFC 1928: accept no-auth (0x00) only if the client offered
    // it; otherwise reply 0xFF (no acceptable methods) and stop.
    if methods.contains(&0x00) {
        stream.write_all(&[0x05, 0x00]).await?;
    } else {
        stream.write_all(&[0x05, 0xFF]).await?;
        return Err(aes_str!("Client offered no acceptable auth methods").into());
    }

    // 2. Request
    let mut req_header = [0u8; 4];
    stream.read_exact(&mut req_header).await?;

    let cmd = req_header[1];
    let atyp = req_header[3];

    if cmd != 0x01 { // 0x01 = CONNECT
        return Err(aes_str!("Unsupported SOCKS command").into());
    }

    let addr_str = match atyp {
        0x01 => { // IPv4
            let mut buf = [0u8; 4];
            stream.read_exact(&mut buf).await?;
            let ip = Ipv4Addr::from(buf);
            ip.to_string()
        }
        0x03 => { // Domain Name
            let mut len_buf = [0u8; 1];
            stream.read_exact(&mut len_buf).await?;
            let len = len_buf[0] as usize;
            let mut buf = vec![0u8; len];
            stream.read_exact(&mut buf).await?;
            String::from_utf8_lossy(&buf).to_string()
        }
        0x04 => { // IPv6
            let mut buf = [0u8; 16];
            stream.read_exact(&mut buf).await?;
            let ip = Ipv6Addr::from(buf);
            format!("[{}]", ip)
        }
        _ => return Err(aes_str!("Unsupported Address Type").into()),
    };

    let mut port_buf = [0u8; 2];
    stream.read_exact(&mut port_buf).await?;
    let port = u16::from_be_bytes(port_buf);

    let target_addr = format!("{}:{}", addr_str, port);

    // 3. Connect to Target
    // diagnosis: log every dial result (success or failure) so a SOCKS
    // "ECONNREFUSED" report can be traced to what the agent actually tried.
    eprintln!("[rcm-socks] CONNECT {}:{}", addr_str, port);
    match TcpStream::connect(&target_addr).await {
        Ok(target_socket) => {
            eprintln!("[rcm-socks] CONNECT OK {}:{}", addr_str, port);
            // Send Success (0x00)
            stream.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await?;

            // 4. Pipe Data
            let (mut ri, mut wi) = tokio::io::split(stream);
            let (mut ro, mut wo) = tokio::io::split(target_socket);

            let _ = tokio::try_join!(
                tokio::io::copy(&mut ri, &mut wo),
                tokio::io::copy(&mut ro, &mut wi)
            );
        }
        Err(e) => {
            eprintln!("[rcm-socks] CONNECT FAIL {}:{} -> {}", addr_str, port, e);
            // Send Host Unreachable (0x04)
            let _ = stream.write_all(&[0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await;
            return Err(Box::new(e));
        }
    }

    Ok(())
}