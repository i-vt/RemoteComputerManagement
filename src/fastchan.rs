//! Fast channel wire protocol: an encrypted UDP dataplane for latency-bound
//! traffic (HVNC video, screen share, A/V), fully separate from the TLS
//! checkin channel. Packets are shaped to look like an ordinary video call:
//! data packets carry a fixed RTP header (dynamic payload types, 90 kHz
//! timestamps), while handshake and keepalive packets look like classic
//! STUN binding exchanges. Payloads are ChaCha20-Poly1305 sealed; the 12-byte
//! nonce is random per packet and prepended to the ciphertext.
//!
//! Record plaintexts (what gets sealed):
//! HELLO [0][ticket 32][agent nonce 16] (clear, in STUN)
//! HELLO_ACK [1][server nonce 16][ssrc u32][mtu u16] (sealed, in STUN)
//! FRAME [2][stream u8][frame_id u32][frag u16][count u16][rect i32*4][chunk]
//! EVENT [3][stream u8][hvnc event/clip line utf8] (lossy)
//! CLIP_UP [4][stream u8][seq u32][clip line utf8] (reliable)
//! INPUT [5][ack_id u32][input wire json utf8] (reliable, s->a)
//! CLIP_DOWN [6][ack_id u32][text utf8] (reliable, s->a)
//! ACK [7][ack_id u32]
//! KEEPALIVE [8]
//!
//! FRAME records are fragmented across RTP packets; all other records fit
//! one packet (input/clipboard payloads are small by design).

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::ChaCha20Poly1305;
use rand::RngCore;

// ── Tunables ────────────────────────────────────────────────────────────

/// UDP payload ceiling. 1200 stays comfortably under common internet MTUs
/// (no IP fragmentation; fragmented UDP is the first thing middleboxes drop).
pub const MTU: usize = 1200;
/// Bytes available for a FRAME record chunk inside one RTP packet:
/// RTP(12) + nonce(12) + Poly1305 tag(16).
pub const CHUNK: usize = MTU - 12 - 12 - 16;
/// STUN-shaped packets stay small and fixed-ish like real binding exchanges.
pub const STUN_MTU: usize = 512;
/// Dynamic payload type used for video-frame packets (VP8-style).
pub const PT_VIDEO: u8 = 96;
/// Payload type for server->agent packets (looks like an audio/RTX channel).
pub const PT_DOWNLINK: u8 = 102;
/// Dynamic payload type for audio packets (Opus/PCMU-style second stream
/// on the same "video call").
pub const PT_AUDIO: u8 = 97;

pub const STREAM_HVNC: u8 = 0;
pub const STREAM_SCREEN: u8 = 1;
pub const STREAM_AUDIO: u8 = 2;

pub const T_HELLO: u8 = 0;
pub const T_HELLO_ACK: u8 = 1;
pub const T_FRAME: u8 = 2;
pub const T_EVENT: u8 = 3;
pub const T_CLIP_UP: u8 = 4;
pub const T_INPUT: u8 = 5;
pub const T_CLIP_DOWN: u8 = 6;
pub const T_ACK: u8 = 7;
pub const T_KEEPALIVE: u8 = 8;

const STUN_MAGIC: u32 = 0x2112_A442;

// ── RTP masquerade ──────────────────────────────────────────────────────

/// Build a 12-byte RTP v2 header (no CSRC, no extension).
pub fn rtp_header(seq: u16, timestamp: u32, ssrc: u32, pt: u8, marker: bool) -> [u8; 12] {
    let mut h = [0u8; 12];
    h[0] = 0x80; // V=2, P=0, X=0, CC=0
    h[1] = pt & 0x7f | if marker { 0x80 } else { 0 };
    h[2..4].copy_from_slice(&seq.to_be_bytes());
    h[4..8].copy_from_slice(&timestamp.to_be_bytes());
    h[8..12].copy_from_slice(&ssrc.to_be_bytes());
    h
}

pub fn looks_like_rtp(pkt: &[u8]) -> bool {
    pkt.len() >= 12 && pkt[0] == 0x80
}

pub fn rtp_seq(pkt: &[u8]) -> u16 {
    u16::from_be_bytes([pkt[2], pkt[3]])
}

// ── STUN masquerade ─────────────────────────────────────────────────────

/// Wrap a body in a STUN-looking packet: type, length, magic cookie, and a
/// random 12-byte transaction id, like a binding request/response.
pub fn stun_wrap(msg_type: u16, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(20 + body.len());
    out.extend_from_slice(&msg_type.to_be_bytes());
    out.extend_from_slice(&(body.len() as u16).to_be_bytes());
    out.extend_from_slice(&STUN_MAGIC.to_be_bytes());
    let mut tid = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut tid);
    out.extend_from_slice(&tid);
    out.extend_from_slice(body);
    out
}

/// Validate a STUN-looking packet and return its body.
pub fn stun_unwrap(pkt: &[u8]) -> Option<(u16, &[u8])> {
    if pkt.len() < 20 {
        return None;
    }
    if u32::from_be_bytes([pkt[4], pkt[5], pkt[6], pkt[7]]) != STUN_MAGIC {
        return None;
    }
    let ty = u16::from_be_bytes([pkt[0], pkt[1]]);
    let len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
    if 20 + len > pkt.len() {
        return None;
    }
    Some((ty, &pkt[20..20 + len]))
}

// ── Crypto ──────────────────────────────────────────────────────────────

/// Per-flow symmetric key.
pub struct FastKey {
    cipher: ChaCha20Poly1305,
}

impl FastKey {
    fn hkdf(ticket: &[u8; 32], info: &[u8]) -> Self {
        let salt = ring::digest::digest(&ring::digest::SHA256, b"rcm-fastchan-v1");
        let prk = ring::hkdf::Salt::new(ring::hkdf::HKDF_SHA256, salt.as_ref())
            .extract(ticket);
        struct Raw32;
        impl ring::hkdf::KeyType for Raw32 {
            fn len(&self) -> usize {
                32
            }
        }
        let infos = [info];
        let okm = prk
            .expand(&infos, Raw32)
            .expect("HKDF expand to 32 bytes cannot fail");
        let mut out = [0u8; 32];
        okm.fill(&mut out).expect("32-byte OKM");
        let cipher = ChaCha20Poly1305::new_from_slice(&out)
            .expect("ChaCha20-Poly1305 accepts 32-byte keys");
        Self { cipher }
    }

    /// Derive the session key for a completed handshake. The ticket is
    /// already bound to one session server-side, so the nonces alone give
    /// every (ticket, handshake) pair a fresh key.
    pub fn derive(ticket: &[u8; 32], a_nonce: &[u8; 16], b_nonce: &[u8; 16]) -> Self {
        let mut info = Vec::with_capacity(33);
        info.push(0x01);
        info.extend_from_slice(a_nonce);
        info.extend_from_slice(b_nonce);
        Self::hkdf(ticket, &info)
    }

    /// Key used to seal the HELLO_ACK itself: derivable by the client
    /// from (ticket, its own nonce) alone, before it learns the server
    /// nonce carried inside the ack.
    pub fn derive_ack(ticket: &[u8; 32], a_nonce: &[u8; 16]) -> Self {
        let mut info = Vec::with_capacity(17);
        info.push(0x02);
        info.extend_from_slice(a_nonce);
        Self::hkdf(ticket, &info)
    }

    /// seal -> nonce(12) || ciphertext+tag. `aad` binds the RTP header.
    pub fn seal(&self, aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
        let mut nonce = [0u8; 12];
        rand::thread_rng().fill_bytes(&mut nonce);
        let ct = self
            .cipher
            .encrypt(
                chacha20poly1305::Nonce::from_slice(&nonce),
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .expect("infallible aead encrypt");
        let mut out = Vec::with_capacity(12 + ct.len());
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct);
        out
    }

    pub fn open(&self, aad: &[u8], msg: &[u8]) -> Option<Vec<u8>> {
        if msg.len() < 12 + 16 {
            return None;
        }
        let (n, ct) = msg.split_at(12);
        self.cipher
            .decrypt(
                chacha20poly1305::Nonce::from_slice(n),
                Payload { msg: ct, aad },
            )
            .ok()
    }
}

// ── Record parsing (strict, bounds-checked) ─────────────────────────────

pub struct FrameHead {
    pub stream: u8,
    pub frame_id: u32,
    pub frag: u16,
    pub count: u16,
    pub rect: [i32; 4],
    pub chunk: Vec<u8>,
}

pub enum Record {
    Hello { ticket: [u8; 32], nonce: [u8; 16] },
    HelloAck { nonce: [u8; 16], ssrc: u32, mtu: u16 },
    Frame(FrameHead),
    /// Agent->server event. `seq` acks delivery (control plane is
    /// reliable: a lost STARTED/STOPPED event desyncs the panel).
    Event { stream: u8, seq: u32, line: String },
    ClipUp { stream: u8, seq: u32, line: String },
    Input { ack_id: u32, json: String },
    ClipDown { ack_id: u32, text: String },
    Ack(u32),
    Keepalive,
    Unknown(u8),
}

fn be32(b: &[u8]) -> u32 {
    u32::from_be_bytes([b[0], b[1], b[2], b[3]])
}
fn be16(b: &[u8]) -> u16 {
    u16::from_be_bytes([b[0], b[1]])
}

impl Record {
    pub fn parse(body: &[u8]) -> Option<Record> {
        let (&ty, rest) = body.split_first()?;
        Some(match ty {
            T_HELLO => {
                if rest.len() != 48 {
                    return None;
                }
                let mut ticket = [0u8; 32];
                ticket.copy_from_slice(&rest[..32]);
                let mut nonce = [0u8; 16];
                nonce.copy_from_slice(&rest[32..48]);
                Record::Hello { ticket, nonce }
            }
            T_HELLO_ACK => {
                if rest.len() != 22 {
                    return None;
                }
                let mut nonce = [0u8; 16];
                nonce.copy_from_slice(&rest[..16]);
                Record::HelloAck {
                    nonce,
                    ssrc: be32(&rest[16..20]),
                    mtu: be16(&rest[20..22]),
                }
            }
            T_FRAME => {
                if rest.len() < 25 {
                    return None;
                }
                let rect = [
                    be32(&rest[5..9]) as i32,
                    be32(&rest[9..13]) as i32,
                    be32(&rest[13..17]) as i32,
                    be32(&rest[17..21]) as i32,
                ];
                Record::Frame(FrameHead {
                    stream: rest[0],
                    frame_id: be32(&rest[1..5]),
                    frag: be16(&rest[21..23]),
                    count: be16(&rest[23..25]),
                    rect,
                    chunk: rest[25..].to_vec(),
                })
            }
            T_EVENT => {
                if rest.len() < 5 {
                    return None;
                }
                Record::Event {
                    stream: rest[0],
                    seq: be32(&rest[1..5]),
                    line: String::from_utf8_lossy(&rest[5..]).into_owned(),
                }
            }
            T_CLIP_UP => {
                if rest.len() < 5 {
                    return None;
                }
                Record::ClipUp {
                    stream: rest[0],
                    seq: be32(&rest[1..5]),
                    line: String::from_utf8_lossy(&rest[5..]).into_owned(),
                }
            }
            T_INPUT => {
                if rest.len() < 4 {
                    return None;
                }
                Record::Input {
                    ack_id: be32(&rest[..4]),
                    json: String::from_utf8_lossy(&rest[4..]).into_owned(),
                }
            }
            T_CLIP_DOWN => {
                if rest.len() < 4 {
                    return None;
                }
                Record::ClipDown {
                    ack_id: be32(&rest[..4]),
                    text: String::from_utf8_lossy(&rest[4..]).into_owned(),
                }
            }
            T_ACK => {
                if rest.len() != 4 {
                    return None;
                }
                Record::Ack(be32(&rest))
            }
            T_KEEPALIVE => Record::Keepalive,
            other => Record::Unknown(other),
        })
    }

    pub fn serialize(&self) -> Vec<u8> {
        let mut out = Vec::new();
        match self {
            Record::Hello { ticket, nonce } => {
                out.push(T_HELLO);
                out.extend_from_slice(ticket);
                out.extend_from_slice(nonce);
            }
            Record::HelloAck { nonce, ssrc, mtu } => {
                out.push(T_HELLO_ACK);
                out.extend_from_slice(nonce);
                out.extend_from_slice(&ssrc.to_be_bytes());
                out.extend_from_slice(&mtu.to_be_bytes());
            }
            Record::Frame(f) => {
                out.push(T_FRAME);
                out.push(f.stream);
                out.extend_from_slice(&f.frame_id.to_be_bytes());
                for v in f.rect {
                    out.extend_from_slice(&v.to_be_bytes());
                }
                out.extend_from_slice(&f.frag.to_be_bytes());
                out.extend_from_slice(&f.count.to_be_bytes());
                out.extend_from_slice(&f.chunk);
            }
            Record::Event { stream, seq, line } => {
                out.push(T_EVENT);
                out.push(*stream);
                out.extend_from_slice(&seq.to_be_bytes());
                out.extend_from_slice(line.as_bytes());
            }
            Record::ClipUp { stream, seq, line } => {
                out.push(T_CLIP_UP);
                out.push(*stream);
                out.extend_from_slice(&seq.to_be_bytes());
                out.extend_from_slice(line.as_bytes());
            }
            Record::Input { ack_id, json } => {
                out.push(T_INPUT);
                out.extend_from_slice(&ack_id.to_be_bytes());
                out.extend_from_slice(json.as_bytes());
            }
            Record::ClipDown { ack_id, text } => {
                out.push(T_CLIP_DOWN);
                out.extend_from_slice(&ack_id.to_be_bytes());
                out.extend_from_slice(text.as_bytes());
            }
            Record::Ack(id) => {
                out.push(T_ACK);
                out.extend_from_slice(&id.to_be_bytes());
            }
            Record::Keepalive => out.push(T_KEEPALIVE),
            Record::Unknown(_) => out.push(0xff),
        }
        out
    }
}

/// Header prefix of a FRAME record before the chunk: type+stream+frame_id+rect.
pub const FRAME_HDR_LEN: usize = 1 + 1 + 4 + 16;

/// Serialize the fixed FRAME header prefix; the caller appends chunks.
pub fn frame_prefix(stream: u8, frame_id: u32, rect: [i32; 4]) -> Vec<u8> {
    let mut out = Vec::with_capacity(FRAME_HDR_LEN);
    out.push(T_FRAME);
    out.push(stream);
    out.extend_from_slice(&frame_id.to_be_bytes());
    for v in rect {
        out.extend_from_slice(&v.to_be_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rtp_header_roundtrip() {
        let h = rtp_header(0x1234, 90_000, 0xdeadbeef, PT_VIDEO, true);
        assert_eq!(h[0], 0x80);
        assert_eq!(h[1], 0x80 | PT_VIDEO);
        assert!(looks_like_rtp(&h));
        assert_eq!(rtp_seq(&h), 0x1234);
        assert_eq!(&h[8..12], &0xdeadbeefu32.to_be_bytes());
    }

    #[test]
    fn stun_wrap_unwrap() {
        let body = b"hello-stun";
        let pkt = stun_wrap(0x0001, body);
        let (ty, b) = stun_unwrap(&pkt).unwrap();
        assert_eq!(ty, 0x0001);
        assert_eq!(b, body);
        // Corrupt magic -> rejected.
        let mut bad = pkt.clone();
        bad[4] ^= 0xff;
        assert!(stun_unwrap(&bad).is_none());
    }

    #[test]
    fn seal_open_roundtrip() {
        let key = FastKey::derive(&[7u8; 32], &[1u8; 16], &[2u8; 16]);
        let aad = rtp_header(1, 2, 3, PT_VIDEO, false);
        let msg = key.seal(&aad, b"plaintext");
        assert_ne!(msg, b"plaintext");
        assert_eq!(key.open(&aad, &msg).unwrap(), b"plaintext");
        // Wrong AAD (different RTP header) must fail authentication.
        let aad2 = rtp_header(9, 2, 3, PT_VIDEO, false);
        assert!(key.open(&aad2, &msg).is_none());
        // Distinct keys cannot open each other's messages.
        let key2 = FastKey::derive(&[8u8; 32], &[1u8; 16], &[2u8; 16]);
        assert!(key2.open(&aad, &msg).is_none());
        // Session key and ack key are distinct domains.
        let ack_key = FastKey::derive_ack(&[7u8; 32], &[1u8; 16]);
        assert!(ack_key.open(&aad, &msg).is_none());
        let ack_msg = ack_key.seal(b"rcm-fastchan-ack-v1", b"ack");
        assert!(FastKey::derive(&[7u8; 32], &[1u8; 16], &[2u8; 16]).open(b"rcm-fastchan-ack-v1", &ack_msg).is_none());
        assert_eq!(FastKey::derive_ack(&[7u8; 32], &[1u8; 16]).open(b"rcm-fastchan-ack-v1", &ack_msg).unwrap(), b"ack");
    }

    #[test]
    fn hello_record_roundtrip() {
        let r = Record::Hello { ticket: [3u8; 32], nonce: [4u8; 16] };
        let bytes = r.serialize();
        match Record::parse(&bytes) {
            Some(Record::Hello { ticket, nonce }) => {
                assert_eq!(ticket, [3u8; 32]);
                assert_eq!(nonce, [4u8; 16]);
            }
            other => panic!("parse failed: {:?}", other.is_none()),
        }
        assert!(Record::parse(&bytes[..10]).is_none());
    }

    #[test]
    fn frame_record_roundtrip() {
        let f = FrameHead {
            stream: STREAM_HVNC,
            frame_id: 0x01020304,
            frag: 3,
            count: 9,
            rect: [1, 2, 1160, 740],
            chunk: vec![0xAA; 64],
        };
        let r = Record::Frame(f);
        let bytes = r.serialize();
        match Record::parse(&bytes) {
            Some(Record::Frame(g)) => {
                assert_eq!(g.stream, STREAM_HVNC);
                assert_eq!(g.frame_id, 0x01020304);
                assert_eq!(g.frag, 3);
                assert_eq!(g.count, 9);
                assert_eq!(g.rect, [1, 2, 1160, 740]);
                assert_eq!(g.chunk, vec![0xAA; 64]);
            }
            _ => panic!("frame parse failed"),
        }
    }

    #[test]
    fn input_record_roundtrip() {
        let r = Record::Input { ack_id: 77, json: "[2,0,true,400,300]".into() };
        let bytes = r.serialize();
        match Record::parse(&bytes) {
            Some(Record::Input { ack_id, json }) => {
                assert_eq!(ack_id, 77);
                assert_eq!(json, "[2,0,true,400,300]");
            }
            _ => panic!("input parse failed"),
        }
    }

    #[test]
    fn ack_and_keepalive_roundtrip() {
        assert!(matches!(Record::parse(&Record::Ack(9).serialize()), Some(Record::Ack(9))));
        assert!(matches!(Record::parse(&Record::Keepalive.serialize()), Some(Record::Keepalive)));
        // Truncated ACK rejected.
        assert!(Record::parse(&[T_ACK, 0, 0]).is_none());
    }
}
