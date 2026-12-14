//! Minimal DER (ASN.1) reader/writer for Kerberos structures (RFC 4120).
//! Only definite-length, short/long forms as used by Kerberos/AD.

pub const TAG_INTEGER: u8 = 0x02;
pub const TAG_BITSTRING: u8 = 0x03;
pub const TAG_OCTETSTRING: u8 = 0x04;
pub const TAG_NULL: u8 = 0x05;
pub const TAG_OID: u8 = 0x06;
pub const TAG_UTF8STRING: u8 = 0x0c;
pub const TAG_PRINTABLESTRING: u8 = 0x13;
pub const TAG_IA5STRING: u8 = 0x16;
pub const TAG_GENERALSTRING: u8 = 0x1b;
pub const TAG_GENERALIZEDTIME: u8 = 0x18;
pub const TAG_UTCTIME: u8 = 0x17;
pub const TAG_SEQUENCE: u8 = 0x30;
pub const TAG_SET: u8 = 0x31;

pub const APP_TICKET: u8 = 3;         // [APPLICATION 3] Ticket
pub const APP_AUTHENTICATOR: u8 = 2;  // [APPLICATION 2] Authenticator
pub const APP_AP_REQ: u8 = 14;        // [APPLICATION 14] AP-REQ
pub const APP_AP_REP: u8 = 15;        // [APPLICATION 15]
pub const APP_KRB_CRED: u8 = 22;      // [APPLICATION 22] KRB-CRED
pub const APP_ENC_AS_REP: u8 = 25;    // [APPLICATION 25] EncASRepPart
pub const APP_ENC_TGS_REP: u8 = 26;   // [APPLICATION 26] EncTGSRepPart
pub const APP_ENC_KRB_CRED: u8 = 29;  // [APPLICATION 29] EncKrbCredPart

/// A parsed DER node: (tag_byte, content_slice). tag_byte includes class+constructed bits.
pub struct Node<'a> {
    pub tag: u8,
    pub content: &'a [u8],
    pub full: &'a [u8], // tag+len+content
}

fn read_len(b: &[u8], i: &mut usize) -> Result<usize, String> {
    if *i >= b.len() { return Err("DER: truncated length".into()); }
    let first = b[*i]; *i += 1;
    if first & 0x80 == 0 { return Ok(first as usize); }
    let n = (first & 0x7f) as usize;
    if n == 0 || n > 4 || *i + n > b.len() { return Err("DER: bad long length".into()); }
    let mut v = 0usize;
    for k in 0..n { v = (v << 8) | b[*i + k] as usize; }
    *i += n;
    Ok(v)
}

/// Parse one node at the start of `b`, returning node and bytes consumed.
pub fn read_node(b: &[u8]) -> Result<(Node, usize), String> {
    if b.len() < 2 { return Err("DER: too short for tag+len".into()); }
    let tag = b[0];
    let mut i = 1usize;
    let len = read_len(b, &mut i)?;
    if i + len > b.len() { return Err("DER: content overruns buffer".into()); }
    Ok((Node { tag, content: &b[i..i + len], full: &b[0..i + len] }, i + len))
}

pub fn read_seq(b: &[u8]) -> Result<Vec<Node>, String> {
    let (n, _) = read_node(b)?;
    if n.tag != TAG_SEQUENCE { return Err(format!("DER: expected SEQUENCE got tag {:#x}", n.tag)); }
    let mut out = Vec::new();
    let mut rest = n.content;
    while !rest.is_empty() {
        let (c, used) = read_node(rest)?;
        out.push(Node { tag: c.tag, content: c.content, full: c.full });
        rest = &rest[used..];
    }
    Ok(out)
}

/// Return the single application-tagged node (tag = 0x60|appno) inside a KDC-REP style sequence content.
pub fn find_app<'a>(nodes: &'a [Node<'a>], appno: u8) -> Option<&'a Node<'a>> {
    nodes.iter().find(|n| n.tag == (0x60 | appno) || n.tag == (0x40 | appno))
}

/// DER writer.
pub struct W {
    pub b: Vec<u8>,
}

impl W {
    pub fn new() -> Self { W { b: Vec::new() } }

    pub fn raw(&mut self, bytes: &[u8]) -> &mut Self { self.b.extend_from_slice(bytes); self }

    fn len_bytes(&mut self, len: usize) -> &mut Self {
        if len < 0x80 { self.b.push(len as u8); }
        else {
            let mut tmp = Vec::new();
            let mut v = len;
            while v > 0 { tmp.push((v & 0xff) as u8); v >>= 8; }
            tmp.reverse();
            self.b.push(0x80 | tmp.len() as u8);
            self.b.extend_from_slice(&tmp);
        }
        self
    }

    pub fn tlv(&mut self, tag: u8, content: &[u8]) -> &mut Self {
        self.b.push(tag);
        self.len_bytes(content.len());
        self.b.extend_from_slice(content);
        self
    }

    pub fn seq(&mut self, content: &[u8]) -> &mut Self { self.tlv(TAG_SEQUENCE, content) }

    /// CONTEXT-SPECIFIC primitive [n]
    pub fn ctx(&mut self, n: u8, content: &[u8]) -> &mut Self { self.tlv(0x80 | n, content) }

    /// CONTEXT-SPECIFIC constructed [n]
    pub fn ctxc(&mut self, n: u8, content: &[u8]) -> &mut Self { self.tlv(0xa0 | n, content) }

    /// APPLICATION constructed [APPLICATION n]
    pub fn app(&mut self, n: u8, content: &[u8]) -> &mut Self { self.tlv(0x60 | n, content) }

    pub fn integer(&mut self, v: i64) -> &mut Self {
        // minimal two's-complement encoding
        let mut tmp = Vec::new();
        let mut x = v;
        loop {
            tmp.push((x & 0xff) as u8);
            x >>= 8;
            if (x == 0 && (tmp.last().unwrap() & 0x80) == 0) || (x == -1 && (tmp.last().unwrap() & 0x80) != 0) { break; }
        }
        tmp.reverse();
        self.tlv(TAG_INTEGER, &tmp)
    }

    /// big-endian unsigned integer (for non-negative crypto values)
    pub fn uint_bytes(&mut self, v: &[u8]) -> &mut Self {
        let mut v = v.to_vec();
        while v.len() > 1 && v[0] == 0 { v.remove(0); }
        if !v.is_empty() && (v[0] & 0x80) != 0 { v.insert(0, 0); }
        self.tlv(TAG_INTEGER, &v)
    }

    pub fn octet_string(&mut self, v: &[u8]) -> &mut Self { self.tlv(TAG_OCTETSTRING, v) }
    pub fn ia5(&mut self, s: &str) -> &mut Self { self.tlv(TAG_IA5STRING, s.as_bytes()) }
    pub fn general_string(&mut self, s: &str) -> &mut Self { self.tlv(0x1b, s.as_bytes()) }
    pub fn generalized_time(&mut self, s: &str) -> &mut Self { self.tlv(TAG_GENERALIZEDTIME, s.as_bytes()) }
    pub fn bitstring(&mut self, v: &[u8]) -> &mut Self {
        // v is the raw bytes; prepend 0 unused-bits count
        let mut tmp = Vec::with_capacity(v.len() + 1);
        tmp.push(0u8);
        tmp.extend_from_slice(v);
        self.tlv(TAG_BITSTRING, &tmp)
    }
}

/// Integer content -> i64 (assumes non-negative fits).
pub fn int_value(n: &Node) -> Result<i64, String> {
    if n.tag != TAG_INTEGER { return Err("DER: not INTEGER".into()); }
    let mut v: i64 = 0;
    for &b in n.content { v = (v << 8) | b as i64; }
    Ok(v)
}

pub fn octets<'a>(n: &'a Node<'a>) -> Result<&'a [u8], String> {
    if n.tag != TAG_OCTETSTRING { return Err(format!("DER: not OCTET STRING (tag {:#x})", n.tag)); }
    Ok(n.content)
}

pub fn string_val(n: &Node) -> Result<String, String> {
    String::from_utf8(n.content.to_vec()).map_err(|e| format!("DER: bad string: {}", e))
}

/// Build an OCTET STRING wrapping raw bytes (helper for padata values).
pub fn wrap_octets(bytes: &[u8]) -> Vec<u8> {
    let mut w = W::new();
    w.octet_string(bytes);
    w.b.clone()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn len_roundtrip_short_and_long() {
        for l in [0usize, 5, 127, 128, 255, 256, 65535, 70000] {
            let mut w = W::new();
            w.tlv(TAG_SEQUENCE, &vec![0x41u8; l]);
            let (n, used) = read_node(&w.b).unwrap();
            assert_eq!(used, w.b.len());
            assert_eq!(n.tag, TAG_SEQUENCE);
            assert_eq!(n.content.len(), l);
        }
    }

    #[test]
    fn integer_minimal_encoding() {
        let mut w = W::new();
        w.integer(5);
        assert_eq!(w.b, vec![0x02, 0x01, 0x05]);
        let mut w = W::new();
        w.integer(256);
        assert_eq!(w.b, vec![0x02, 0x02, 0x01, 0x00]);
        let mut w = W::new();
        w.integer(0);
        assert_eq!(w.b, vec![0x02, 0x01, 0x00]);
    }

    #[test]
    fn app_and_ctx_tags() {
        let mut inner = W::new();
        inner.integer(1);
        let mut w = W::new();
        w.app(APP_TICKET, &inner.b.clone());
        assert_eq!(w.b[0], 0x63);
        let mut w = W::new();
        w.ctxc(3, &inner.b);
        assert_eq!(w.b[0], 0xa3);
    }

    #[test]
    fn read_nested_seq() {
        let mut inner = W::new();
        inner.ia5("EXAMPLE.COM");
        let mut outer = W::new();
        outer.seq(&inner.b.clone());
        let nodes = read_seq(&outer.b).unwrap();
        assert_eq!(nodes.len(), 1);
        assert_eq!(string_val(&nodes[0]).unwrap(), "EXAMPLE.COM");
    }
}
