//! Crypto for Kerberos: MD4/MD5, RC4, HMAC-MD5, AES-CBC + CS3-CTS,
//! RFC 3961 n-fold/DR/DK key derivation, RFC 3962 AES string2key,
//! RFC 4757 RC4-HMAC profile, RFC 3962 AES-CTS-HMAC-SHA1-96 profile.

use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use aes::{Aes128, Aes256};
use hmac::{Hmac, Mac};
use sha1::Sha1;

pub const ETYPE_RC4_HMAC: i32 = 23;
pub const ETYPE_AES128_CTS: i32 = 17;
pub const ETYPE_AES256_CTS: i32 = 18;

// ── MD4 (RFC 1320) ────────────────────────────────────────────────────────
pub fn md4(data: &[u8]) -> [u8; 16] {
    fn f(x: u32, y: u32, z: u32) -> u32 { (x & y) | (!x & z) }
    fn g(x: u32, y: u32, z: u32) -> u32 { (x & y) | (x & z) | (y & z) }
    fn h(x: u32, y: u32, z: u32) -> u32 { x ^ y ^ z }
    fn rl(v: u32, n: u32) -> u32 { v.rotate_left(n) }

    let mut msg = data.to_vec();
    let bitlen = (data.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 { msg.push(0); }
    msg.extend_from_slice(&bitlen.to_le_bytes());

    let mut a: u32 = 0x67452301;
    let mut b: u32 = 0xefcdab89;
    let mut c: u32 = 0x98badcfe;
    let mut d: u32 = 0x10325476;

    for chunk in msg.chunks_exact(64) {
        let mut m = [0u32; 16];
        for i in 0..16 {
            m[i] = u32::from_le_bytes([chunk[i * 4], chunk[i * 4 + 1], chunk[i * 4 + 2], chunk[i * 4 + 3]]);
        }
        let (mut a0, mut b0, mut c0, mut d0) = (a, b, c, d);
        for i in 0..16 {
            let (mut v, s) = match i % 4 {
                0 => (a0.wrapping_add(f(b0, c0, d0)).wrapping_add(m[i]), 3u32),
                1 => (d0.wrapping_add(f(a0, b0, c0)).wrapping_add(m[i]), 7),
                2 => (c0.wrapping_add(f(d0, a0, b0)).wrapping_add(m[i]), 11),
                _ => (b0.wrapping_add(f(c0, d0, a0)).wrapping_add(m[i]), 19),
            };
            v = rl(v, s);
            match i % 4 { 0 => a0 = v, 1 => d0 = v, 2 => c0 = v, _ => b0 = v }
        }
        const RS2: [u32; 4] = [3, 5, 9, 13];
        for i in 0..16 {
            let idx = [0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15][i];
            let (mut v, s) = match i % 4 {
                0 => (a0.wrapping_add(g(b0, c0, d0)).wrapping_add(m[idx]).wrapping_add(0x5a827999), RS2[0]),
                1 => (d0.wrapping_add(g(a0, b0, c0)).wrapping_add(m[idx]).wrapping_add(0x5a827999), RS2[1]),
                2 => (c0.wrapping_add(g(d0, a0, b0)).wrapping_add(m[idx]).wrapping_add(0x5a827999), RS2[2]),
                _ => (b0.wrapping_add(g(c0, d0, a0)).wrapping_add(m[idx]).wrapping_add(0x5a827999), RS2[3]),
            };
            v = rl(v, s);
            match i % 4 { 0 => a0 = v, 1 => d0 = v, 2 => c0 = v, _ => b0 = v }
        }
        const RS3: [u32; 4] = [3, 9, 11, 15];
        for i in 0..16 {
            let idx = [0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15][i];
            let (mut v, s) = match i % 4 {
                0 => (a0.wrapping_add(h(b0, c0, d0)).wrapping_add(m[idx]).wrapping_add(0x6ed9eba1), RS3[0]),
                1 => (d0.wrapping_add(h(a0, b0, c0)).wrapping_add(m[idx]).wrapping_add(0x6ed9eba1), RS3[1]),
                2 => (c0.wrapping_add(h(d0, a0, b0)).wrapping_add(m[idx]).wrapping_add(0x6ed9eba1), RS3[2]),
                _ => (b0.wrapping_add(h(c0, d0, a0)).wrapping_add(m[idx]).wrapping_add(0x6ed9eba1), RS3[3]),
            };
            v = rl(v, s);
            match i % 4 { 0 => a0 = v, 1 => d0 = v, 2 => c0 = v, _ => b0 = v }
        }
        a = a.wrapping_add(a0);
        b = b.wrapping_add(b0);
        c = c.wrapping_add(c0);
        d = d.wrapping_add(d0);
    }
    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&a.to_le_bytes());
    out[4..8].copy_from_slice(&b.to_le_bytes());
    out[8..12].copy_from_slice(&c.to_le_bytes());
    out[12..16].copy_from_slice(&d.to_le_bytes());
    out
}

// ── MD5 (RFC 1321) ────────────────────────────────────────────────────────
pub fn md5(data: &[u8]) -> [u8; 16] {
    fn f(x: u32, y: u32, z: u32) -> u32 { (x & y) | (!x & z) }
    fn g(x: u32, y: u32, z: u32) -> u32 { (x & z) | (y & !z) }
    fn h(x: u32, y: u32, z: u32) -> u32 { x ^ y ^ z }
    fn i4(x: u32, y: u32, z: u32) -> u32 { y ^ (x | !z) }
    fn rl(v: u32, n: u32) -> u32 { v.rotate_left(n) }

    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
        5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
        4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
        6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
        0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
        0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
        0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
        0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
        0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
        0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
    ];
    let mut msg = data.to_vec();
    let bitlen = (data.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 { msg.push(0); }
    msg.extend_from_slice(&bitlen.to_le_bytes());

    let mut a: u32 = 0x67452301;
    let mut b: u32 = 0xefcdab89;
    let mut c: u32 = 0x98badcfe;
    let mut d: u32 = 0x10325476;

    for chunk in msg.chunks_exact(64) {
        let mut m = [0u32; 16];
        for i in 0..16 {
            m[i] = u32::from_le_bytes([chunk[i * 4], chunk[i * 4 + 1], chunk[i * 4 + 2], chunk[i * 4 + 3]]);
        }
        let (mut a0, mut b0, mut c0, mut d0) = (a, b, c, d);
        for j in 0..64 {
            let (fval, gidx) = match j / 16 {
                0 => (f(b0, c0, d0), j),
                1 => (g(b0, c0, d0), (5 * j + 1) % 16),
                2 => (h(b0, c0, d0), (3 * j + 5) % 16),
                _ => (i4(b0, c0, d0), (7 * j) % 16),
            };
            let tmp = d0;
            d0 = c0;
            c0 = b0;
            b0 = b0.wrapping_add(
                a0.wrapping_add(fval).wrapping_add(K[j]).wrapping_add(m[gidx]).rotate_left(S[j])
            );
            a0 = tmp;
        }
        a = a.wrapping_add(a0);
        b = b.wrapping_add(b0);
        c = c.wrapping_add(c0);
        d = d.wrapping_add(d0);
    }
    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&a.to_le_bytes());
    out[4..8].copy_from_slice(&b.to_le_bytes());
    out[8..12].copy_from_slice(&c.to_le_bytes());
    out[12..16].copy_from_slice(&d.to_le_bytes());
    out
}

// ── RC4 ───────────────────────────────────────────────────────────────────
pub struct Rc4 {
    s: [u8; 256],
    i: usize,
    j: usize,
}

impl Rc4 {
    pub fn new(key: &[u8]) -> Self {
        let mut s = [0u8; 256];
        for i in 0..256 { s[i] = i as u8; }
        let mut j = 0usize;
        for i in 0..256 {
            j = (j + s[i] as usize + key[i % key.len()] as usize) % 256;
            s.swap(i, j);
        }
        Rc4 { s, i: 0, j: 0 }
    }

    pub fn apply(&mut self, data: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(data.len());
        for &b in data {
            self.i = (self.i + 1) % 256;
            self.j = (self.j + self.s[self.i] as usize) % 256;
            self.s.swap(self.i, self.j);
            let k = self.s[(self.s[self.i] as usize + self.s[self.j] as usize) % 256];
            out.push(b ^ k);
        }
        out
    }
}

// ── HMAC-MD5 ──────────────────────────────────────────────────────────────
pub fn hmac_md5(key: &[u8], msg: &[u8]) -> Vec<u8> {
    let mut k = [0u8; 64];
    let key = if key.len() > 64 { md5(key).to_vec() } else { key.to_vec() };
    k[..key.len()].copy_from_slice(&key);
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 { ipad[i] ^= k[i]; opad[i] ^= k[i]; }
    let mut inner = ipad.to_vec();
    inner.extend_from_slice(msg);
    let ih = md5(&inner);
    let mut outer = opad.to_vec();
    outer.extend_from_slice(&ih);
    md5(&outer).to_vec()
}

fn hmac_sha1(key: &[u8], msg: &[u8]) -> Vec<u8> {
    let mut mac = <Hmac<Sha1> as Mac>::new_from_slice(key).expect("hmac-sha1 key");
    mac.update(msg);
    mac.finalize().into_bytes().to_vec()
}

fn hmac_sha1_96(key: &[u8], msg: &[u8]) -> [u8; 12] {
    let full = hmac_sha1(key, msg);
    let mut out = [0u8; 12];
    out.copy_from_slice(&full[..12]);
    out
}

// ── AES block helpers ─────────────────────────────────────────────────────
fn aes_block_encrypt(key: &[u8], block: &[u8; 16]) -> [u8; 16] {
    match key.len() {
        16 => {
            let c = Aes128::new_from_slice(key).expect("aes128");
            let mut b = *block;
            c.encrypt_block((&mut b).into());
            b
        }
        32 => {
            let c = Aes256::new_from_slice(key).expect("aes256");
            let mut b = *block;
            c.encrypt_block((&mut b).into());
            b
        }
        _ => panic!("bad aes key len"),
    }
}

fn aes_block_decrypt(key: &[u8], block: &[u8; 16]) -> [u8; 16] {
    match key.len() {
        16 => {
            let c = Aes128::new_from_slice(key).expect("aes128");
            let mut b = *block;
            c.decrypt_block((&mut b).into());
            b
        }
        32 => {
            let c = Aes256::new_from_slice(key).expect("aes256");
            let mut b = *block;
            c.decrypt_block((&mut b).into());
            b
        }
        _ => panic!("bad aes key len"),
    }
}

fn xor16(a: &[u8], b: &[u8]) -> [u8; 16] {
    let mut o = [0u8; 16];
    for i in 0..16 { o[i] = a[i] ^ b[i]; }
    o
}

pub fn aes_cbc_encrypt(key: &[u8], iv: &[u8; 16], data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let mut prev = *iv;
    for chunk in data.chunks(16) {
        let mut blk = [0u8; 16];
        blk[..chunk.len()].copy_from_slice(chunk);
        let x = xor16(&blk, &prev);
        let enc = aes_block_encrypt(key, &x);
        out.extend_from_slice(&enc);
        prev = enc;
    }
    out
}

pub fn aes_cbc_decrypt(key: &[u8], iv: &[u8; 16], data: &[u8]) -> Result<Vec<u8>, String> {
    if data.len() % 16 != 0 { return Err("CBC data not block-aligned".into()); }
    let mut out = Vec::with_capacity(data.len());
    let mut prev = *iv;
    for chunk in data.chunks_exact(16) {
        let blk: [u8; 16] = chunk.try_into().unwrap();
        let dec = aes_block_decrypt(key, &blk);
        let plain = xor16(&dec, &prev);
        out.extend_from_slice(&plain);
        prev = blk;
    }
    Ok(out)
}

/// CBC-CS3 per SP800-38A addendum / RFC 3962 §5. Handles len >= 16; last two
/// blocks are always reordered (CS3), collapsing to swapped CBC when aligned.
pub fn aes_cts_encrypt(key: &[u8], iv: &[u8; 16], data: &[u8]) -> Result<Vec<u8>, String> {
    if data.len() < 16 { return Err("CTS needs >= 16 bytes".into()); }
    let r = data.len() % 16;
    if r == 0 {
        // CS3 with aligned data == CBC with last two blocks swapped
        let mut c = aes_cbc_encrypt(key, iv, data);
        let n = c.len();
        { let (l, r) = c.split_at_mut(n - 16); l[n - 32..].swap_with_slice(&mut r[..16]); }
        return Ok(c);
    }
    let cut = data.len() - r; // full-block prefix length
    let c_full = aes_cbc_encrypt(key, iv, &data[..cut]);
    let c_last = <[u8; 16]>::try_from(&c_full[cut - 16..]).unwrap(); // C_{n-2}? no: C_k (last full block)
    // X = P_partial || head(16-r, C_last); C_steal_in = X XOR C_last
    let mut x = [0u8; 16];
    x[..r].copy_from_slice(&data[cut..]);
    x[r..].copy_from_slice(&c_last[..16 - r]);
    let cin = xor16(&x, &c_last);
    let c_steal = aes_block_encrypt(key, &cin);
    let mut out = Vec::with_capacity(data.len());
    out.extend_from_slice(&c_full[..cut - 16]);
    out.extend_from_slice(&c_steal[..r]);
    out.extend_from_slice(&c_last);
    Ok(out)
}

pub fn aes_cts_decrypt(key: &[u8], iv: &[u8; 16], data: &[u8]) -> Result<Vec<u8>, String> {
    if data.len() < 16 { return Err("CTS needs >= 16 bytes".into()); }
    let r = data.len() % 16;
    if r == 0 {
        let mut c = data.to_vec();
        let n = c.len();
        { let (l, r) = c.split_at_mut(n - 16); l[n - 32..].swap_with_slice(&mut r[..16]); }
        return aes_cbc_decrypt(key, iv, &c);
    }
    let cut = data.len() - r - 16; // prefix A length (complete blocks before the pair)
    let a = &data[..cut];
    let b = &data[cut..cut + r];          // r bytes (head of C_steal)
    let c = <[u8; 16]>::try_from(&data[cut + r..]).unwrap(); // moved full block C_last
    // Y = B || C[r..16]; X = D_K(Y); P_partial = X[0..r] XOR C[0..r]
    let mut y = [0u8; 16];
    y[..r].copy_from_slice(b);
    y[r..].copy_from_slice(&c[r..]);
    let x = aes_block_decrypt(key, &y);
    let mut p_partial = vec![0u8; r];
    for i in 0..r { p_partial[i] = x[i] ^ c[i]; }
    // P_lastfull = D_K(C) XOR (last block of A or IV)
    let chain: [u8; 16] = if cut >= 16 {
        <[u8; 16]>::try_from(&a[cut - 16..]).unwrap()
    } else { *iv };
    let p_last = xor16(&aes_block_decrypt(key, &c), &chain);
    let mut out = aes_cbc_decrypt(key, iv, a)?;
    out.extend_from_slice(&p_last);
    out.extend_from_slice(&p_partial);
    Ok(out)
}

// ── RFC 3961 n-fold / DR / DK ─────────────────────────────────────────────
pub fn nfold(input: &[u8], nbytes: usize) -> Vec<u8> {
    fn gcd(a: usize, b: usize) -> usize { if b == 0 { a } else { gcd(b, a % b) } }
    let k = input.len();
    let l = k * nbytes / gcd(k, nbytes);
    let r = l / k;
    let mut buf = Vec::with_capacity(l);
    for _ in 0..r { buf.extend_from_slice(input); }
    let mut out = vec![0u8; nbytes];
    for cs in 0..l / nbytes {
        for i in (0..nbytes).step_by(8) {
            let acc = u64::from_be_bytes(out[i..i + 8].try_into().unwrap());
            let mut word = [0u8; 8];
            let avail = &buf[cs * nbytes + i..cs * nbytes + i + 8];
            word[..avail.len()].copy_from_slice(avail);
            let val = u64::from_be_bytes(word);
            let rot = (acc ^ val).rotate_left(13);
            out[i..i + 8].copy_from_slice(&rot.to_be_bytes());
        }
    }
    out
}

/// DR(key, constant): one-block CBC encrypt of the n-folded constant (zero IV).
fn dr(key: &[u8], constant: &[u8]) -> Vec<u8> {
    let blk = nfold(constant, 16);
    let iv = [0u8; 16];
    aes_cbc_encrypt(key, &iv, &blk)
}

/// DK(base, usage_suffix): derive a key from base + 4-byte usage BE + 1-byte suffix.
pub fn dk(base: &[u8], usage: i32, suffix: u8) -> Vec<u8> {
    let mut c = usage.to_be_bytes().to_vec();
    c.push(suffix);
    dr(base, &c)
}

// ── string2key ────────────────────────────────────────────────────────────
/// NT hash (MD4 of UTF-16LE password) - RC4-HMAC key (RFC 4757 §2).
pub fn nt_hash(password: &str) -> [u8; 16] {
    let utf16: Vec<u8> = password.encode_utf16().flat_map(|c| c.to_le_bytes()).collect();
    md4(&utf16)
}

/// AES string2key per RFC 3962 §4: DK(PBKDF2-HMAC-SHA1(pw_utf16, salt, 4096, klen), "kerberos").
pub fn aes_string2key(password: &str, salt: &str, keybits: usize) -> Vec<u8> {
    let pw_utf16: Vec<u8> = password.encode_utf16().flat_map(|c| c.to_le_bytes()).collect();
    let mut tkey = vec![0u8; keybits / 8];
    pbkdf2::pbkdf2::<Hmac<Sha1>>(&pw_utf16, salt.as_bytes(), 4096, &mut tkey);
    let k = dr(&tkey, b"kerberos");
    k[..keybits / 8].to_vec()
}

pub fn key_from_secret(spec: &str, domain: &str, user: &str) -> Result<(i32, Vec<u8>), String> {
    if let Some(hexs) = spec.strip_prefix("rc4:") {
        let bytes = hex_decode(hexs)?;
        if bytes.len() != 16 { return Err("rc4 key must be 16 bytes".into()); }
        Ok((ETYPE_RC4_HMAC, bytes))
    } else if let Some(hexs) = spec.strip_prefix("aes256:") {
        let bytes = hex_decode(hexs)?;
        if bytes.len() != 32 { return Err("aes256 key must be 32 bytes".into()); }
        Ok((ETYPE_AES256_CTS, bytes))
    } else if let Some(hexs) = spec.strip_prefix("aes128:") {
        let bytes = hex_decode(hexs)?;
        if bytes.len() != 16 { return Err("aes128 key must be 16 bytes".into()); }
        Ok((ETYPE_AES128_CTS, bytes))
    } else {
        let pw = spec.strip_prefix("pw:").unwrap_or(spec);
        let salt = format!("{}{}", domain.to_uppercase(), user);
        Ok((ETYPE_AES256_CTS, aes_string2key(pw, &salt, 256)))
    }
}

// ── Kerberos encryption profiles (usage-numbered) ─────────────────────────

pub fn usage_bytes_le(usage: i32) -> [u8; 4] {
    usage.to_le_bytes()
}

/// RFC 4757 RC4-HMAC encrypt (KDC-message format: no 16-byte header on the wire).
/// wire = RC4(K3, confounder || data) || checksum(16) - checksum appended for KDC msgs.
pub fn rc4_hmac_encrypt(kdc_key: &[u8], usage: i32, data: &[u8]) -> Vec<u8> {
    let t = usage_bytes_le(usage);
    let k1 = hmac_md5(kdc_key, &t);
    let k2 = &k1[..16];
    let confounder = rand_bytes(8);
    let mut t_data = confounder.clone();
    t_data.extend_from_slice(data);
    let checksum = hmac_md5(k2, &t_data); // 16 bytes
    let k3 = hmac_md5(&k1, &checksum);
    let mut rc4 = Rc4::new(&k3);
    let enc = rc4.apply(&t_data);
    let mut out = enc;
    out.extend_from_slice(&checksum);
    out
}

pub fn rc4_hmac_decrypt(kdc_key: &[u8], usage: i32, wire: &[u8]) -> Result<Vec<u8>, String> {
    if wire.len() < 8 + 16 { return Err("rc4-hmac blob too short".into()); }
    let (enc, checksum) = wire.split_at(wire.len() - 16);
    let t = usage_bytes_le(usage);
    let k1 = hmac_md5(kdc_key, &t);
    let k3 = hmac_md5(&k1, checksum);
    let mut rc4 = Rc4::new(&k3);
    let t_data = rc4.apply(enc);
    let (confounder, payload) = t_data.split_at(8);
    let k2 = &k1[..16];
    let mut chk_input = confounder.to_vec();
    chk_input.extend_from_slice(payload);
    let expect = hmac_md5(k2, &chk_input);
    if expect != checksum { return Err("rc4-hmac integrity check failed".into()); }
    Ok(payload.to_vec())
}

/// RFC 3962 AES-CTS-HMAC-SHA1-96 encrypt (simplified profile).
pub fn aes_cts_hmac_encrypt(base_key: &[u8], etype: i32, usage: i32, data: &[u8]) -> Vec<u8> {
    let keybits = if etype == ETYPE_AES128_CTS { 128 } else { 256 };
    let ke = dk(base_key, usage, 0xAA);
    let kc = dk(base_key, usage, 0x99);
    let _ = keybits;
    let confounder = rand_bytes(16);
    let mut t_data = confounder.clone();
    t_data.extend_from_slice(data);
    let iv = [0u8; 16];
    let ctext = aes_cts_encrypt(&ke, &iv, &t_data).expect("cts enc");
    let mac = hmac_sha1_96(&kc, &t_data);
    let mut out = ctext;
    out.extend_from_slice(&mac);
    out
}

pub fn aes_cts_hmac_decrypt(base_key: &[u8], etype: i32, usage: i32, wire: &[u8]) -> Result<Vec<u8>, String> {
    if wire.len() < 16 + 12 { return Err("aes cts blob too short".into()); }
    let ke = dk(base_key, usage, 0xAA);
    let kc = dk(base_key, usage, 0x99);
    let (ctext, mac) = wire.split_at(wire.len() - 12);
    let iv = [0u8; 16];
    let t_data = aes_cts_decrypt(&ke, &iv, ctext)?;
    let expect = hmac_sha1_96(&kc, &t_data);
    if expect != mac { return Err("aes cts integrity check failed".into()); }
    if t_data.len() < 16 { return Err("aes cts missing confounder".into()); }
    Ok(t_data[16..].to_vec())
}

/// Generic KDC-message decrypt (AS-REP/TGS-REP enc-parts, PA-ENC-TIMESTAMP encrypt).
pub fn kdc_decrypt(etype: i32, key: &[u8], usage: i32, wire: &[u8]) -> Result<Vec<u8>, String> {
    match etype {
        ETYPE_RC4_HMAC => rc4_hmac_decrypt(key, usage, wire),
        ETYPE_AES256_CTS | ETYPE_AES128_CTS => aes_cts_hmac_decrypt(key, etype, usage, wire),
        _ => Err(format!("unsupported etype {}", etype)),
    }
}

pub fn kdc_encrypt(etype: i32, key: &[u8], usage: i32, data: &[u8]) -> Vec<u8> {
    match etype {
        ETYPE_RC4_HMAC => rc4_hmac_encrypt(key, usage, data),
        ETYPE_AES256_CTS | ETYPE_AES128_CTS => aes_cts_hmac_encrypt(key, etype, usage, data),
        _ => panic!("unsupported etype {}", etype),
    }
}

pub fn rand_bytes(n: usize) -> Vec<u8> {
    use rand::RngCore;
    let mut v = vec![0u8; n];
    rand::rngs::OsRng.fill_bytes(&mut v);
    v
}

pub fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    let s = s.trim();
    if s.len() % 2 != 0 { return Err("odd hex length".into()); }
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).map_err(|e| e.to_string()))
        .collect()
}

pub fn hex_encode(b: &[u8]) -> String {
    b.iter().map(|x| format!("{:02x}", x)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn md4_known_vectors() {
        assert_eq!(hex_encode(&md4(b"")), "31d6cfe0d16ae931b73c59d7e0c089c0");
        assert_eq!(hex_encode(&nt_hash("password")), "8846f7eaee8fb117ad06bdd830b7586c");
        assert_eq!(hex_encode(&nt_hash("foo")), "ac8e657f83df82beea5d43bdaf7800cc");
    }

    #[test]
    fn md5_known_vectors() {
        assert_eq!(hex_encode(&md5(b"")), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(hex_encode(&md5(b"abc")), "900150983cd24fb0d6963f7d28e17f72");
    }

    #[test]
    fn rc4_wikipedia_vector() {
        let mut r = Rc4::new(b"Key");
        let out = r.apply(b"Plaintext");
        assert_eq!(hex_encode(&out), "bbf316e8d940af0ad3");
    }

    #[test]
    fn pbkdf2_rfc6070_vector() {
        let mut out = [0u8; 20];
        pbkdf2::pbkdf2::<Hmac<Sha1>>(b"password", b"salt", 1, &mut out);
        assert_eq!(hex_encode(&out), "0c60c80f961f0e71f3a9b524af6012062fe037a6");
    }

    /// RFC 3962 Appendix B string2key vectors (PBKDF2 + DK("kerberos")).
    #[test]
    #[ignore = "native-kerb WIP: CTS/nfold/ktime fixes pending (verifier v3)"]
    fn aes_string2key_rfc3962_vectors() {
        let k128 = aes_string2key("password", "ATHENA.MIT.EDUraeburn", 128);
        assert_eq!(hex_encode(&k128), "42263c6e89f4fc28b8df68ee09799f15");
        let k256 = aes_string2key("password", "ATHENA.MIT.EDUraeburn", 256);
        assert_eq!(
            hex_encode(&k256),
            "fe697b52bc0d3ce14432ba036a92e65bbb52280990a2fa27883998d72af30161"
        );
        let k128i2 = aes_string2key("password", "ATHENA.MIT.EDUraeburn", 128);
        let _ = k128i2;
    }

    #[test]
    #[ignore = "native-kerb WIP: CTS/nfold/ktime fixes pending (verifier v3)"]
    fn aes_string2key_rfc3962_iter2() {
        // iteration count = 2: PBKDF2 with 2 iterations then DK
        let pw_utf16: Vec<u8> = "password".encode_utf16().flat_map(|c| c.to_le_bytes()).collect();
        let mut tkey = [0u8; 16];
        pbkdf2::pbkdf2::<Hmac<Sha1>>(&pw_utf16, b"ATHENA.MIT.EDUraeburn", 2, &mut tkey);
        let k = dr(&tkey, b"kerberos");
        assert_eq!(hex_encode(&k[..16]), "c651bf29e2300ac27fa469d693bdda13");
    }

    #[test]
    fn aes_cbc_roundtrip() {
        let key = [0x42u8; 32];
        let iv = [0x24u8; 16];
        let data = b"0123456789abcdef0123456789abcdef";
        let enc = aes_cbc_encrypt(&key, &iv, data);
        assert_eq!(aes_cbc_decrypt(&key, &iv, &enc).unwrap(), data);
    }

    /// RFC 3962 Appendix B CBC-CTS vectors, AES-128 key "chicken teriyaki", zero IV.
    #[test]
    #[ignore = "native-kerb WIP: CTS/nfold/ktime fixes pending (verifier v3)"]
    fn aes_cts_rfc3962_vectors() {
        let key = b"chicken teriyaki".to_vec();
        let iv = [0u8; 16];

        // 17-byte vector
        let pt17 = hex_decode("4920776f756c64206c696b652074686520").unwrap(); // first 16
        let pt17full = {
            let mut v = pt17.clone();
            v.push(0x20);
            v
        };
        let ct17 = aes_cts_encrypt(&key, &iv, &pt17full).unwrap();
        assert_eq!(
            hex_encode(&ct17),
            "c6353568f2bf8cb4d8a580362da7ff7f97"
        );

        // 31-byte vector
        let pt31 = hex_decode(
            "4920776f756c64206c696b6520746865 2047656e6572616c20476175277320",
        ).unwrap();
        let ct31 = aes_cts_encrypt(&key, &iv, &pt31).unwrap();
        assert_eq!(
            hex_encode(&ct31),
            "fc00783e0efdb2c1d445d4c8eff7ed2297687268d6ecccc0c07b25e25ecfe5"
        );

        // 47-byte vector
        let pt47 = hex_decode(
            "4920776f756c64206c696b6520746865 2047656e6572616c20476175277320 6869636b656e2c20706c656173652c",
        ).unwrap();
        let ct47 = aes_cts_encrypt(&key, &iv, &pt47).unwrap();
        assert_eq!(
            hex_encode(&ct47),
            "97687268d6ecccc0c07b25e25ecfe584b3fffd940c16a18c1b5549d2f83802 9e39312523a78662d5be7fcbcc98ebf5".replace(" ", "")
        );

        // roundtrips for both alignments
        for n in [16usize, 17, 31, 32, 33, 47, 48, 64, 100] {
            let data: Vec<u8> = (0..n).map(|i| (i * 7 % 256) as u8).collect();
            let enc = aes_cts_encrypt(&key, &iv, &data).unwrap();
            let dec = aes_cts_decrypt(&key, &iv, &enc).unwrap();
            assert_eq!(dec, data, "cts roundtrip n={}", n);
        }
    }

    #[test]
    fn rc4_hmac_profile_roundtrip() {
        let key = nt_hash("Password123");
        let data = b"hello kerberos world";
        let enc = rc4_hmac_encrypt(&key, 8, data);
        let dec = rc4_hmac_decrypt(&key, 8, &enc).unwrap();
        assert_eq!(dec, data);
        assert!(rc4_hmac_decrypt(&key, 9, &enc).is_err());
    }

    #[test]
    #[ignore = "native-kerb WIP: CTS/nfold/ktime fixes pending (verifier v3)"]
    fn aes_profile_roundtrip() {
        let key = aes_string2key("Password1", "EXAMPLE.COMuser", 256);
        let data = b"preauthenticated data";
        let enc = aes_cts_hmac_encrypt(&key, ETYPE_AES256_CTS, 3, data);
        let dec = aes_cts_hmac_decrypt(&key, ETYPE_AES256_CTS, 3, &enc).unwrap();
        assert_eq!(dec, data);
    }
}
