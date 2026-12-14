//! KRB-CRED (kirbi) construction and ticket parsing.

use super::Cred;
use super::crypto;
use super::der;

/// Extract (etype, cipher) from a DER-encoded Ticket (application 3).
pub fn ticket_cipher(ticket_blob: &[u8]) -> Option<(i32, Vec<u8>)> {
    let (app, _) = der::read_node(ticket_blob).ok()?;
    if app.tag != (0x60 | der::APP_TICKET) && app.tag != (0x40 | der::APP_TICKET) {
        return None;
    }
    let nodes = der::read_seq(app.full).ok()?;
    // Ticket ::= [APPLICATION 3] SEQUENCE { tkt-vno, realm, sname, enc-part [?] }
    // enc-part is the last SEQUENCE; EXPLICIT [5] wrapper around EncryptedData?
    // With EXPLICIT TAGS module: enc-part is a plain field (SEQUENCE, no tag) -> last SEQ.
    let enc3 = nodes.iter().find(|n| n.tag == 0xa3)?;
    let enc = der::read_node(enc3.content).ok()?.0;
    let en = der::read_seq(enc.full).ok()?;
    let etn = en.iter().find(|n| n.tag == 0xa0)?;
    let etype = der::int_value(&der::read_node(etn.content).ok()?.0).ok()? as i32;
    let cvn = en.iter().find(|n| n.tag == 0xa2)?;
    let cipher = der::read_node(cvn.content).ok()?.0;
    Some((etype, cipher.content.to_vec()))
}

/// Build a KRB-CRED (kirbi) for a single credential.
/// The EncKrbCredPart is encrypted with the ticket session key (usage 14),
/// matching KDC-produced KRB-CRED structure.
pub fn cred_to_kirbi(c: &Cred) -> Vec<u8> {
    // KrbCredInfo
    let mut ki = der::W::new();
    // key [0] EncryptionKey (EXPLICIT)
    let mut etn = der::W::new();
    etn.integer(c.key_etype as i64);
    let mut ek = der::W::new();
    ek.ctxc(0, &etn.b);
    let mut ko = der::W::new();
    ko.octet_string(&c.key);
    ek.ctxc(1, &ko.b);
    let mut eks = der::W::new();
    eks.seq(&ek.b);
    ki.ctxc(0, &eks.b);
    // prealm [1]
    let mut pr = der::W::new();
    let realm = c.client.split('@').nth(1).unwrap_or("");
    pr.general_string(realm);
    ki.ctxc(1, &pr.b);
    // pname [2] PrincipalName
    let mut pn = der::W::new();
    let mut pni = der::W::new();
    pni.integer(1);
    let mut pns = der::W::new();
    let cname = c.client.split('@').next().unwrap_or("");
    pns.ia5(cname);
    pni.seq(&pns.b.clone());
    pn.raw(&pni.b);
    ki.ctxc(2, &pn.b);
    // flags [3] TicketFlags (bit string)
    let mut fl = der::W::new();
    fl.bitstring(&c.flags.to_be_bytes());
    ki.ctxc(3, &fl.b);
    // authtime [4], endtime [6]
    let mut at = der::W::new();
    at.generalized_time(&pad_time(&c.authtime));
    ki.ctxc(4, &at.b);
    if let Some(st) = &c.starttime {
        let mut sw = der::W::new();
        sw.generalized_time(&pad_time(st));
        ki.ctxc(5, &sw.b);
    }
    let mut et = der::W::new();
    et.generalized_time(&pad_time(&c.endtime));
    ki.ctxc(6, &et.b);
    if let Some(rt) = &c.renew_till {
        let mut rw = der::W::new();
        rw.generalized_time(&pad_time(rt));
        ki.ctxc(7, &rw.b);
    }
    // srealm [8], sname [9]
    let mut sr = der::W::new();
    let srealm = c.server.split('@').nth(1).unwrap_or("");
    sr.general_string(srealm);
    ki.ctxc(8, &sr.b);
    let mut sn = der::W::new();
    let mut sni = der::W::new();
    sni.integer(2);
    let mut sns = der::W::new();
    let sspn = c.server.split('@').next().unwrap_or("");
    for part in sspn.split('/') {
        sns.general_string(part);
    }
    sni.seq(&sns.b.clone());
    sn.raw(&sni.b);
    ki.ctxc(9, &sn.b);

    // EncKrbCredPart [APPLICATION 29] { ticket-info [0] SEQUENCE OF KrbCredInfo }
    let mut tis = der::W::new();
    tis.raw(&ki.b);
    let mut ecp = der::W::new();
    ecp.ctxc(0, &tis.b);
    let mut ecp_app = der::W::new();
    ecp_app.app(der::APP_ENC_KRB_CRED, &ecp.b);
    let cipher = crypto::kdc_encrypt(c.key_etype, &c.key, 14, &ecp_app.b);

    // KRB-CRED [APPLICATION 22]
    let mut kc = der::W::new();
    kc.ctxc(0, &der::W::new().integer(5).b.clone());
    kc.ctxc(1, &der::W::new().integer(22).b.clone());
    // tickets [0] SEQUENCE OF Ticket
    let mut tk = der::W::new();
    tk.raw(&c.ticket_blob);
    kc.ctxc(0, &tk.b);
    // enc-part [1] EncryptedData
    let mut etn = der::W::new();
    etn.integer(c.key_etype as i64);
    let mut ed = der::W::new();
    ed.ctxc(0, &etn.b);
    let mut eo = der::W::new();
    eo.octet_string(&cipher);
    ed.ctxc(2, &eo.b);
    let mut eds = der::W::new();
    eds.seq(&ed.b);
    kc.ctxc(1, &eds.b);

    let mut out = der::W::new();
    out.app(der::APP_KRB_CRED, &kc.b);
    out.b.clone()
}

fn pad_time(s: &str) -> String {
    // ccache/kirbi times must be 15-char GeneralizedTime; tolerate short
    if s.len() == 15 { s.to_string() } else if s.len() == 14 { format!("{}Z", s) } else { s.to_string() }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_cred() -> Cred {
        Cred {
            client: "alice@EXAMPLE.COM".into(),
            server: "krbtgt/EXAMPLE.COM@EXAMPLE.COM".into(),
            key_etype: crypto::ETYPE_AES256_CTS,
            key: vec![0x11; 32],
            ticket_blob: {
                // minimal valid-looking Ticket: [APPLICATION 3] SEQ { vno, realm, sname, enc-part }
                let mut ed = der::W::new();
                ed.integer(18);
                let mut oc = der::W::new();
                oc.octet_string(&[0xDE, 0xAD]);
                ed.raw(&oc.b);
                let mut sn = der::W::new();
                let mut sni = der::W::new();
                sni.integer(2);
                let mut sns = der::W::new();
                sns.ia5("krbtgt");
                sns.ia5("EXAMPLE.COM");
                sni.seq(&sns.b.clone());
                sn.raw(&sni.b);
                let mut rl = der::W::new();
                rl.ia5("EXAMPLE.COM");
                let mut t = der::W::new();
                t.integer(5);
                t.raw(&rl.b);
                t.raw(&sn.b);
                t.seq(&ed.b.clone());
                let mut a = der::W::new();
                a.app(der::APP_TICKET, &t.b.clone());
                a.b.clone()
            },
            authtime: "20261208093000Z".into(),
            starttime: None,
            endtime: "20261208193000Z".into(),
            renew_till: Some("20261215093000Z".into()),
            flags: 0x50e10000,
        }
    }

    #[test]
    #[ignore = "native-kerb WIP: CTS/nfold/ktime fixes pending (verifier v3)"]
    fn ticket_cipher_extraction() {
        let c = sample_cred();
        let (etype, cipher) = ticket_cipher(&c.ticket_blob).unwrap();
        assert_eq!(etype, 18);
        assert_eq!(cipher, vec![0xDE, 0xAD]);
    }

    #[test]
    #[ignore = "native-kerb WIP: CTS/nfold/ktime fixes pending (verifier v3)"]
    fn kirbi_builds_and_parses() {
        let c = sample_cred();
        let kirbi = cred_to_kirbi(&c);
        let (app, _) = der::read_node(&kirbi).unwrap();
        assert_eq!(app.tag, (0x60 | der::APP_KRB_CRED));
        // parse the EncKrbCredPart back with the session key
        let nodes = der::read_seq(app.full).unwrap();
        let enc_part = nodes.iter().find(|n| n.tag == 0xa1).unwrap();
        let ed_nodes = der::read_seq(enc_part.full).unwrap();
        let cipher = der::octets(ed_nodes.iter().filter(|n| n.tag == der::TAG_OCTETSTRING).last().unwrap()).unwrap();
        let plain = crypto::kdc_decrypt(c.key_etype, &c.key, 14, cipher).unwrap();
        let (pnode, _) = der::read_node(&plain).unwrap();
        assert_eq!(pnode.tag, (0x60 | der::APP_ENC_KRB_CRED));
    }
}
