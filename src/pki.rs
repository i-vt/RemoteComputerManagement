use tokio_rustls::rustls;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::io::BufReader;
use std::sync::Arc;

// All RCM private keys are PKCS#8 DER (gen_certs.sh converts every key with
// `openssl pkcs8 -topk8 -nocrypt`), so wrap them directly as Pkcs8.

pub fn create_client_config(
    ca_bytes: &[u8],
    client_cert_bytes: &[u8],
    client_key_bytes: &[u8]
) -> Result<rustls::ClientConfig, Box<dyn std::error::Error>> {

    let mut root_store = rustls::RootCertStore::empty();
    for cert in rustls_pemfile::certs(&mut BufReader::new(ca_bytes)) {
        root_store.add(cert?)?;
    }

    let certs: Vec<CertificateDer<'static>> =
        rustls_pemfile::certs(&mut BufReader::new(client_cert_bytes))
            .collect::<Result<_, _>>()?;

    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(client_key_bytes.to_vec()));

    // rustls 0.23: builder() already carries safe defaults
    // (with_safe_defaults() was removed).
    let config = rustls::ClientConfig::builder()
        .with_root_certificates(root_store)
        .with_client_auth_cert(certs, key)?;

    Ok(config)
}

pub fn create_server_config(
    server_cert: &[u8],
    server_key: &[u8],
    ca_cert: &[u8]
) -> Result<rustls::ServerConfig, Box<dyn std::error::Error>> {
    // Historic behavior: the TLS listener has always required a client
    // certificate signed by the pinned private CA. Keep that as the default.
    create_server_config_with_auth(server_cert, server_key, ca_cert, true)
}

/// Build the server TLS config with an explicit client-certificate policy.
///
/// require_client_cert = true -> mTLS: the client must present a certificate
/// chaining to the pinned CA, or the TLS
/// handshake is rejected before any protocol
/// byte is exchanged.
/// require_client_cert = false -> server-auth only (no client cert requested).
pub fn create_server_config_with_auth(
    server_cert: &[u8],
    server_key: &[u8],
    ca_cert: &[u8],
    require_client_cert: bool,
) -> Result<rustls::ServerConfig, Box<dyn std::error::Error>> {

    let certs: Vec<CertificateDer<'static>> =
        rustls_pemfile::certs(&mut BufReader::new(server_cert))
            .collect::<Result<_, _>>()?;

    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(server_key.to_vec()));

    let builder = rustls::ServerConfig::builder();
    let config = if require_client_cert {
        let mut roots = rustls::RootCertStore::empty();
        for cert in rustls_pemfile::certs(&mut BufReader::new(ca_cert)) {
            roots.add(cert?)?;
        }

        // rustls 0.23 removed AllowAnyAuthenticatedClient; WebPkiClientVerifier
        // with an empty CRL set is the equivalent: authenticate any client whose
        // chain builds to a pinned CA root.
        let verifier = rustls::server::WebPkiClientVerifier::builder(Arc::new(roots)).build()?;
        builder
            .with_client_cert_verifier(verifier)
            .with_single_cert(certs, key)?
    } else {
        builder
            .with_no_client_auth()
            .with_single_cert(certs, key)?
    };

    Ok(config)
}
