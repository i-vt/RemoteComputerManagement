// Minimal TLS client-auth probe: does a bare rustls client with the panel's
// client cert complete the handshake against the live server? Decisive test
// for the new-agent client-auth stall.
#[tokio::main(flavor = "current_thread")]
async fn main() {
    let ca = include_bytes!("/opt/rcm/certs/ca.crt");
    let client_cert = include_bytes!("/opt/rcm/certs/client.crt");
    let client_key = include_bytes!("/opt/rcm/certs/client.key.der");

    let cfg = rcm::pki::create_client_config(ca, client_cert, client_key).expect("client config");
    let connector = tokio_rustls::TlsConnector::from(std::sync::Arc::new(cfg));

    let stream = tokio::net::TcpStream::connect("38.60.247.75:4443").await.expect("tcp connect");
    let domain = rustls::pki_types::ServerName::try_from("38.60.247.75".to_string()).unwrap();
    match connector.connect(domain, stream).await {
        Ok(_) => println!("PROBE_OK handshake completed with client auth"),
        Err(e) => println!("PROBE_FAIL {}", e),
    }
}
