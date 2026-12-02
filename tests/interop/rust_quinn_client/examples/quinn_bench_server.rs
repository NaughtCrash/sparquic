use std::fs;
use std::net::SocketAddr;
use std::sync::Arc;

use quinn::crypto::rustls::QuicServerConfig;
use quinn::{Endpoint, ServerConfig, TransportConfig};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

const ECHO_PREFIX: &[u8] = b"QUIC ECHO: ";

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mut cert_der_path = String::new();
    let mut key_der_path = String::new();
    let mut port: u16 = 4439;
    let mut i = 1;
    while i + 1 < args.len() {
        match args[i].as_str() {
            "--cert-der" => cert_der_path = args[i + 1].clone(),
            "--key-der" => key_der_path = args[i + 1].clone(),
            "--port" => port = args[i + 1].parse().expect("valid port"),
            _ => {}
        }
        i += 2;
    }

    let cert_bytes = fs::read(&cert_der_path).expect("read cert der");
    let key_bytes = fs::read(&key_der_path).expect("read key pkcs8 der");
    let certs = vec![CertificateDer::from(cert_bytes)];
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_bytes));

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut tls_cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3")
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .expect("valid cert/key");
    tls_cfg.alpn_protocols = vec![b"spark-quic".to_vec(), b"hq-interop".to_vec()];
    tls_cfg.max_early_data_size = u32::MAX;

    let mut transport = TransportConfig::default();
    transport.max_concurrent_bidi_streams(64u32.into());
    transport.max_concurrent_uni_streams(64u32.into());

    let mut server_cfg =
        ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls_cfg).expect("cfg")));
    server_cfg.transport_config(Arc::new(transport));

    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let endpoint = Endpoint::server(server_cfg, addr).expect("bind quinn server");
    println!("Rust quinn server listening on 127.0.0.1:{port}");

    while let Some(incoming) = endpoint.accept().await {
        tokio::spawn(async move {
            if let Ok(conn) = incoming.await {
                while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                    tokio::spawn(async move {
                        if let Ok(data) = recv.read_to_end(256 * 1024).await {
                            let mut out = Vec::with_capacity(ECHO_PREFIX.len() + data.len());
                            out.extend_from_slice(ECHO_PREFIX);
                            out.extend_from_slice(&data);
                            let _ = send.write_all(&out).await;
                            let _ = send.finish();
                        }
                    });
                }
            }
        });
    }
}
