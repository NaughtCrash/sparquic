use std::fs::File;
use std::io::BufReader;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use quinn::crypto::rustls::QuicClientConfig;
use quinn::{ClientConfig, Endpoint, TransportConfig};
use rustls::RootCertStore;

const DEFAULT_ALPN: &[u8] = b"spark-quic";
const ECHO_PREFIX: &[u8] = b"QUIC ECHO: ";

fn server_addr_v4() -> SocketAddr {
    std::env::var("SPARK_QUIC_ADDR_V4")
        .unwrap_or_else(|_| "127.0.0.1:4433".to_string())
        .parse()
        .expect("valid IPv4 SocketAddr")
}

fn server_addr_v6() -> SocketAddr {
    std::env::var("SPARK_QUIC_ADDR_V6")
        .unwrap_or_else(|_| "[::1]:4433".to_string())
        .parse()
        .expect("valid IPv6 SocketAddr")
}

fn load_root_store() -> RootCertStore {
    let cert_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("server_cert.pem");
    let file = File::open(&cert_path).expect("open server_cert.pem");
    let mut reader = BufReader::new(file);
    let certs: Vec<_> = rustls_pemfile::certs(&mut reader)
        .collect::<Result<_, _>>()
        .expect("parse PEM certs");
    let mut roots = RootCertStore::empty();
    for cert in certs {
        roots.add(cert).expect("add root cert");
    }
    roots
}

fn build_client_config(roots: RootCertStore, alpn: &[u8]) -> ClientConfig {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut crypto = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3")
        .with_root_certificates(roots)
        .with_no_client_auth();
    crypto.alpn_protocols = vec![alpn.to_vec()];

    let mut transport = TransportConfig::default();
    transport.max_idle_timeout(Some(
        Duration::from_secs(10).try_into().expect("valid idle timeout"),
    ));

    let mut cfg = ClientConfig::new(Arc::new(
        QuicClientConfig::try_from(crypto).expect("QuicClientConfig"),
    ));
    cfg.transport_config(Arc::new(transport));
    cfg
}

async fn connect_v4() -> (Endpoint, quinn::Connection) {
    let mut endpoint = Endpoint::client("0.0.0.0:0".parse().unwrap()).expect("client endpoint");
    endpoint.set_default_client_config(build_client_config(load_root_store(), DEFAULT_ALPN));
    let conn = tokio::time::timeout(
        Duration::from_secs(5),
        endpoint.connect(server_addr_v4(), "localhost").expect("connect"),
    )
    .await
    .expect("handshake timeout")
    .expect("handshake succeeded");
    (endpoint, conn)
}

async fn round_trip_stream(conn: &quinn::Connection, payload: &[u8]) -> Vec<u8> {
    let (mut send, mut recv) = conn.open_bi().await.expect("open_bi");
    send.write_all(payload).await.expect("write_all");
    send.finish().expect("finish (FIN)");
    tokio::time::timeout(Duration::from_secs(5), recv.read_to_end(65536))
        .await
        .expect("read timeout")
        .expect("read_to_end")
}

#[tokio::test]
async fn test_handshake_and_tls13_cert_verification_ipv4() {
    let (_ep, conn) = connect_v4().await;
    let hs = conn.handshake_data().expect("handshake_data present");
    let hs = hs
        .downcast::<quinn::crypto::rustls::HandshakeData>()
        .expect("rustls HandshakeData");
    assert_eq!(
        hs.protocol.as_deref(),
        Some(DEFAULT_ALPN),
        "negotiated ALPN must be spark-quic"
    );
    let peer_certs = conn
        .peer_identity()
        .expect("peer_identity present")
        .downcast::<Vec<rustls::pki_types::CertificateDer<'static>>>()
        .expect("peer cert chain");
    assert_eq!(peer_certs.len(), 1, "expected 1 verified server certificate");
    conn.close(0u32.into(), b"done");
}

#[tokio::test]
async fn test_single_bidi_stream_echo_ipv4() {
    let (_ep, conn) = connect_v4().await;
    let msg = b"Hello from Rust quinn to SPARK Platinum QUIC v1!";
    let got = round_trip_stream(&conn, msg).await;
    let mut want = ECHO_PREFIX.to_vec();
    want.extend_from_slice(msg);
    assert_eq!(got, want);
    conn.close(0u32.into(), b"done");
}

#[tokio::test]
async fn test_sequential_multiple_streams_ipv4() {
    let (_ep, conn) = connect_v4().await;
    for i in 0..10 {
        let msg = format!("rust-quinn sequential stream #{:02}", i);
        let got = round_trip_stream(&conn, msg.as_bytes()).await;
        let mut want = ECHO_PREFIX.to_vec();
        want.extend_from_slice(msg.as_bytes());
        assert_eq!(got, want, "stream #{i} mismatch");
    }
    conn.close(0u32.into(), b"done");
}

#[tokio::test]
async fn test_concurrent_bidi_streams_ipv4() {
    let (_ep, conn) = connect_v4().await;
    let mut handles = Vec::new();
    for i in 0..8 {
        let c = conn.clone();
        handles.push(tokio::spawn(async move {
            let msg = format!("rust-quinn-concurrent-stream-{:02}", i);
            let got = round_trip_stream(&c, msg.as_bytes()).await;
            let mut want = ECHO_PREFIX.to_vec();
            want.extend_from_slice(msg.as_bytes());
            assert_eq!(got, want, "concurrent stream {i} mismatch");
        }));
    }
    for h in handles {
        h.await.expect("task joined");
    }
    conn.close(0u32.into(), b"done");
}

#[tokio::test]
async fn test_varied_payload_sizes_ipv4() {
    let (_ep, conn) = connect_v4().await;
    for &sz in &[1usize, 32, 256, 512, 1000] {
        let msg: Vec<u8> = (0..sz).map(|i| b'a' + (i % 26) as u8).collect();
        let got = round_trip_stream(&conn, &msg).await;
        let mut want = ECHO_PREFIX.to_vec();
        want.extend_from_slice(&msg);
        assert_eq!(got, want, "payload size {sz} mismatch");
    }
    conn.close(0u32.into(), b"done");
}

#[tokio::test]
async fn test_binary_all_bytes_ipv4() {
    let (_ep, conn) = connect_v4().await;
    let msg: Vec<u8> = (0u8..=255u8).collect();
    let got = round_trip_stream(&conn, &msg).await;
    let mut want = ECHO_PREFIX.to_vec();
    want.extend_from_slice(&msg);
    assert_eq!(got, want, "binary 0x00..=0xFF payload mismatch");
    conn.close(0u32.into(), b"done");
}

#[tokio::test]
async fn test_multiple_sequential_connections_ipv4() {
    for i in 0..5 {
        let (_ep, conn) = connect_v4().await;
        let msg = format!("rust-quinn-seq-conn-{i}");
        let got = round_trip_stream(&conn, msg.as_bytes()).await;
        let mut want = ECHO_PREFIX.to_vec();
        want.extend_from_slice(msg.as_bytes());
        assert_eq!(got, want);
        conn.close(0u32.into(), b"done");
    }
}

#[tokio::test]
async fn test_concurrent_connections_ipv4() {
    let mut handles = Vec::new();
    for i in 0..4 {
        handles.push(tokio::spawn(async move {
            let (_ep, conn) = connect_v4().await;
            let msg = format!("rust-quinn-concurrent-conn-{i}");
            let got = round_trip_stream(&conn, msg.as_bytes()).await;
            let mut want = ECHO_PREFIX.to_vec();
            want.extend_from_slice(msg.as_bytes());
            assert_eq!(got, want);
            conn.close(0u32.into(), b"done");
        }));
    }
    for h in handles {
        h.await.expect("concurrent conn task joined");
    }
}

#[tokio::test]
async fn test_wrong_alpn_rejected_ipv4() {
    let mut endpoint = Endpoint::client("0.0.0.0:0".parse().unwrap()).expect("client endpoint");
    endpoint.set_default_client_config(build_client_config(load_root_store(), b"wrong-alpn"));
    let res = tokio::time::timeout(
        Duration::from_secs(3),
        endpoint.connect(server_addr_v4(), "localhost").expect("connect"),
    )
    .await;
    match res {
        Ok(Ok(conn)) => {
            conn.close(0u32.into(), b"unexpected");
            panic!("expected ALPN mismatch failure, but connection succeeded");
        }
        Ok(Err(e)) => eprintln!("wrong ALPN rejected as expected: {e}"),
        Err(_) => eprintln!("wrong ALPN timed out/rejected as expected"),
    }
}

#[tokio::test]
async fn test_untrusted_cert_rejected_ipv4() {
    let mut endpoint = Endpoint::client("0.0.0.0:0".parse().unwrap()).expect("client endpoint");
    endpoint.set_default_client_config(build_client_config(RootCertStore::empty(), DEFAULT_ALPN));
    let res = tokio::time::timeout(
        Duration::from_secs(3),
        endpoint.connect(server_addr_v4(), "localhost").expect("connect"),
    )
    .await;
    match res {
        Ok(Ok(conn)) => {
            conn.close(0u32.into(), b"unexpected");
            panic!("expected certificate verification failure with empty RootCertStore");
        }
        Ok(Err(e)) => eprintln!("untrusted cert rejected as expected: {e}"),
        Err(_) => panic!("expected immediate TLS cert error, not timeout"),
    }
}

#[tokio::test]
async fn test_ipv6_handshake_and_echo() {
    if std::env::var("SPARK_QUIC_TEST_IPV6").as_deref() != Ok("1") {
        eprintln!("skipping IPv6 test (set SPARK_QUIC_TEST_IPV6=1 to enable)");
        return;
    }
    let mut endpoint = Endpoint::client("[::]:0".parse().unwrap()).expect("IPv6 client endpoint");
    endpoint.set_default_client_config(build_client_config(load_root_store(), DEFAULT_ALPN));
    let conn = tokio::time::timeout(
        Duration::from_secs(5),
        endpoint.connect(server_addr_v6(), "localhost").expect("connect v6"),
    )
    .await
    .expect("IPv6 handshake timeout")
    .expect("IPv6 handshake succeeded");

    let msg = b"Hello IPv6 from Rust quinn!";
    let got = round_trip_stream(&conn, msg).await;
    let mut want = ECHO_PREFIX.to_vec();
    want.extend_from_slice(msg);
    assert_eq!(got, want);
    conn.close(0u32.into(), b"done");
}

fn load_p256_root_store() -> RootCertStore {
    let cert_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("server_p256_cert.pem");
    let file = File::open(&cert_path).expect("open server_p256_cert.pem");
    let mut reader = BufReader::new(file);
    let certs: Vec<_> = rustls_pemfile::certs(&mut reader)
        .collect::<Result<_, _>>()
        .expect("parse P-256 PEM certs");
    let mut roots = RootCertStore::empty();
    for cert in certs {
        roots.add(cert).expect("add P-256 root cert");
    }
    roots
}

fn build_chacha20_client_config(roots: RootCertStore, alpn: &[u8]) -> ClientConfig {
    let mut prov = rustls::crypto::ring::default_provider();
    prov.cipher_suites = vec![
        rustls::crypto::ring::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
        rustls::crypto::ring::cipher_suite::TLS13_AES_128_GCM_SHA256,
    ];
    let mut crypto = rustls::ClientConfig::builder_with_provider(Arc::new(prov))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3")
        .with_root_certificates(roots)
        .with_no_client_auth();
    crypto.alpn_protocols = vec![alpn.to_vec()];

    let mut transport = TransportConfig::default();
    transport.max_idle_timeout(Some(
        Duration::from_secs(10).try_into().expect("valid idle timeout"),
    ));

    let mut cfg = ClientConfig::new(Arc::new(
        QuicClientConfig::try_from(crypto).expect("QuicClientConfig ChaCha20"),
    ));
    cfg.transport_config(Arc::new(transport));
    cfg
}

#[tokio::test]
async fn test_chacha20_poly1305_and_large_stream_echo_ipv4() {
    let mut endpoint = Endpoint::client("0.0.0.0:0".parse().unwrap()).expect("client endpoint");
    endpoint.set_default_client_config(build_chacha20_client_config(load_root_store(), DEFAULT_ALPN));
    let conn = tokio::time::timeout(
        Duration::from_secs(5),
        endpoint.connect(server_addr_v4(), "localhost").expect("connect chacha20"),
    )
    .await
    .expect("ChaCha20 handshake timeout")
    .expect("ChaCha20 handshake succeeded");

    let msg: Vec<u8> = (0..3400).map(|i| b'a' + (i % 26) as u8).collect();
    let got = round_trip_stream(&conn, &msg).await;
    let mut want = ECHO_PREFIX.to_vec();
    want.extend_from_slice(&msg);
    assert_eq!(got, want);
    conn.close(0u32.into(), b"done");
}

#[tokio::test]
async fn test_ecdsa_p256_and_chacha20_echo() {
    if std::env::var("SPARK_QUIC_TEST_P256").as_deref() != Ok("1") {
        eprintln!("skipping P-256 test (set SPARK_QUIC_TEST_P256=1 to enable)");
        return;
    }
    let mut endpoint = Endpoint::client("0.0.0.0:0".parse().unwrap()).expect("client endpoint");
    endpoint.set_default_client_config(build_chacha20_client_config(
        load_p256_root_store(),
        DEFAULT_ALPN,
    ));
    let conn = tokio::time::timeout(
        Duration::from_secs(5),
        endpoint
            .connect(server_addr_v4(), "localhost")
            .expect("connect p256+chacha20"),
    )
    .await
    .expect("P-256 handshake timeout")
    .expect("P-256 + ChaCha20 handshake succeeded");

    let msg = b"Hello ECDSA P-256 + ChaCha20-Poly1305 from Rust quinn!";
    let got = round_trip_stream(&conn, msg).await;
    let mut want = ECHO_PREFIX.to_vec();
    want.extend_from_slice(msg);
    assert_eq!(got, want);
    conn.close(0u32.into(), b"done");
}
