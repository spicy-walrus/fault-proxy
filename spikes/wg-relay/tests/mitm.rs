//! The interception path, offline: a TLS client that trusts only a throwaway CA connects (through an in-memory
//! pipe) with SNI api.example.com; a rule answers its request without any upstream.

use std::sync::Arc;

use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_rustls::rustls::{self, pki_types::ServerName};
use wg_relay::mitm::{Mitm, PhoneIo, serve};

#[tokio::test]
async fn rule_is_served_through_intercepted_tls() {
    // A throwaway CA, written in the same layout as mitmproxy's (key and certificate in one PEM).
    let ca_key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_cert = params.self_signed(&ca_key).unwrap();
    let pem = format!("{}{}", ca_key.serialize_pem(), ca_cert.pem());

    let dir = std::env::temp_dir().join(format!("wg-relay-mitm-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let rules = dir.join("http-rules");
    std::fs::write(&rules, "api.example.com GET /v1/bills 503\n").unwrap();

    let scope = rama::graceful::Scope::new();
    let mitm = Arc::new(Mitm::load(&pem, scope.clone_weak(), rules).unwrap());
    let (phone_side, server_side) = tokio::io::duplex(64 * 1024);
    let server = tokio::spawn(serve(PhoneIo::new(server_side, Vec::new()), "api.example.com".into(), mitm));

    let mut roots = rustls::RootCertStore::empty();
    roots.add(ca_cert.der().clone()).unwrap();
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let mut tls = connector
        .connect(ServerName::try_from("api.example.com").unwrap(), phone_side)
        .await
        .expect("handshake: the leaf must chain to the CA and name the host");
    tls.write_all(b"GET /v1/bills?page=2 HTTP/1.1\r\nHost: api.example.com\r\nConnection: close\r\n\r\n").await.unwrap();
    let mut response = String::new();
    tls.read_to_string(&mut response).await.ok();

    assert!(response.starts_with("HTTP/1.1 503"), "got: {response}");
    assert!(response.contains(r#"{"error":"injected-fault","by":"fault-proxy"}"#));
    server.abort();
    std::fs::remove_dir_all(dir).ok();
}

#[test]
fn generated_ca_loads_and_issues() {
    let scope = rama::graceful::Scope::new();
    let mitm = Mitm::load(&wg_relay::mitm::generate_ca_pem().unwrap(), scope.clone_weak(), "/nonexistent".into()).unwrap();
    assert!(!mitm.ca_der().is_empty());
}
