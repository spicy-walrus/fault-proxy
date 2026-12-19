//! Spike step 4: TLS interception with Rama for hosts that have HTTP rules. The phone's TLS is terminated with
//! a certificate issued on the fly from a CA the phone trusts; matching requests are answered locally, the
//! rest are forwarded upstream with Rama's HTTP client (which verifies the real server's certificate).

use std::collections::HashMap;
use std::convert::Infallible;
use std::fmt;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use anyhow::{Context as _, Result, anyhow};
use rama::extensions::{Extensions, ExtensionsRef};
use rama::graceful::WeakScope;
use rama::http::client::EasyHttpWebClient;
use rama::http::layer::map_response_body::MapResponseBodyLayer;
use rama::http::layer::remove_header::{RemoveRequestHeaderLayer, RemoveResponseHeaderLayer};
use rama::http::server::HttpServer;
use rama::http::{Body, Request, Response, StatusCode, Version, header};
use rama::service::service_fn;
use rama::tls::client::TlsClientConfig;
use rama::tls::rustls::dep::rustls::pki_types::pem::PemObject as _;
use rama::tls::rustls::dep::rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rama::tls::rustls::dep::rustls::crypto::aws_lc_rs;
use rama::tls::rustls::dep::rustls::server::{ClientHello, ResolvesServerCert};
use rama::tls::rustls::dep::rustls::sign::CertifiedKey;
use rama::tls::rustls::server::{RustlsServerConfigExt, TlsAcceptorLayer};
use rama::tls::server::TlsServerConfig;
use rama::{Layer, Service};
use rcgen::{BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use crate::{match_http_rule, parse_http_rules};

/// Issues and caches one leaf certificate per host, signed by the CA.
pub struct Mitm {
    issuer: Issuer<'static, KeyPair>,
    ca_der: CertificateDer<'static>,
    cache: Mutex<HashMap<String, Arc<CertifiedKey>>>,
    pub scope: WeakScope,
    pub rules_file: PathBuf,
}

impl fmt::Debug for Mitm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Mitm")
    }
}

/// A new CA for the spike (test use only): private key and certificate in one PEM, mitmproxy's layout.
pub fn generate_ca_pem() -> Result<String> {
    let key = KeyPair::generate()?;
    let mut params = CertificateParams::new(Vec::<String>::new())?;
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.distinguished_name.push(DnType::CommonName, "fault-proxy spike CA (test only)");
    params.distinguished_name.push(DnType::OrganizationName, "fault-proxy");
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign, KeyUsagePurpose::DigitalSignature];
    let now = time::OffsetDateTime::now_utc();
    params.not_before = now - time::Duration::days(1);
    params.not_after = now + time::Duration::days(365);
    let cert = params.self_signed(&key)?;
    Ok(format!("{}{}", key.serialize_pem(), cert.pem()))
}

/// The PEM blocks of a file, each as its own string.
fn pem_blocks(pem: &str) -> Vec<String> {
    pem.split("-----BEGIN ")
        .skip(1)
        .filter_map(|rest| rest.find("-----END ").map(|end| rest[..end].to_string()))
        .filter_map(|body| {
            let label = body.split("-----").next()?.to_string();
            Some(format!("-----BEGIN {body}-----END {label}-----\n"))
        })
        .collect()
}

impl Mitm {
    /// `ca_pem`: one file holding the CA certificate and its private key (mitmproxy's `mitmproxy-ca.pem` layout).
    /// The CA certificate (DER), for phones to download and trust.
    pub fn ca_der(&self) -> &[u8] {
        self.ca_der.as_ref()
    }

    pub fn load(ca_pem: &str, scope: WeakScope, rules_file: PathBuf) -> Result<Self> {
        let blocks = pem_blocks(ca_pem);
        let cert = blocks.iter().find(|b| b.starts_with("-----BEGIN CERTIFICATE")).context("no CA certificate in the PEM")?;
        let key = blocks.iter().find(|b| b.contains("PRIVATE KEY")).context("no CA private key in the PEM")?;
        let key = if key.contains("RSA PRIVATE KEY") {
            KeyPair::from_pem_and_sign_algo(key, &rcgen::PKCS_RSA_SHA256)?
        } else {
            KeyPair::from_pem(key)?
        };
        let ca_der = CertificateDer::from_pem_slice(cert.as_bytes()).map_err(|e| anyhow!("parse CA certificate: {e}"))?;
        let issuer = Issuer::from_ca_cert_pem(cert, key)?;
        Ok(Self { issuer, ca_der, cache: Mutex::default(), scope, rules_file })
    }

    fn issue(&self, host: &str) -> Result<Arc<CertifiedKey>> {
        if let Some(hit) = self.cache.lock().unwrap().get(host) {
            return Ok(hit.clone());
        }
        let leaf_key = KeyPair::generate()?; // ECDSA P-256
        let mut params = CertificateParams::new(vec![host.to_string()])?;
        params.distinguished_name.push(DnType::CommonName, host);
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let now = time::OffsetDateTime::now_utc();
        params.not_before = now - time::Duration::days(1);
        params.not_after = now + time::Duration::days(30); // Apple rejects server certs valid for over 825 days
        let cert = params.signed_by(&leaf_key, &self.issuer)?;
        let signing_key = aws_lc_rs::default_provider()
            .key_provider
            .load_private_key(PrivateKeyDer::Pkcs8(leaf_key.serialize_der().into()))
            .map_err(|e| anyhow!("load leaf key: {e}"))?;
        let certified = Arc::new(CertifiedKey::new(vec![cert.der().clone(), self.ca_der.clone()], signing_key));
        self.cache.lock().unwrap().insert(host.to_string(), certified.clone());
        Ok(certified)
    }
}

impl ResolvesServerCert for Mitm {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let host = hello.server_name()?.to_ascii_lowercase();
        self.issue(&host).map_err(|e| eprintln!("issue cert for {host}: {e:#}")).ok()
    }
}

/// The phone's connection, with the bytes already read (to find the SNI) replayed first.
pub struct PhoneIo<S> {
    inner: S,
    prefix: Vec<u8>,
    pos: usize,
    extensions: Extensions,
}

impl<S> PhoneIo<S> {
    pub fn new(inner: S, prefix: Vec<u8>) -> Self {
        Self { inner, prefix, pos: 0, extensions: Extensions::default() }
    }
}

impl<S> ExtensionsRef for PhoneIo<S> {
    fn extensions(&self) -> &Extensions {
        &self.extensions
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PhoneIo<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        if self.pos < self.prefix.len() {
            let n = (self.prefix.len() - self.pos).min(buf.remaining());
            let start = self.pos;
            buf.put_slice(&self.prefix[start..start + n]);
            self.pos += n;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PhoneIo<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Terminate TLS on `io` and serve HTTP: rule matches answered locally, everything else forwarded to `host`.
pub async fn serve<S>(io: PhoneIo<S>, host: String, mitm: Arc<Mitm>) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let resolver = mitm.clone();
    let tls = TlsServerConfig::new().with_alpn_http_auto().with_modify_rustls_config(move |mut config| {
        config.cert_resolver = resolver.clone();
        Ok(config)
    });
    let handler = {
        let mitm = mitm.clone();
        service_fn(move |req: Request| handle(req, host.clone(), mitm.clone()))
    };
    let http = HttpServer::auto(mitm.scope.clone())
        .service((RemoveRequestHeaderLayer::hop_by_hop(), RemoveResponseHeaderLayer::hop_by_hop()).into_layer(handler));
    TlsAcceptorLayer::new(tls).into_layer(http).serve(io).await.map_err(|e| anyhow!("{e}"))?;
    Ok(())
}

async fn handle(mut req: Request, host: String, mitm: Arc<Mitm>) -> Result<Response, Infallible> {
    let method = req.method().as_str().to_owned();
    let path = req.uri().path_or_root().into_owned();
    let (rules, _) = parse_http_rules(&std::fs::read_to_string(&mitm.rules_file).unwrap_or_default());
    if let Some(status) = match_http_rule(&rules, &host, &method, &path) {
        println!("http {method} {host}{path}  → {status} by rule");
        return Ok(Response::builder()
            .status(status)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(r#"{"error":"injected-fault","by":"fault-proxy"}"#))
            .expect("static response"));
    }
    let target = format!("https://{host}{}", req.uri().request_target());
    *req.uri_mut() = match target.parse() {
        Ok(uri) => uri,
        Err(_) => return Ok(status_only(StatusCode::BAD_REQUEST)),
    };
    let client = MapResponseBodyLayer::new_boxed_streaming_body().into_layer(
        EasyHttpWebClient::connector_builder(mitm.scope.clone())
            .with_default_tcp_connector()
            .with_default_dns_connector()
            .without_proxy_support()
            .with_tls_support_using_rustls_and_default_http_version(TlsClientConfig::default_http(), Version::HTTP_11)
            .with_default_http_connector()
            .without_connection_pool()
            .build_client(),
    );
    match client.serve(req).await {
        Ok(resp) => {
            println!("http {method} {host}{path}  → {} forwarded", resp.status().as_u16());
            Ok(resp)
        }
        Err(e) => {
            println!("http {method} {host}{path}  → 502 (upstream error: {e})");
            Ok(status_only(StatusCode::BAD_GATEWAY))
        }
    }
}

fn status_only(status: StatusCode) -> Response {
    Response::builder().status(status).body(Body::empty()).expect("static response")
}
