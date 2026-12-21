//! The certificate authority: one per machine, kept in a 0600 file. Issues and caches a leaf per host for TLS
//! interception (decision 0005: rcgen behind a rustls certificate resolver).

use std::collections::HashMap;
use std::fmt;
use std::path::Path;
use std::sync::{Arc, Mutex};

use anyhow::{Context as _, Result, anyhow};
use rama::tls::rustls::dep::rustls::crypto::aws_lc_rs;
use rama::tls::rustls::dep::rustls::pki_types::pem::PemObject as _;
use rama::tls::rustls::dep::rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rama::tls::rustls::dep::rustls::server::{ClientHello, ResolvesServerCert};
use rama::tls::rustls::dep::rustls::sign::CertifiedKey;
use rcgen::{BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose};

pub struct Ca {
    issuer: Issuer<'static, KeyPair>,
    der: CertificateDer<'static>,
    /// Leaves by host, with when they were issued.
    cache: Mutex<HashMap<String, (std::time::SystemTime, Arc<CertifiedKey>)>>,
}

/// Leaves live 30 days; a daemon that runs longer issues a new one well before the old one expires.
const LEAF_REFRESH: std::time::Duration = std::time::Duration::from_secs(20 * 24 * 3600);

fn fresh(issued: std::time::SystemTime, now: std::time::SystemTime) -> bool {
    now.duration_since(issued).is_ok_and(|age| age < LEAF_REFRESH)
}

impl fmt::Debug for Ca {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Ca")
    }
}

/// A new CA: private key and certificate in one PEM (the same layout as mitmproxy's `mitmproxy-ca.pem`).
pub fn generate_pem(common_name: &str) -> Result<String> {
    let key = KeyPair::generate()?;
    let mut params = CertificateParams::new(Vec::<String>::new())?;
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.distinguished_name.push(DnType::CommonName, common_name);
    params.distinguished_name.push(DnType::OrganizationName, "fault-proxy");
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign, KeyUsagePurpose::DigitalSignature];
    let now = time::OffsetDateTime::now_utc();
    params.not_before = now - time::Duration::days(1);
    params.not_after = now + time::Duration::days(365);
    Ok(format!("{}{}", key.serialize_pem(), params.self_signed(&key)?.pem()))
}

/// A per-CA name. Android files a user CA under the hash of its subject, so two CAs with one name would
/// share a file on a device and the second install would replace the first.
fn unique_common_name() -> Result<String> {
    use std::io::Read as _;
    let mut bytes = [0u8; 4];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(format!("fault-proxy CA (test only) {}", hex::encode(bytes)))
}

/// The first certificate block of a PEM file (one that also holds a private key gives only the certificate).
pub fn pem_certificate(pem: &str) -> Option<String> {
    pem_blocks(pem).into_iter().find(|b| b.starts_with("-----BEGIN CERTIFICATE"))
}

/// A DER certificate as PEM text (64-character lines).
pub fn der_to_pem(der: &[u8]) -> String {
    use base64::Engine as _;
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    let lines: Vec<&str> = b64.as_bytes().chunks(64).filter_map(|c| std::str::from_utf8(c).ok()).collect();
    format!("-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n", lines.join("\n"))
}

/// The first certificate in a PEM file, as DER (e.g. another proxy's CA, to trust upstream).
pub fn pem_certificate_der(pem: &str) -> Result<Vec<u8>> {
    let cert = pem_certificate(pem).context("no certificate")?;
    Ok(CertificateDer::from_pem_slice(cert.as_bytes()).map_err(|e| anyhow!("parse certificate: {e}"))?.to_vec())
}

fn pem_blocks(pem: &str) -> Vec<String> {
    pem.split("-----BEGIN ")
        .skip(1)
        .filter_map(|rest| {
            let end = rest.find("-----END ")?;
            let body = &rest[..end];
            let label = body.split("-----").next()?;
            Some(format!("-----BEGIN {body}-----END {label}-----\n"))
        })
        .collect()
}

impl Ca {
    pub fn from_pem(pem: &str) -> Result<Self> {
        let blocks = pem_blocks(pem);
        let cert = blocks.iter().find(|b| b.starts_with("-----BEGIN CERTIFICATE")).context("no certificate in the CA file")?;
        let key = blocks.iter().find(|b| b.contains("PRIVATE KEY")).context("no private key in the CA file")?;
        let key = if key.contains("RSA PRIVATE KEY") {
            KeyPair::from_pem_and_sign_algo(key, &rcgen::PKCS_RSA_SHA256)?
        } else {
            KeyPair::from_pem(key)?
        };
        let der = CertificateDer::from_pem_slice(cert.as_bytes()).map_err(|e| anyhow!("parse CA certificate: {e}"))?;
        Ok(Self { issuer: Issuer::from_ca_cert_pem(cert, key)?, der, cache: Mutex::default() })
    }

    /// Load the CA at `path`, creating it (mode 0600) if it doesn't exist.
    pub fn load_or_create(path: &Path) -> Result<Self> {
        if !path.exists() {
            use std::io::Write as _;
            use std::os::unix::fs::OpenOptionsExt as _;
            if let Some(dir) = path.parent() {
                std::fs::create_dir_all(dir)?;
            }
            let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path)?;
            f.write_all(generate_pem(&unique_common_name()?)?.as_bytes())?;
        }
        Self::from_pem(&std::fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?)
    }

    /// The CA certificate (DER), for devices to trust.
    pub fn cert_der(&self) -> &[u8] {
        self.der.as_ref()
    }

    /// A leaf certificate for `host`, signed by this CA. Cached per host.
    pub fn leaf(&self, host: &str) -> Result<Arc<CertifiedKey>> {
        let host = host.to_ascii_lowercase();
        let issued_at = std::time::SystemTime::now();
        if let Some((issued, hit)) = self.cache.lock().map_err(|_| anyhow!("CA cache poisoned"))?.get(&host)
            && fresh(*issued, issued_at)
        {
            return Ok(hit.clone());
        }
        let key = KeyPair::generate()?; // ECDSA P-256
        let mut params = CertificateParams::new(vec![host.clone()])?;
        params.distinguished_name.push(DnType::CommonName, &host);
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let now = time::OffsetDateTime::now_utc();
        params.not_before = now - time::Duration::days(1);
        params.not_after = now + time::Duration::days(30); // Apple rejects server certificates valid for over 825 days
        let cert = params.signed_by(&key, &self.issuer)?;
        let signing_key = aws_lc_rs::default_provider()
            .key_provider
            .load_private_key(PrivateKeyDer::Pkcs8(key.serialize_der().into()))
            .map_err(|e| anyhow!("load leaf key: {e}"))?;
        let leaf = Arc::new(CertifiedKey::new(vec![cert.der().clone(), self.der.clone()], signing_key));
        self.cache.lock().map_err(|_| anyhow!("CA cache poisoned"))?.insert(host, (issued_at, leaf.clone()));
        Ok(leaf)
    }
}

impl ResolvesServerCert for Ca {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let host = hello.server_name()?;
        self.leaf(host).map_err(|e| eprintln!("issue certificate for {host}: {e:#}")).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, SystemTime};

    #[test]
    fn leaves_are_reissued_before_they_expire() {
        let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000_000);
        assert!(fresh(t0, t0 + Duration::from_secs(19 * 24 * 3600)));
        assert!(!fresh(t0, t0 + LEAF_REFRESH), "20 days on: issue a new one (it would expire at 30)");
        assert!(!fresh(t0, t0 - Duration::from_secs(1)), "a clock that went backwards: reissue");
    }
}
