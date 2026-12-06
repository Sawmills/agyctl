//! Local self-signed Root CA and per-host leaf TLS certificate generator for `AGY_CA_CERT`.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose, SanType,
};
use rustls::ServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

use crate::config::{atomic_write_private, ensure_private_dir, lock_unpoisoned};
use crate::error::RelayError;

/// Hosts intercepted by the loopback relay for Bearer injection and 429 classification.
/// Every other CONNECT host is tunneled raw without TLS inspection.
pub const INTERCEPTED_HOSTS: &[&str] = &[
    "daily-cloudcode-pa.googleapis.com",
    "cloudcode-pa.googleapis.com",
    "aicode.googleapis.com",
    "businessaicode.googleapis.com",
    "businessaicode.us.rep.googleapis.com",
    "businessaicode.eu.rep.googleapis.com",
    "aiplatform.googleapis.com",
    "aiplatform.us.rep.googleapis.com",
    "aiplatform.eu.rep.googleapis.com",
    "www.googleapis.com",
];

pub fn is_intercepted_host(host: &str) -> bool {
    let lower = host.to_ascii_lowercase();
    INTERCEPTED_HOSTS.iter().any(|h| *h == lower)
}

/// Persistent local CA material + cached per-host `rustls::ServerConfig`.
pub struct RelayCa {
    ca_cert_pem_path: PathBuf,
    ca_cert_pem: String,
    ca_key_pem: String,
    leaf_cache: Mutex<HashMap<String, Arc<ServerConfig>>>,
}

impl RelayCa {
    /// Load or generate `~/.agyctl/ca/relay-ca.pem` and `relay-ca.key`.
    pub fn load_or_create(ca_dir: &Path) -> Result<Self, RelayError> {
        ensure_private_dir(ca_dir).map_err(|e| RelayError::CaInit(e.to_string()))?;
        let cert_path = ca_dir.join("relay-ca.pem");
        let key_path = ca_dir.join("relay-ca.key");

        let (ca_cert_pem, ca_key_pem) = if cert_path.exists() && key_path.exists() {
            let cert =
                fs::read_to_string(&cert_path).map_err(|e| RelayError::CaInit(e.to_string()))?;
            let key =
                fs::read_to_string(&key_path).map_err(|e| RelayError::CaInit(e.to_string()))?;
            (cert, key)
        } else {
            let mut params = CertificateParams::default();
            params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
            let mut dn = DistinguishedName::new();
            dn.push(DnType::CommonName, "agyctl Local Relay CA");
            dn.push(DnType::OrganizationName, "agyctl");
            params.distinguished_name = dn;

            let key_pair = KeyPair::generate().map_err(|e| RelayError::CaInit(e.to_string()))?;
            let cert = params
                .self_signed(&key_pair)
                .map_err(|e| RelayError::CaInit(e.to_string()))?;

            let cert_pem = cert.pem();
            let key_pem = key_pair.serialize_pem();
            atomic_write_private(&cert_path, cert_pem.as_bytes())
                .map_err(|e| RelayError::CaInit(e.to_string()))?;
            atomic_write_private(&key_path, key_pem.as_bytes())
                .map_err(|e| RelayError::CaInit(e.to_string()))?;
            (cert_pem, key_pem)
        };

        Ok(Self {
            ca_cert_pem_path: cert_path,
            ca_cert_pem,
            ca_key_pem,
            leaf_cache: Mutex::new(HashMap::new()),
        })
    }

    pub fn cert_path(&self) -> &Path {
        &self.ca_cert_pem_path
    }

    /// Return a cached `rustls::ServerConfig` signed by this local CA for `host`.
    pub fn server_config_for_host(&self, host: &str) -> Result<Arc<ServerConfig>, RelayError> {
        let key = host.to_ascii_lowercase();
        if let Some(existing) = lock_unpoisoned(&self.leaf_cache).get(&key) {
            return Ok(Arc::clone(existing));
        }

        let ca_key = KeyPair::from_pem(&self.ca_key_pem)
            .map_err(|e| RelayError::CaInit(format!("load CA key: {e}")))?;
        let ca_params = CertificateParams::from_ca_cert_pem(&self.ca_cert_pem)
            .map_err(|e| RelayError::CaInit(format!("parse CA cert: {e}")))?;
        let ca_cert = ca_params
            .self_signed(&ca_key)
            .map_err(|e| RelayError::CaInit(format!("reconstruct CA: {e}")))?;

        let mut leaf_params = CertificateParams::default();
        leaf_params.is_ca = IsCa::NoCa;
        leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        leaf_params.subject_alt_names =
            vec![SanType::DnsName(key.clone().try_into().map_err(|e| {
                RelayError::CaInit(format!("invalid DNS SAN {key}: {e}"))
            })?)];
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, key.clone());
        leaf_params.distinguished_name = dn;

        let leaf_key = KeyPair::generate().map_err(|e| RelayError::CaInit(e.to_string()))?;
        let leaf_cert = leaf_params
            .signed_by(&leaf_key, &ca_cert, &ca_key)
            .map_err(|e| RelayError::CaInit(format!("sign leaf cert: {e}")))?;

        let chain = vec![
            CertificateDer::from(leaf_cert.der().to_vec()),
            CertificateDer::from(ca_cert.der().to_vec()),
        ];
        let priv_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));

        let provider = crate::config::default_crypto_provider();
        let mut cfg = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| RelayError::CaInit(e.to_string()))?
            .with_no_client_auth()
            .with_single_cert(chain, priv_key)
            .map_err(|e| RelayError::CaInit(format!("build rustls ServerConfig: {e}")))?;
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];

        let arc = Arc::new(cfg);
        lock_unpoisoned(&self.leaf_cache).insert(key, Arc::clone(&arc));
        Ok(arc)
    }
}
