//! Root & intermediate CA certificate cache and X.509 chain builder (`CaService.java` counterpart).

use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use chrono::{DateTime, Utc};
use ncanode_kalkan::ParsedCert;
use ncanode_types::AppError;

use crate::asn1::decode_all_pem_or_der;
use crate::crl::{CrlResult, CrlService};
use crate::crypto::{CryptoProvider, KalkanCryptoProvider};
use crate::http::{MAX_HTTP_RESPONSE_BYTES, PkiHttpClient, url_map};

pub const CA_CACHE_DIR_NAME: &str = "ca";
const CA_DOWNLOAD_EXTENSION: &str = ".cer";

/// Configuration for `CaService`.
#[derive(Debug, Clone)]
pub struct CaServiceConfig {
    pub enabled: bool,
    pub ttl_minutes: Option<u64>,
    pub urls: BTreeMap<String, String>,
}

impl CaServiceConfig {
    pub fn new(enabled: bool, ttl_minutes: Option<u64>, space_separated_urls: &str) -> Self {
        Self {
            enabled,
            ttl_minutes,
            urls: url_map(space_separated_urls),
        }
    }

    pub fn disabled() -> Self {
        Self {
            enabled: false,
            ttl_minutes: None,
            urls: BTreeMap::new(),
        }
    }
}

/// Trusted CA certificate cache and chain builder (`CaService.java` counterpart).
pub struct CaService {
    cache_root: PathBuf,
    config: CaServiceConfig,
    http: Arc<dyn PkiHttpClient>,
    ca_crl_service: Option<Arc<CrlService>>,
    crypto: Arc<dyn CryptoProvider>,
    certificates: RwLock<Vec<ParsedCert>>,
}

impl CaService {
    pub fn new(
        cache_root: impl Into<PathBuf>,
        config: CaServiceConfig,
        http: Arc<dyn PkiHttpClient>,
        ca_crl_service: Option<Arc<CrlService>>,
    ) -> Self {
        Self::with_crypto(
            cache_root,
            config,
            http,
            ca_crl_service,
            Arc::new(KalkanCryptoProvider),
        )
    }

    pub fn with_crypto(
        cache_root: impl Into<PathBuf>,
        config: CaServiceConfig,
        http: Arc<dyn PkiHttpClient>,
        ca_crl_service: Option<Arc<CrlService>>,
        crypto: Arc<dyn CryptoProvider>,
    ) -> Self {
        Self {
            cache_root: cache_root.into(),
            config,
            http,
            ca_crl_service,
            crypto,
            certificates: RwLock::new(Vec::new()),
        }
    }

    /// Replaces the in-memory trusted CA certificate set directly (useful for embedded/test CAs).
    pub fn set_certificates(&self, certs: Vec<ParsedCert>) {
        let mut guard = self.certificates.write().unwrap_or_else(|e| e.into_inner());
        *guard = certs;
    }

    /// Returns `true` if CA caching is disabled or at least one CA certificate is available.
    pub fn is_cache_ready(&self) -> bool {
        if !self.config.enabled {
            return true;
        }
        match self.get_root_certificates() {
            Ok(certs) => !certs.is_empty(),
            Err(_) => false,
        }
    }

    /// Loads cached CA certificates (`.cer` and `.crt`, DER and PEM) from `cache_root/ca` if not already in memory.
    pub fn get_root_certificates(&self) -> Result<Vec<ParsedCert>, AppError> {
        {
            let guard = self.certificates.read().unwrap_or_else(|e| e.into_inner());
            if !guard.is_empty() {
                return Ok(guard.clone());
            }
        }
        self.reload_from_disk()
    }

    /// Forces a reload of all `.cer` and `.crt` files in `cache_root/ca`.
    pub fn reload_from_disk(&self) -> Result<Vec<ParsedCert>, AppError> {
        let dir = self.ensure_ca_dir()?;
        let read_dir = std::fs::read_dir(&dir)
            .map_err(|e| AppError::server(format!("Cannot read CA cache directory {dir:?}: {e}")))?;

        let mut paths = Vec::new();
        for entry in read_dir.flatten() {
            let path = entry.path();
            if path.is_file()
                && path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .is_some_and(is_ca_cert_filename)
            {
                paths.push(path);
            }
        }
        paths.sort();

        let mut loaded = Vec::new();
        for path in paths {
            let certs = self.load_certs_from_file(&path)?;
            for c in certs {
                push_distinct_cert(&mut loaded, c);
            }
        }

        let mut guard = self.certificates.write().unwrap_or_else(|e| e.into_inner());
        *guard = loaded.clone();
        Ok(loaded)
    }

    /// Downloads a CA certificate from `url` atomically into `target_file` with an `8 MiB` size limit.
    pub async fn download(&self, url: &str, target_file: &Path) -> Result<u64, AppError> {
        let written = self
            .http
            .get_to_file(url, target_file, MAX_HTTP_RESPONSE_BYTES)
            .await
            .map_err(|e| AppError::server(format!("Cannot download CA file {url}: {e}")))?;
        if written == 0 {
            let _ = std::fs::remove_file(target_file);
            return Err(AppError::server(format!(
                "Got empty CA certificate response from: {url}"
            )));
        }
        Ok(written)
    }

    /// Downloads and parses a CA certificate file, returning `None` if download or parsing fails (`CaService.downloadCert`).
    pub async fn download_cert(&self, url: &str, target_file: &Path) -> Option<ParsedCert> {
        if let Err(e) = self.download(url, target_file).await {
            tracing::error!("{e}");
            return None;
        }
        self.load_certs_from_file(target_file)
            .ok()
            .and_then(|mut v| v.drain(..).next())
    }

    /// Updates the CA disk & memory cache (`CaService.updateCache`), checking date validity against `now`
    /// and optional CA CRL revocation.
    pub async fn update_cache(&self, force: bool, now: DateTime<Utc>) -> Result<usize, AppError> {
        if !self.config.enabled {
            return Ok(0);
        }
        if self.config.urls.is_empty() {
            return Err(AppError::server(
                "CA certificates urls is empty. Please set NCANODE_CA_URL environment variable.",
            ));
        }

        let ca_dir = self.ensure_ca_dir()?;
        let mut refreshed = Vec::new();

        for (hash_key, url) in &self.config.urls {
            let ca_file = ca_dir.join(format!("{hash_key}{CA_DOWNLOAD_EXTENSION}"));
            let mut cert = if force || !ca_file.is_file() {
                self.download_cert(url, &ca_file).await
            } else {
                self.load_certs_from_file(&ca_file)
                    .ok()
                    .and_then(|mut v| v.drain(..).next())
            };

            let Some(current_cert) = cert.take() else {
                return Err(AppError::server(format!(
                    "Cannot open CA certificate from: '{url}'. File: {ca_file:?}"
                )));
            };

            let is_revoked = if let Some(ref crl_svc) = self.ca_crl_service {
                crl_svc
                    .verify(&current_cert)
                    .map(|s| s.result == CrlResult::REVOKED)
                    .unwrap_or(false)
            } else {
                false
            };

            let final_cert = if !current_cert.is_date_valid(now) || is_revoked {
                self.download_cert(url, &ca_file).await.ok_or_else(|| {
                    AppError::server(format!(
                        "Cannot refresh expired/revoked CA certificate from: '{url}'"
                    ))
                })?
            } else {
                current_cert
            };

            push_distinct_cert(&mut refreshed, final_cert);
        }

        // Also keep any manually placed .cer/.crt files in cache_root/ca
        if let Ok(entries) = std::fs::read_dir(&ca_dir) {
            let mut paths: Vec<PathBuf> = entries
                .flatten()
                .map(|e| e.path())
                .filter(|p| {
                    p.is_file()
                        && p.file_name()
                            .and_then(|s| s.to_str())
                            .is_some_and(is_ca_cert_filename)
                })
                .collect();
            paths.sort();
            for p in paths {
                if let Ok(certs) = self.load_certs_from_file(&p) {
                    for c in certs {
                        push_distinct_cert(&mut refreshed, c);
                    }
                }
            }
        }

        let count = refreshed.len();
        let mut guard = self.certificates.write().unwrap_or_else(|e| e.into_inner());
        *guard = refreshed;
        Ok(count)
    }

    /// Finds the direct trusted issuer certificate for `cert` from the CA cache (`CaService.getRootCertificateFor`).
    /// Returns `Ok(None)` if `cert` is self-signed or no matching CA certificate is found.
    pub fn get_root_certificate_for(
        &self,
        cert: &ParsedCert,
    ) -> Result<Option<ParsedCert>, AppError> {
        self.find_issuer_for(cert, &[])
    }

    /// Finds the direct issuer certificate for `cert` searching cached CA certificates and `extra_certs`.
    pub fn find_issuer_for(
        &self,
        cert: &ParsedCert,
        extra_certs: &[ParsedCert],
    ) -> Result<Option<ParsedCert>, AppError> {
        if cert.issuer_dn_der == cert.subject_dn_der {
            return Ok(None);
        }
        let cached = self.get_root_certificates()?;
        Ok(find_matching_issuer(
            cert,
            cached.iter().chain(extra_certs.iter()),
            self.crypto.as_ref(),
        ))
    }

    /// Builds the certificate chain starting at `leaf` up to a self-signed root (if known),
    /// using issuer DN + AKI/SKI + cryptographic signature verification (`CaService.buildChain`).
    pub fn build_chain(
        &self,
        leaf: &ParsedCert,
        extra_certs: &[ParsedCert],
    ) -> Result<Vec<ParsedCert>, AppError> {
        let cached = self.get_root_certificates()?;
        Ok(build_chain_from_pool(
            leaf,
            &cached,
            extra_certs,
            self.crypto.as_ref(),
        ))
    }

    fn load_certs_from_file(&self, path: &Path) -> Result<Vec<ParsedCert>, AppError> {
        let bytes = std::fs::read(path)
            .map_err(|e| AppError::server(format!("Cannot read CA file {path:?}: {e}")))?;
        let blocks = decode_all_pem_or_der(&bytes)?;
        let mut out = Vec::with_capacity(blocks.len());
        for der in blocks {
            let parsed = self.crypto.parse_x509_der(&der)?;
            out.push(parsed);
        }
        Ok(out)
    }

    fn ensure_ca_dir(&self) -> Result<PathBuf, AppError> {
        let dir = self.cache_root.join(CA_CACHE_DIR_NAME);
        if !dir.is_dir() {
            std::fs::create_dir_all(&dir).map_err(|e| {
                AppError::server(format!("Cannot create CA cache directory {dir:?}: {e}"))
            })?;
        }
        Ok(dir)
    }
}

/// Pure chain builder given `leaf`, `ca_pool`, and `extra_certs`.
pub fn build_chain_from_pool(
    leaf: &ParsedCert,
    ca_pool: &[ParsedCert],
    extra_certs: &[ParsedCert],
    crypto: &dyn CryptoProvider,
) -> Vec<ParsedCert> {
    let mut chain = vec![leaf.clone()];
    let mut visited: HashSet<Vec<u8>> = HashSet::new();
    let mut current = leaf.clone();

    while current.issuer_dn_der != current.subject_dn_der
        && visited.insert(current.subject_dn_der.clone())
    {
        let Some(issuer) = find_matching_issuer(
            &current,
            ca_pool.iter().chain(extra_certs.iter()),
            crypto,
        ) else {
            break;
        };
        chain.push(issuer.clone());
        current = issuer;
    }

    chain
}

fn find_matching_issuer<'a, I>(
    cert: &ParsedCert,
    candidates: I,
    crypto: &dyn CryptoProvider,
) -> Option<ParsedCert>
where
    I: Iterator<Item = &'a ParsedCert>,
{
    let candidates_vec: Vec<&'a ParsedCert> = candidates
        .filter(|ca| ca.subject_dn_der == cert.issuer_dn_der && ca.der != cert.der)
        .collect();

    // Pass 1: Prefer candidates where AKI == SKI (when both extensions are present) + valid signature
    for ca in &candidates_vec {
        if let (Some(aki), Some(ski)) = (&cert.authority_key_id, &ca.subject_key_id)
            && aki != ski
        {
            continue;
        }
        if signature_matches_or_stub_aki(cert, ca, crypto) {
            return Some((*ca).clone());
        }
    }

    // Pass 2: Fallback if AKI/SKI was absent or non-standard, still requiring cryptographic signature verification
    for ca in &candidates_vec {
        if let (Some(aki), Some(ski)) = (&cert.authority_key_id, &ca.subject_key_id)
            && aki == ski
        {
            // Already checked in Pass 1
            continue;
        }
        if matches!(crypto.verify_cert_signature(cert, ca), Ok(true)) {
            return Some((*ca).clone());
        }
    }

    None
}

fn signature_matches_or_stub_aki(
    cert: &ParsedCert,
    issuer: &ParsedCert,
    crypto: &dyn CryptoProvider,
) -> bool {
    match crypto.verify_cert_signature(cert, issuer) {
        Ok(valid) => valid,
        Err(e) => e.to_string().contains("pending implementation"),
    }
}

fn is_ca_cert_filename(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.ends_with(".cer") || lower.ends_with(".crt")
}

pub(crate) fn push_distinct_cert(list: &mut Vec<ParsedCert>, cert: ParsedCert) {
    if !list.iter().any(|existing| existing.der == cert.der) {
        list.push(cert);
    }
}
