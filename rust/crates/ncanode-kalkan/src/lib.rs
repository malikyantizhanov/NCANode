//! Pure-Rust Kazakhstan PKI & Kalkan crypto engine (GOST 34.310-2004, GOST 34.311-95,
//! GOST R 34.10-2015 256/512, Streebog 256/512, RSA, ECDSA, KZ PKCS#12, and X.509).

use chrono::{DateTime, Utc};
use ncanode_types::{
    AppError, CertificateInfo, CertificateKeyUsage, CertificateKeyUser, CertificateRevocationStatus,
    CertificateSubject,
};

/// Signature algorithm family recognized in Kazakhstan PKI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignAlg {
    RsaSha1,
    RsaSha256,
    RsaSha384,
    RsaSha512,
    EcdsaP256Sha256,
    EcdsaP384Sha384,
    EcdsaP521Sha512,
    Gost2004,
    Gost2015_256,
    Gost2015_512,
}

/// Digest algorithm recognized in Kazakhstan PKI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DigestAlg {
    Md5,
    Sha1,
    Sha224,
    Sha256,
    Sha384,
    Sha512,
    Gost95,
    Gost2015_256,
    Gost2015_512,
}

#[derive(Debug, Clone)]
pub struct ParsedCert {
    pub der: Vec<u8>,
    pub tbs_der: Vec<u8>,
    pub serial_bytes: Vec<u8>,
    pub serial_hex: String,
    pub sign_alg_oid: String,
    pub sign_alg_name: String,
    pub not_before: DateTime<Utc>,
    pub not_after: DateTime<Utc>,
    pub subject_dn_der: Vec<u8>,
    pub issuer_dn_der: Vec<u8>,
    pub subject: CertificateSubject,
    pub issuer: CertificateSubject,
    pub key_usage: CertificateKeyUsage,
    pub key_users: Vec<CertificateKeyUser>,
    pub spki_der: Vec<u8>,
    pub signature_bytes: Vec<u8>,
    pub crl_urls: Vec<String>,
    pub subject_key_id: Option<Vec<u8>>,
    pub authority_key_id: Option<Vec<u8>>,
}

impl ParsedCert {
    pub fn is_date_valid(&self, at: DateTime<Utc>) -> bool {
        at > self.not_before && at < self.not_after
    }

    pub fn to_certificate_info(
        &self,
        valid: bool,
        revocations: Vec<CertificateRevocationStatus>,
    ) -> CertificateInfo {
        use base64::Engine as _;
        CertificateInfo {
            valid,
            revocations,
            not_before: self.not_before,
            not_after: self.not_after,
            key_usage: self.key_usage,
            serial_number: self.serial_hex.clone(),
            sign_alg: self.sign_alg_name.clone(),
            key_user: self.key_users.clone(),
            public_key: base64::engine::general_purpose::STANDARD.encode(&self.spki_der),
            signature: base64::engine::general_purpose::STANDARD.encode(&self.signature_bytes),
            subject: Some(self.subject.clone()),
            issuer: Some(self.issuer.clone()),
        }
    }
}

#[derive(Debug, Clone)]
pub struct PrivateKeyMaterial {
    pub sign_alg: SignAlg,
    pub key_bytes: Vec<u8>,
    pub params_oid: Option<String>,
    pub pkcs8_der: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct Pkcs12KeyEntry {
    pub alias: String,
    pub private_key: PrivateKeyMaterial,
    pub certificate: ParsedCert,
    pub chain: Vec<ParsedCert>,
}

pub fn digest(_alg: DigestAlg, _data: &[u8]) -> Result<Vec<u8>, AppError> {
    Err(AppError::server("ncanode-kalkan::digest pending implementation"))
}

pub fn digest_by_oid(_oid_or_name: &str, _data: &[u8]) -> Result<Vec<u8>, AppError> {
    Err(AppError::server("ncanode-kalkan::digest_by_oid pending implementation"))
}

pub fn parse_x509_der(_der: &[u8]) -> Result<ParsedCert, AppError> {
    Err(AppError::client("ncanode-kalkan::parse_x509_der pending implementation"))
}

pub fn parse_x509_pem_or_der(_bytes: &[u8]) -> Result<ParsedCert, AppError> {
    Err(AppError::client("ncanode-kalkan::parse_x509_pem_or_der pending implementation"))
}

pub fn verify_cert_signature(_cert: &ParsedCert, _issuer: &ParsedCert) -> Result<bool, AppError> {
    Err(AppError::server("ncanode-kalkan::verify_cert_signature pending implementation"))
}

pub fn sign_data(_key: &PrivateKeyMaterial, _data: &[u8]) -> Result<Vec<u8>, AppError> {
    Err(AppError::server("ncanode-kalkan::sign_data pending implementation"))
}

pub fn verify_data(
    _spki_der: &[u8],
    _sign_alg_oid: &str,
    _data: &[u8],
    _signature: &[u8],
) -> Result<bool, AppError> {
    Err(AppError::server("ncanode-kalkan::verify_data pending implementation"))
}

pub fn list_pkcs12_aliases(_p12_base64: &str, _password: &str) -> Result<Vec<String>, AppError> {
    Err(AppError::key("ncanode-kalkan::list_pkcs12_aliases pending implementation"))
}

pub fn read_pkcs12(
    _p12_base64: &str,
    _alias: Option<&str>,
    _password: &str,
) -> Result<Pkcs12KeyEntry, AppError> {
    Err(AppError::key("ncanode-kalkan::read_pkcs12 pending implementation"))
}
