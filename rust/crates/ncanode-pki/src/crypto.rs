//! Pluggable crypto provider bridging `ncanode-kalkan` with pure-Rust fallbacks for standard algorithms.

use md5::Md5;
use ncanode_kalkan::{ParsedCert, Pkcs12KeyEntry, PrivateKeyMaterial};
use ncanode_types::AppError;
use rsa::RsaPublicKey;
use rsa::pkcs1v15::{Signature as RsaSig, VerifyingKey as RsaVerifyingKey};
use rsa::pkcs8::DecodePublicKey as _;
use rsa::signature::Verifier as _;
use sha1::Sha1;
use sha2::{Digest, Sha224, Sha256, Sha384, Sha512};
use streebog::{Streebog256, Streebog512};

use crate::asn1::{decode_pem_or_der, parse_x509_der_fallback};

/// Pluggable cryptographic backend used across `ncanode-pki` (`ca`, `ocsp`, `tsp`, `cert`, `ades`).
///
/// By default, `KalkanCryptoProvider` delegates every operation to `ncanode_kalkan`. If `ncanode_kalkan`
/// is still in pre-merge stub state (`"pending implementation"`), standard digests, RSA PKCS#1 v1.5
/// verification, and X.509 certificate DER/PEM parsing seamlessly fall back to built-in pure-Rust routines.
pub trait CryptoProvider: Send + Sync {
    fn digest_by_oid(&self, oid_or_name: &str, data: &[u8]) -> Result<Vec<u8>, AppError>;

    fn parse_x509_der(&self, der: &[u8]) -> Result<ParsedCert, AppError>;

    fn parse_x509_pem_or_der(&self, bytes: &[u8]) -> Result<ParsedCert, AppError>;

    fn verify_cert_signature(
        &self,
        cert: &ParsedCert,
        issuer: &ParsedCert,
    ) -> Result<bool, AppError>;

    fn verify_data(
        &self,
        spki_der: &[u8],
        sign_alg_oid: &str,
        data: &[u8],
        signature: &[u8],
    ) -> Result<bool, AppError>;

    fn sign_data(&self, key: &PrivateKeyMaterial, data: &[u8]) -> Result<Vec<u8>, AppError>;

    fn list_pkcs12_aliases(
        &self,
        p12_base64: &str,
        password: &str,
    ) -> Result<Vec<String>, AppError>;

    fn read_pkcs12(
        &self,
        p12_base64: &str,
        alias: Option<&str>,
        password: &str,
    ) -> Result<Pkcs12KeyEntry, AppError>;
}

/// Default crypto provider wired to `ncanode-kalkan`.
#[derive(Debug, Clone, Copy, Default)]
pub struct KalkanCryptoProvider;

#[inline]
fn is_stub_error(err: &AppError) -> bool {
    err.to_string().contains("pending implementation")
}

impl CryptoProvider for KalkanCryptoProvider {
    fn digest_by_oid(&self, oid_or_name: &str, data: &[u8]) -> Result<Vec<u8>, AppError> {
        match ncanode_kalkan::digest_by_oid(oid_or_name, data) {
            Ok(d) => Ok(d),
            Err(e) if is_stub_error(&e) => fallback_digest_by_oid(oid_or_name, data),
            Err(e) => Err(e),
        }
    }

    fn parse_x509_der(&self, der: &[u8]) -> Result<ParsedCert, AppError> {
        match ncanode_kalkan::parse_x509_der(der) {
            Ok(c) => Ok(c),
            Err(e) if is_stub_error(&e) => parse_x509_der_fallback(der),
            Err(e) => Err(e),
        }
    }

    fn parse_x509_pem_or_der(&self, bytes: &[u8]) -> Result<ParsedCert, AppError> {
        match ncanode_kalkan::parse_x509_pem_or_der(bytes) {
            Ok(c) => Ok(c),
            Err(e) if is_stub_error(&e) => {
                let der = decode_pem_or_der(bytes)?;
                parse_x509_der_fallback(&der)
            }
            Err(e) => Err(e),
        }
    }

    fn verify_cert_signature(
        &self,
        cert: &ParsedCert,
        issuer: &ParsedCert,
    ) -> Result<bool, AppError> {
        match ncanode_kalkan::verify_cert_signature(cert, issuer) {
            Ok(v) => Ok(v),
            Err(e) if is_stub_error(&e) => {
                match fallback_verify_rsa(
                    &issuer.spki_der,
                    &cert.sign_alg_oid,
                    &cert.tbs_der,
                    &cert.signature_bytes,
                ) {
                    Some(res) => Ok(res),
                    None => Err(e),
                }
            }
            Err(e) => Err(e),
        }
    }

    fn verify_data(
        &self,
        spki_der: &[u8],
        sign_alg_oid: &str,
        data: &[u8],
        signature: &[u8],
    ) -> Result<bool, AppError> {
        match ncanode_kalkan::verify_data(spki_der, sign_alg_oid, data, signature) {
            Ok(v) => Ok(v),
            Err(e) if is_stub_error(&e) => {
                match fallback_verify_rsa(spki_der, sign_alg_oid, data, signature) {
                    Some(res) => Ok(res),
                    None => Err(e),
                }
            }
            Err(e) => Err(e),
        }
    }

    fn sign_data(&self, key: &PrivateKeyMaterial, data: &[u8]) -> Result<Vec<u8>, AppError> {
        ncanode_kalkan::sign_data(key, data)
    }

    fn list_pkcs12_aliases(
        &self,
        p12_base64: &str,
        password: &str,
    ) -> Result<Vec<String>, AppError> {
        ncanode_kalkan::list_pkcs12_aliases(p12_base64, password)
    }

    fn read_pkcs12(
        &self,
        p12_base64: &str,
        alias: Option<&str>,
        password: &str,
    ) -> Result<Pkcs12KeyEntry, AppError> {
        ncanode_kalkan::read_pkcs12(p12_base64, alias, password)
    }
}

pub fn fallback_digest_by_oid(oid_or_name: &str, data: &[u8]) -> Result<Vec<u8>, AppError> {
    let norm = oid_or_name.trim();
    match norm {
        "1.2.840.113549.2.5" | "MD5" | "md5" => Ok(Md5::digest(data).to_vec()),
        "1.3.14.3.2.26" | "SHA1" | "SHA-1" | "sha1" => Ok(Sha1::digest(data).to_vec()),
        "2.16.840.1.101.3.4.2.4" | "SHA224" | "SHA-224" => Ok(Sha224::digest(data).to_vec()),
        "2.16.840.1.101.3.4.2.1" | "SHA256" | "SHA-256" | "sha256" => {
            Ok(Sha256::digest(data).to_vec())
        }
        "2.16.840.1.101.3.4.2.2" | "SHA384" | "SHA-384" => Ok(Sha384::digest(data).to_vec()),
        "2.16.840.1.101.3.4.2.3" | "SHA512" | "SHA-512" => Ok(Sha512::digest(data).to_vec()),
        "1.2.398.3.10.1.3.2" | "1.2.643.7.1.1.2.2" | "GOST3411-2015-256" => {
            Ok(Streebog256::digest(data).to_vec())
        }
        "1.2.398.3.10.1.3.3" | "1.2.643.7.1.1.2.3" | "GOST3411-2015-512" => {
            Ok(Streebog512::digest(data).to_vec())
        }
        other => Err(AppError::server(format!(
            "Unsupported digest algorithm '{other}' (ncanode-kalkan pending implementation)"
        ))),
    }
}

fn fallback_verify_rsa(
    spki_der: &[u8],
    sign_alg_oid: &str,
    data: &[u8],
    signature: &[u8],
) -> Option<bool> {
    let pub_key = RsaPublicKey::from_public_key_der(spki_der).ok()?;
    let sig = RsaSig::try_from(signature).ok()?;
    match sign_alg_oid {
        "1.2.840.113549.1.1.5" | "SHA1withRSA" => Some(
            RsaVerifyingKey::<Sha1>::new(pub_key)
                .verify(data, &sig)
                .is_ok(),
        ),
        "1.2.840.113549.1.1.11" | "SHA256withRSA" => Some(
            RsaVerifyingKey::<Sha256>::new(pub_key)
                .verify(data, &sig)
                .is_ok(),
        ),
        "1.2.840.113549.1.1.12" | "SHA384withRSA" => Some(
            RsaVerifyingKey::<Sha384>::new(pub_key)
                .verify(data, &sig)
                .is_ok(),
        ),
        "1.2.840.113549.1.1.13" | "SHA512withRSA" => Some(
            RsaVerifyingKey::<Sha512>::new(pub_key)
                .verify(data, &sig)
                .is_ok(),
        ),
        _ => None,
    }
}

/// Maps TSP/CMS digest OIDs to algorithm names matching `KalkanUtil.getHashingAlgorithmByOID` 1:1.
pub fn hashing_algorithm_by_oid(oid: &str) -> Option<String> {
    match oid {
        "1.2.840.113549.2.5" => Some("MD5".to_owned()),
        "1.3.14.3.2.26" => Some("SHA1".to_owned()),
        "2.16.840.1.101.3.4.2.4" => Some("SHA224".to_owned()),
        "2.16.840.1.101.3.4.2.1" => Some("SHA256".to_owned()),
        "2.16.840.1.101.3.4.2.2" => Some("SHA384".to_owned()),
        "2.16.840.1.101.3.4.2.3" => Some("SHA512".to_owned()),
        "1.3.36.3.2.2" => Some("RIPEMD128".to_owned()),
        "1.3.36.3.2.1" => Some("RIPEMD160".to_owned()),
        "1.3.36.3.2.3" => Some("RIPEMD256".to_owned()),
        "1.3.6.1.4.1.6801.1.2.1" => Some("GOST34311GT".to_owned()),
        "1.2.398.3.10.1.3.1" => Some("GOST34311".to_owned()),
        _ => None,
    }
}

/// Maps certificate signature OID to TSP hash algorithm OID (`KalkanUtil.getTspHashAlgorithmByOid`).
pub fn tsp_hash_algorithm_by_sign_oid(sign_oid: &str) -> &'static str {
    match sign_oid {
        "1.2.840.113549.1.1.5" => "1.3.14.3.2.26",
        "1.2.840.113549.1.1.11" => "2.16.840.1.101.3.4.2.1",
        _ => "1.2.398.3.10.1.3.1",
    }
}

/// Maps certificate signature OID to XAdES TSP imprint digest OID (`KalkanUtil.getXadesTspImprintDigest`).
pub fn xades_tsp_imprint_digest_by_sign_oid(sign_oid: &str) -> &'static str {
    match sign_oid {
        "1.2.398.3.10.1.1.2.3.2" => "1.2.398.3.10.1.3.3",
        "1.2.398.3.10.1.1.2.3.1" => "1.2.398.3.10.1.3.2",
        "1.2.840.113549.1.1.11" => "2.16.840.1.101.3.4.2.1",
        "1.2.840.113549.1.1.5" => "1.3.14.3.2.26",
        _ => "1.2.398.3.10.1.3.1",
    }
}
