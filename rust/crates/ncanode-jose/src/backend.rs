use crate::types::JoseAlg;
use crate::x509::{detect_gost2015_sign_oid_from_spki, parse_cert_any};
use chrono::{DateTime, Utc};
use ncanode_kalkan::{ParsedCert, Pkcs12KeyEntry, PrivateKeyMaterial, SignAlg};
use ncanode_types::{AppError, CertificateRevocationStatus};
use rsa::pkcs8::{DecodePrivateKey as _, DecodePublicKey as _};
use rsa::signature::{SignatureEncoding as _, Signer as _, Verifier as _};
use sha2::{Sha256, Sha384, Sha512};

/// Pluggable cryptographic & PKI backend for JWT and JWS operations.
pub trait JoseBackend: Send + Sync {
    /// Reads a PKCS#12 keystore entry from Base64.
    fn read_pkcs12(
        &self,
        p12_base64: &str,
        alias: Option<&str>,
        password: &str,
    ) -> Result<Pkcs12KeyEntry, AppError>;

    /// Parses an X.509 certificate from DER, PEM, or Base64 DER bytes.
    fn parse_cert(&self, raw: &[u8]) -> Result<ParsedCert, AppError> {
        parse_cert_any(raw)
    }

    /// Signs the ASCII `protected.payload` bytes using `alg` and `entry`.
    fn sign_jws_input(
        &self,
        alg: JoseAlg,
        entry: &Pkcs12KeyEntry,
        signing_input: &[u8],
    ) -> Result<Vec<u8>, AppError>;

    /// Verifies the raw decoded JWS signature bytes over `signing_input`.
    fn verify_jws_input(
        &self,
        alg: JoseAlg,
        cert: &ParsedCert,
        signing_input: &[u8],
        signature: &[u8],
    ) -> Result<bool, AppError>;

    /// Evaluates certificate chain & revocation validity at `validation_time`.
    ///
    /// When `check_ocsp == false && check_crl == false`, returns `(cert_info_valid, revocations)`
    /// for populating `CertificateInfo` without failing cryptographic-only JWS verification.
    /// When `check_ocsp || check_crl`, `cert_valid == false` marks the JWS signer invalid.
    fn check_certificate(
        &self,
        _cert: &ParsedCert,
        _extra_chain: &[ParsedCert],
        validation_time: DateTime<Utc>,
        check_ocsp: bool,
        check_crl: bool,
    ) -> Result<(bool, Vec<CertificateRevocationStatus>), AppError> {
        if !check_ocsp && !check_crl {
            // Matches JwsService.java where attachValidationData is not called when no revocation check is requested.
            return Ok((false, Vec::new()));
        }
        // Without an online OCSP/CRL provider wired, requested revocation checks cannot confirm active status.
        let _ = validation_time;
        Ok((false, Vec::new()))
    }
}

/// Default production backend delegating PKCS#12 & KZ GOST (`GG2015`, `GG2004`) to `ncanode-kalkan`
/// and executing `RS256/384/512` & `ES256/384/512` (RFC 7518 `R || S`) in pure Rust.
#[derive(Debug, Default, Clone, Copy)]
pub struct KalkanJoseBackend;

impl JoseBackend for KalkanJoseBackend {
    fn read_pkcs12(
        &self,
        p12_base64: &str,
        alias: Option<&str>,
        password: &str,
    ) -> Result<Pkcs12KeyEntry, AppError> {
        ncanode_kalkan::read_pkcs12(p12_base64, alias, password)
    }

    fn sign_jws_input(
        &self,
        alg: JoseAlg,
        entry: &Pkcs12KeyEntry,
        signing_input: &[u8],
    ) -> Result<Vec<u8>, AppError> {
        sign_with_standard_or_kalkan(alg, &entry.private_key, signing_input)
    }

    fn verify_jws_input(
        &self,
        alg: JoseAlg,
        cert: &ParsedCert,
        signing_input: &[u8],
        signature: &[u8],
    ) -> Result<bool, AppError> {
        verify_with_standard_or_kalkan(alg, &cert.spki_der, signing_input, signature)
    }
}

/// Pure-Rust signing for `RS*` and `ES*`, delegating `GG2015` / `GG2004` to `ncanode_kalkan::sign_data`.
pub fn sign_with_standard_or_kalkan(
    alg: JoseAlg,
    private_key: &PrivateKeyMaterial,
    signing_input: &[u8],
) -> Result<Vec<u8>, AppError> {
    match alg {
        JoseAlg::RS256 => {
            let rsa_priv = decode_rsa_private_key(private_key)?;
            let signing_key = rsa::pkcs1v15::SigningKey::<Sha256>::new(rsa_priv);
            Ok(signing_key.sign(signing_input).to_vec())
        }
        JoseAlg::RS384 => {
            let rsa_priv = decode_rsa_private_key(private_key)?;
            let signing_key = rsa::pkcs1v15::SigningKey::<Sha384>::new(rsa_priv);
            Ok(signing_key.sign(signing_input).to_vec())
        }
        JoseAlg::RS512 => {
            let rsa_priv = decode_rsa_private_key(private_key)?;
            let signing_key = rsa::pkcs1v15::SigningKey::<Sha512>::new(rsa_priv);
            Ok(signing_key.sign(signing_input).to_vec())
        }
        JoseAlg::ES256 => {
            let sk = decode_p256_private_key(private_key)?;
            let sig: p256::ecdsa::Signature = sk.sign(signing_input);
            Ok(sig.to_bytes().to_vec()) // 64-byte fixed R || S
        }
        JoseAlg::ES384 => {
            let sk = decode_p384_private_key(private_key)?;
            let sig: p384::ecdsa::Signature = sk.sign(signing_input);
            Ok(sig.to_bytes().to_vec()) // 96-byte fixed R || S
        }
        JoseAlg::ES512 => {
            let sk = decode_p521_private_key(private_key)?;
            let sig: p521::ecdsa::Signature = sk.sign(signing_input);
            Ok(sig.to_bytes().to_vec()) // 132-byte fixed R || S
        }
        JoseAlg::GG2015 => {
            if !matches!(
                private_key.sign_alg,
                SignAlg::Gost2015_512 | SignAlg::Gost2015_256
            ) {
                return Err(AppError::client(
                    "Key algorithm does not match requested GG2015 algorithm",
                ));
            }
            // Note: java-jwt GG2015 maps to Kalkan Signature.getInstance("ECGOST3410-2015") -> 512-bit,
            // while ncanode_kalkan::sign_data signs using private_key.sign_alg (raw s||r / r||s matching Kalkan).
            ncanode_kalkan::sign_data(private_key, signing_input)
        }
        JoseAlg::GG2004 => {
            if private_key.sign_alg != SignAlg::Gost2004 {
                return Err(AppError::client(
                    "Key algorithm does not match requested GG2004 algorithm",
                ));
            }
            ncanode_kalkan::sign_data(private_key, signing_input)
        }
    }
}

/// Pure-Rust verification for `RS*` and `ES*`, delegating `GG2015` / `GG2004` to `ncanode_kalkan::verify_data`.
pub fn verify_with_standard_or_kalkan(
    alg: JoseAlg,
    spki_der: &[u8],
    signing_input: &[u8],
    signature: &[u8],
) -> Result<bool, AppError> {
    match alg {
        JoseAlg::RS256 => {
            let Ok(pub_key) = rsa::RsaPublicKey::from_public_key_der(spki_der) else {
                return Ok(false);
            };
            let vk = rsa::pkcs1v15::VerifyingKey::<Sha256>::new(pub_key);
            let Ok(sig) = rsa::pkcs1v15::Signature::try_from(signature) else {
                return Ok(false);
            };
            Ok(vk.verify(signing_input, &sig).is_ok())
        }
        JoseAlg::RS384 => {
            let Ok(pub_key) = rsa::RsaPublicKey::from_public_key_der(spki_der) else {
                return Ok(false);
            };
            let vk = rsa::pkcs1v15::VerifyingKey::<Sha384>::new(pub_key);
            let Ok(sig) = rsa::pkcs1v15::Signature::try_from(signature) else {
                return Ok(false);
            };
            Ok(vk.verify(signing_input, &sig).is_ok())
        }
        JoseAlg::RS512 => {
            let Ok(pub_key) = rsa::RsaPublicKey::from_public_key_der(spki_der) else {
                return Ok(false);
            };
            let vk = rsa::pkcs1v15::VerifyingKey::<Sha512>::new(pub_key);
            let Ok(sig) = rsa::pkcs1v15::Signature::try_from(signature) else {
                return Ok(false);
            };
            Ok(vk.verify(signing_input, &sig).is_ok())
        }
        JoseAlg::ES256 => {
            if signature.len() != 64 {
                return Ok(false);
            }
            let Ok(vk) = p256::ecdsa::VerifyingKey::from_public_key_der(spki_der) else {
                return Ok(false);
            };
            let Ok(sig) = p256::ecdsa::Signature::from_slice(signature) else {
                return Ok(false);
            };
            Ok(vk.verify(signing_input, &sig).is_ok())
        }
        JoseAlg::ES384 => {
            if signature.len() != 96 {
                return Ok(false);
            }
            let Ok(vk) = p384::ecdsa::VerifyingKey::from_public_key_der(spki_der) else {
                return Ok(false);
            };
            let Ok(sig) = p384::ecdsa::Signature::from_slice(signature) else {
                return Ok(false);
            };
            Ok(vk.verify(signing_input, &sig).is_ok())
        }
        JoseAlg::ES512 => {
            if signature.len() != 132 {
                return Ok(false);
            }
            let Ok(pk) = p521::PublicKey::from_public_key_der(spki_der) else {
                return Ok(false);
            };
            let Ok(vk) = p521::ecdsa::VerifyingKey::from_affine(*pk.as_affine()) else {
                return Ok(false);
            };
            let Ok(sig) = p521::ecdsa::Signature::from_slice(signature) else {
                return Ok(false);
            };
            Ok(vk.verify(signing_input, &sig).is_ok())
        }
        JoseAlg::GG2015 => {
            let oid = detect_gost2015_sign_oid_from_spki(spki_der);
            match ncanode_kalkan::verify_data(spki_der, oid, signing_input, signature) {
                Ok(valid) => Ok(valid),
                Err(err) if err.to_string().contains("pending implementation") => Err(err),
                Err(_) => Ok(false),
            }
        }
        JoseAlg::GG2004 => {
            match ncanode_kalkan::verify_data(
                spki_der,
                "1.2.398.3.10.1.1.1.2",
                signing_input,
                signature,
            ) {
                Ok(valid) => Ok(valid),
                Err(err) if err.to_string().contains("pending implementation") => Err(err),
                Err(_) => Ok(false),
            }
        }
    }
}

fn decode_rsa_private_key(pk: &PrivateKeyMaterial) -> Result<rsa::RsaPrivateKey, AppError> {
    use rsa::pkcs1::DecodeRsaPrivateKey as _;
    if !pk.pkcs8_der.is_empty()
        && let Ok(k) = rsa::RsaPrivateKey::from_pkcs8_der(&pk.pkcs8_der)
    {
        return Ok(k);
    }
    if !pk.key_bytes.is_empty()
        && let Ok(k) = rsa::RsaPrivateKey::from_pkcs1_der(&pk.key_bytes)
    {
        return Ok(k);
    }
    Err(AppError::client(
        "Private key is not a valid RSA key for RS* JOSE signing",
    ))
}

fn decode_p256_private_key(
    pk: &PrivateKeyMaterial,
) -> Result<p256::ecdsa::SigningKey, AppError> {
    if !pk.pkcs8_der.is_empty()
        && let Ok(k) = p256::ecdsa::SigningKey::from_pkcs8_der(&pk.pkcs8_der)
    {
        return Ok(k);
    }
    if !pk.key_bytes.is_empty()
        && let Ok(k) = p256::ecdsa::SigningKey::from_slice(&pk.key_bytes)
    {
        return Ok(k);
    }
    Err(AppError::client(
        "Private key is not a valid P-256 ECDSA key for ES256 signing",
    ))
}

fn decode_p384_private_key(
    pk: &PrivateKeyMaterial,
) -> Result<p384::ecdsa::SigningKey, AppError> {
    if !pk.pkcs8_der.is_empty()
        && let Ok(k) = p384::ecdsa::SigningKey::from_pkcs8_der(&pk.pkcs8_der)
    {
        return Ok(k);
    }
    if !pk.key_bytes.is_empty()
        && let Ok(k) = p384::ecdsa::SigningKey::from_slice(&pk.key_bytes)
    {
        return Ok(k);
    }
    Err(AppError::client(
        "Private key is not a valid P-384 ECDSA key for ES384 signing",
    ))
}

fn decode_p521_private_key(
    pk: &PrivateKeyMaterial,
) -> Result<p521::ecdsa::SigningKey, AppError> {
    if !pk.pkcs8_der.is_empty()
        && let Ok(sec) = p521::SecretKey::from_pkcs8_der(&pk.pkcs8_der)
        && let Ok(k) = p521::ecdsa::SigningKey::from_bytes(&sec.to_bytes())
    {
        return Ok(k);
    }
    if !pk.key_bytes.is_empty()
        && let Ok(k) = p521::ecdsa::SigningKey::from_slice(&pk.key_bytes)
    {
        return Ok(k);
    }
    Err(AppError::client(
        "Private key is not a valid P-521 ECDSA key for ES512 signing",
    ))
}
