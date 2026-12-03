//! Asymmetric signing and verification for RSA PKCS#1 v1.5, ECDSA (P-256/P-384/P-521),
//! KZ ECGOST 34.310-2004, and KZ ECGOST R 34.10-2015 (256/512), including raw-digest
//! and JOSE (`GG2015`, `GG2004`, `ES256/384/512`, `RS256/384/512`) helpers.

use ncanode_types::AppError;
use num_bigint::BigUint;
use p256::ecdsa::signature::hazmat::{PrehashSigner as _, PrehashVerifier as _};
use rsa::{BigUint as RsaBigUint, Pkcs1v15Sign, RsaPrivateKey, RsaPublicKey};
use sha1::Sha1;
use sha2::{Sha224, Sha256, Sha384, Sha512};

use crate::asn1::{self, encode_sequence, encode_uint_be, strip_leading_zeros};
use crate::digest::{digest, digest_by_oid};
use crate::gost3410::{
    GostCurve, decode_gost_pkcs8, decode_gost_spki, gost_sign_digest, gost_verify_digest,
    uint_to_be_padded,
};
use crate::oid::oids;
use crate::{DigestAlg, ParsedCert, PrivateKeyMaterial, SignAlg};

const RSA_MAX_MODULUS_BITS: usize = 8192; // up to 8192-bit RSA

/// Parses a PKCS#8 `PrivateKeyInfo` DER into `PrivateKeyMaterial`.
pub fn parse_pkcs8_private_key(
    pkcs8_der: &[u8],
    cert_sign_alg_oid: Option<&str>,
) -> Result<PrivateKeyMaterial, AppError> {
    let pki = asn1::parse_single(pkcs8_der).map_err(|_| {
        AppError::key(ncanode_types::messages::KEY_CANT_EXTRACT_PRIVATE_KEY)
    })?;
    let parts = pki.children().map_err(|_| {
        AppError::key(ncanode_types::messages::KEY_CANT_EXTRACT_PRIVATE_KEY)
    })?;
    if parts.len() < 3 {
        return Err(AppError::key(
            ncanode_types::messages::KEY_CANT_EXTRACT_PRIVATE_KEY,
        ));
    }
    let alg_items = parts[1].children().map_err(|_| {
        AppError::key(ncanode_types::messages::KEY_CANT_EXTRACT_PRIVATE_KEY)
    })?;
    if alg_items.is_empty() {
        return Err(AppError::key(
            ncanode_types::messages::KEY_CANT_EXTRACT_PRIVATE_KEY,
        ));
    }
    let key_oid = alg_items[0].as_oid().map_err(|_| {
        AppError::key(ncanode_types::messages::KEY_CANT_EXTRACT_PRIVATE_KEY)
    })?;

    match key_oid.as_str() {
        oids::RSA_ENCRYPTION
        | oids::SHA1_WITH_RSA
        | oids::SHA256_WITH_RSA
        | oids::SHA384_WITH_RSA
        | oids::SHA512_WITH_RSA => {
            let pkcs1_der = parts[2].as_octet_bytes().map_err(|_| {
                AppError::key(ncanode_types::messages::KEY_CANT_EXTRACT_PRIVATE_KEY)
            })?;
            // Validate PKCS#1 RSAPrivateKey structure upfront
            let _ = decode_rsa_pkcs1_private(&pkcs1_der)?;
            let sign_alg = cert_sign_alg_oid
                .and_then(SignAlg::from_oid_or_name)
                .filter(|a| {
                    matches!(
                        a,
                        SignAlg::RsaSha1
                            | SignAlg::RsaSha256
                            | SignAlg::RsaSha384
                            | SignAlg::RsaSha512
                    )
                })
                .unwrap_or(SignAlg::RsaSha256);
            Ok(PrivateKeyMaterial {
                sign_alg,
                key_bytes: pkcs1_der,
                params_oid: None,
                pkcs8_der: pkcs8_der.to_vec(),
            })
        }
        oids::ID_EC_PUBLIC_KEY => {
            let priv_oct = parts[2].as_octet_bytes().map_err(|_| {
                AppError::key(ncanode_types::messages::KEY_CANT_EXTRACT_PRIVATE_KEY)
            })?;
            let ec_seq_elem = asn1::parse_single(&priv_oct).map_err(|_| {
                AppError::key(ncanode_types::messages::KEY_CANT_EXTRACT_PRIVATE_KEY)
            })?;
            let ec_items = ec_seq_elem.children().map_err(|_| {
                AppError::key(ncanode_types::messages::KEY_CANT_EXTRACT_PRIVATE_KEY)
            })?;
            if ec_items.len() < 2 {
                return Err(AppError::key(
                    ncanode_types::messages::KEY_CANT_EXTRACT_PRIVATE_KEY,
                ));
            }
            let raw_d = ec_items[1].as_octet_bytes().map_err(|_| {
                AppError::key(ncanode_types::messages::KEY_CANT_EXTRACT_PRIVATE_KEY)
            })?;

            let mut curve_oid = if alg_items.len() >= 2 && alg_items[1].tag == 0x06 {
                alg_items[1].as_oid().ok()
            } else {
                None
            };
            if curve_oid.is_none() {
                for item in &ec_items[2..] {
                    if item.is_context_specific(0)
                        && let Ok(children) = item.children()
                        && let Some(first) = children.first()
                        && first.tag == 0x06
                    {
                        curve_oid = first.as_oid().ok();
                    }
                }
            }
            let curve_oid = curve_oid.ok_or_else(|| {
                AppError::key(ncanode_types::messages::KEY_CANT_EXTRACT_PRIVATE_KEY)
            })?;

            let (sign_alg, scalar_len) = match curve_oid.as_str() {
                oids::SECP256R1 => (SignAlg::EcdsaP256Sha256, 32usize),
                oids::SECP384R1 => (SignAlg::EcdsaP384Sha384, 48usize),
                oids::SECP521R1 => (SignAlg::EcdsaP521Sha512, 66usize),
                _ => {
                    return Err(AppError::key(
                        ncanode_types::messages::KEY_CANT_EXTRACT_PRIVATE_KEY,
                    ));
                }
            };
            let d = BigUint::from_bytes_be(&raw_d);
            let key_bytes = uint_to_be_padded(&d, scalar_len);
            Ok(PrivateKeyMaterial {
                sign_alg,
                key_bytes,
                params_oid: Some(curve_oid),
                pkcs8_der: pkcs8_der.to_vec(),
            })
        }
        _ => {
            let (sign_alg, curve, d) = decode_gost_pkcs8(pkcs8_der)?;
            Ok(PrivateKeyMaterial {
                sign_alg,
                key_bytes: uint_to_be_padded(&d, curve.coord_len),
                params_oid: Some(curve.oid.to_string()),
                pkcs8_der: pkcs8_der.to_vec(),
            })
        }
    }
}

/// Signs `data` with `key` using `key.sign_alg`.
pub fn sign_data(key: &PrivateKeyMaterial, data: &[u8]) -> Result<Vec<u8>, AppError> {
    sign_data_with_alg(key, key.sign_alg, data)
}

/// Signs `data` with `key` using an explicit `SignAlg` (e.g. RSA key signing RS384/RS512).
pub fn sign_data_with_alg(
    key: &PrivateKeyMaterial,
    alg: SignAlg,
    data: &[u8],
) -> Result<Vec<u8>, AppError> {
    let hash = digest(alg.digest_alg(), data)?;
    sign_digest_with_alg(key, alg, &hash)
}

/// Signs a precomputed `digest` using `key.sign_alg`.
pub fn sign_digest(key: &PrivateKeyMaterial, digest_bytes: &[u8]) -> Result<Vec<u8>, AppError> {
    sign_digest_with_alg(key, key.sign_alg, digest_bytes)
}

/// Signs a precomputed `digest` using `key` and an explicit `SignAlg`.
pub fn sign_digest_with_alg(
    key: &PrivateKeyMaterial,
    alg: SignAlg,
    digest_bytes: &[u8],
) -> Result<Vec<u8>, AppError> {
    let expected_len = alg.digest_alg().output_len();
    if digest_bytes.len() != expected_len {
        return Err(AppError::client(format!(
            "Invalid digest length for {:?}: got {}, expected {expected_len}",
            alg,
            digest_bytes.len()
        )));
    }

    match alg {
        SignAlg::RsaSha1 | SignAlg::RsaSha256 | SignAlg::RsaSha384 | SignAlg::RsaSha512 => {
            let rsa_priv = extract_rsa_private(key)?;
            let scheme = match alg {
                SignAlg::RsaSha1 => Pkcs1v15Sign::new::<Sha1>(),
                SignAlg::RsaSha256 => Pkcs1v15Sign::new::<Sha256>(),
                SignAlg::RsaSha384 => Pkcs1v15Sign::new::<Sha384>(),
                SignAlg::RsaSha512 => Pkcs1v15Sign::new::<Sha512>(),
                _ => unreachable!(),
            };
            rsa_priv
                .sign_with_rng(&mut rand::rngs::OsRng, scheme, digest_bytes)
                .map_err(|e| AppError::server(format!("RSA signing failed: {e}")))
        }
        SignAlg::EcdsaP256Sha256 => {
            let d_bytes = extract_ec_scalar_bytes(key, 32)?;
            let sk = p256::ecdsa::SigningKey::from_slice(&d_bytes)
                .map_err(|e| AppError::server(format!("Invalid P-256 private key: {e}")))?;
            let sig: p256::ecdsa::Signature = sk
                .sign_prehash(digest_bytes)
                .map_err(|e| AppError::server(format!("P-256 ECDSA sign failed: {e}")))?;
            Ok(sig.to_der().as_bytes().to_vec())
        }
        SignAlg::EcdsaP384Sha384 => {
            let d_bytes = extract_ec_scalar_bytes(key, 48)?;
            let sk = p384::ecdsa::SigningKey::from_slice(&d_bytes)
                .map_err(|e| AppError::server(format!("Invalid P-384 private key: {e}")))?;
            let sig: p384::ecdsa::Signature = sk
                .sign_prehash(digest_bytes)
                .map_err(|e| AppError::server(format!("P-384 ECDSA sign failed: {e}")))?;
            Ok(sig.to_der().as_bytes().to_vec())
        }
        SignAlg::EcdsaP521Sha512 => {
            let d_bytes = extract_ec_scalar_bytes(key, 66)?;
            let sk = p521::ecdsa::SigningKey::from_slice(&d_bytes)
                .map_err(|e| AppError::server(format!("Invalid P-521 private key: {e}")))?;
            let sig: p521::ecdsa::Signature = sk
                .sign_prehash(digest_bytes)
                .map_err(|e| AppError::server(format!("P-521 ECDSA sign failed: {e}")))?;
            Ok(sig.to_der().as_bytes().to_vec())
        }
        SignAlg::Gost2004 | SignAlg::Gost2015_256 | SignAlg::Gost2015_512 => {
            let (curve, d) = extract_gost_private(key, alg)?;
            if alg == SignAlg::Gost2015_512 && curve.n.bits() < 505 {
                return Err(AppError::client(
                    "Key too weak for ECGOST3410-2015-512",
                ));
            }
            if alg == SignAlg::Gost2015_256 && curve.n.bits() > 256 {
                return Err(AppError::client(
                    "Key out of range for ECGOST3410-2015-256",
                ));
            }
            gost_sign_digest(&curve, &d, digest_bytes)
        }
    }
}

/// Verifies `signature` over `data` using `spki_der` and `sign_alg_oid` (or JCA name / XML URI).
pub fn verify_data(
    spki_der: &[u8],
    sign_alg_oid: &str,
    data: &[u8],
    signature: &[u8],
) -> Result<bool, AppError> {
    let trimmed = sign_alg_oid.trim();
    // Handle additional legacy certificate/CMS OIDs (MD5withRSA, SHA224withRSA, ECDSA-SHA1/224, CryptoPro 2001)
    match trimmed {
        oids::MD5_WITH_RSA | "MD5WithRSAEncryption" | "MD5withRSA" => {
            let hash = digest(DigestAlg::Md5, data)?;
            return verify_rsa_md5_digest(spki_der, &hash, signature);
        }
        oids::SHA224_WITH_RSA | "SHA224WithRSAEncryption" | "SHA224withRSA" => {
            let hash = digest(DigestAlg::Sha224, data)?;
            let pub_key = decode_rsa_spki(spki_der)?;
            return Ok(pub_key
                .verify(Pkcs1v15Sign::new::<Sha224>(), &hash, signature)
                .is_ok());
        }
        oids::ECDSA_WITH_SHA1 | "SHA1withECDSA" | "SHA1WITHECDSA" => {
            let hash = digest(DigestAlg::Sha1, data)?;
            return verify_ecdsa_any_curve_der(spki_der, &hash, signature);
        }
        oids::ECDSA_WITH_SHA224 | "SHA224withECDSA" | "SHA224WITHECDSA" => {
            let hash = digest(DigestAlg::Sha224, data)?;
            return verify_ecdsa_any_curve_der(spki_der, &hash, signature);
        }
        oids::CRYPTOPRO_GOSTR3411_94_WITH_GOSTR3410_2001 | "ECGOST3410" => {
            let hash = digest_by_oid(oids::CRYPTOPRO_GOSTR3411_94, data)?;
            let (curve, qx, qy) = decode_gost_spki(spki_der)?;
            return gost_verify_digest(&curve, &qx, &qy, &hash, signature, true);
        }
        _ => {}
    }

    let alg = SignAlg::from_oid_or_name(trimmed)
        .ok_or_else(|| AppError::client(format!("Unsupported signature algorithm: {sign_alg_oid}")))?;
    let hash = digest(alg.digest_alg(), data)?;
    verify_digest(spki_der, alg, &hash, signature)
}

/// Verifies `signature` over a precomputed `digest` using `spki_der` and `SignAlg`.
pub fn verify_digest(
    spki_der: &[u8],
    alg: SignAlg,
    digest_bytes: &[u8],
    signature: &[u8],
) -> Result<bool, AppError> {
    match alg {
        SignAlg::RsaSha1 | SignAlg::RsaSha256 | SignAlg::RsaSha384 | SignAlg::RsaSha512 => {
            let pub_key = decode_rsa_spki(spki_der)?;
            let scheme = match alg {
                SignAlg::RsaSha1 => Pkcs1v15Sign::new::<Sha1>(),
                SignAlg::RsaSha256 => Pkcs1v15Sign::new::<Sha256>(),
                SignAlg::RsaSha384 => Pkcs1v15Sign::new::<Sha384>(),
                SignAlg::RsaSha512 => Pkcs1v15Sign::new::<Sha512>(),
                _ => unreachable!(),
            };
            Ok(pub_key.verify(scheme, digest_bytes, signature).is_ok())
        }
        SignAlg::EcdsaP256Sha256 | SignAlg::EcdsaP384Sha384 | SignAlg::EcdsaP521Sha512 => {
            verify_ecdsa_any_curve_der(spki_der, digest_bytes, signature)
        }
        SignAlg::Gost2004 => {
            let (curve, qx, qy) = decode_gost_spki(spki_der)?;
            gost_verify_digest(&curve, &qx, &qy, digest_bytes, signature, true)
        }
        SignAlg::Gost2015_256 => {
            let (curve, qx, qy) = decode_gost_spki(spki_der)?;
            if curve.n.bits() > 256 {
                return Ok(false);
            }
            gost_verify_digest(&curve, &qx, &qy, digest_bytes, signature, false)
        }
        SignAlg::Gost2015_512 => {
            let (curve, qx, qy) = decode_gost_spki(spki_der)?;
            if curve.n.bits() < 505 {
                return Ok(false);
            }
            gost_verify_digest(&curve, &qx, &qy, digest_bytes, signature, false)
        }
    }
}

/// Verifies `signature` over a precomputed `digest` by signature OID / JCA name / XML URI.
pub fn verify_digest_by_oid(
    spki_der: &[u8],
    sign_alg_oid: &str,
    digest_bytes: &[u8],
    signature: &[u8],
) -> Result<bool, AppError> {
    let trimmed = sign_alg_oid.trim();
    match trimmed {
        oids::MD5_WITH_RSA | "MD5WithRSAEncryption" | "MD5withRSA" => {
            return verify_rsa_md5_digest(spki_der, digest_bytes, signature);
        }
        oids::SHA224_WITH_RSA | "SHA224WithRSAEncryption" | "SHA224withRSA" => {
            let pub_key = decode_rsa_spki(spki_der)?;
            return Ok(pub_key
                .verify(Pkcs1v15Sign::new::<Sha224>(), digest_bytes, signature)
                .is_ok());
        }
        oids::RSA_ENCRYPTION | "RSA" => {
            return match digest_bytes.len() {
                16 => verify_rsa_md5_digest(spki_der, digest_bytes, signature),
                20 => verify_digest(spki_der, SignAlg::RsaSha1, digest_bytes, signature),
                28 => {
                    let pub_key = decode_rsa_spki(spki_der)?;
                    Ok(pub_key
                        .verify(Pkcs1v15Sign::new::<Sha224>(), digest_bytes, signature)
                        .is_ok())
                }
                32 => verify_digest(spki_der, SignAlg::RsaSha256, digest_bytes, signature),
                48 => verify_digest(spki_der, SignAlg::RsaSha384, digest_bytes, signature),
                64 => verify_digest(spki_der, SignAlg::RsaSha512, digest_bytes, signature),
                _ => Ok(false),
            };
        }
        oids::ID_EC_PUBLIC_KEY
        | "EC"
        | "ECDSA"
        | oids::ECDSA_WITH_SHA1
        | oids::ECDSA_WITH_SHA224
        | "SHA1withECDSA"
        | "SHA224withECDSA" => {
            return verify_ecdsa_any_curve_der(spki_der, digest_bytes, signature);
        }
        oids::GOST34310_2004_KEY
        | oids::CRYPTOPRO_GOSTR3410_2001_KEY
        | oids::GAMMA_GOSTR34310_2004_KEY => {
            return verify_digest(spki_der, SignAlg::Gost2004, digest_bytes, signature);
        }
        oids::GOST3410_2015_256_KEY => {
            return verify_digest(spki_der, SignAlg::Gost2015_256, digest_bytes, signature);
        }
        oids::GOST3410_2015_512_KEY => {
            return verify_digest(spki_der, SignAlg::Gost2015_512, digest_bytes, signature);
        }
        _ => {}
    }
    let alg = SignAlg::from_oid_or_name(trimmed).ok_or_else(|| {
        AppError::client(format!("Unsupported signature algorithm: {sign_alg_oid}"))
    })?;
    verify_digest(spki_der, alg, digest_bytes, signature)
}

/// Verifies `cert`'s X.509 TBSCertificate signature using `issuer`'s public key.
/// Returns `Ok(false)` on mismatched key type or invalid signature (matching `CertificateWrapper.verify`).
pub fn verify_cert_signature(cert: &ParsedCert, issuer: &ParsedCert) -> Result<bool, AppError> {
    match verify_data(
        &issuer.spki_der,
        &cert.sign_alg_oid,
        &cert.tbs_der,
        &cert.signature_bytes,
    ) {
        Ok(valid) => Ok(valid),
        Err(_) => Ok(false),
    }
}

/// Signs `signing_input` for JWT/JWS according to `jose_alg`
/// (`GG2015`, `GG2004`, `ES256`, `ES384`, `ES512`, `RS256`, `RS384`, `RS512`).
/// Note: ECDSA signatures in JOSE use fixed-width IEEE P1363 `R || S` (RFC 7518 §3.4).
pub fn sign_jose(
    key: &PrivateKeyMaterial,
    jose_alg: &str,
    signing_input: &[u8],
) -> Result<Vec<u8>, AppError> {
    match jose_alg {
        "GG2015" => sign_data_with_alg(key, SignAlg::Gost2015_512, signing_input),
        "GG2004" => sign_data_with_alg(key, SignAlg::Gost2004, signing_input),
        "RS256" => sign_data_with_alg(key, SignAlg::RsaSha256, signing_input),
        "RS384" => sign_data_with_alg(key, SignAlg::RsaSha384, signing_input),
        "RS512" => sign_data_with_alg(key, SignAlg::RsaSha512, signing_input),
        "ES256" => {
            let der_sig = sign_data_with_alg(key, SignAlg::EcdsaP256Sha256, signing_input)?;
            ecdsa_der_to_p1363(&der_sig, 32)
        }
        "ES384" => {
            let der_sig = sign_data_with_alg(key, SignAlg::EcdsaP384Sha384, signing_input)?;
            ecdsa_der_to_p1363(&der_sig, 48)
        }
        "ES512" => {
            let der_sig = sign_data_with_alg(key, SignAlg::EcdsaP521Sha512, signing_input)?;
            ecdsa_der_to_p1363(&der_sig, 66)
        }
        other => Err(AppError::client(format!("Unsupported algorithm: {other}"))),
    }
}

/// Verifies a JWT/JWS `signature` over `signing_input` for `jose_alg` using `spki_der`.
pub fn verify_jose(
    spki_der: &[u8],
    jose_alg: &str,
    signing_input: &[u8],
    signature: &[u8],
) -> Result<bool, AppError> {
    let res = match jose_alg {
        "GG2015" => verify_data(
            spki_der,
            oids::GOST3411_2015_WITH_GOST3410_2015_512,
            signing_input,
            signature,
        ),
        "GG2004" => verify_data(
            spki_der,
            oids::GOST34311_95_WITH_GOST34310_2004,
            signing_input,
            signature,
        ),
        "RS256" => verify_data(spki_der, oids::SHA256_WITH_RSA, signing_input, signature),
        "RS384" => verify_data(spki_der, oids::SHA384_WITH_RSA, signing_input, signature),
        "RS512" => verify_data(spki_der, oids::SHA512_WITH_RSA, signing_input, signature),
        "ES256" => {
            let Ok(der_sig) = ecdsa_p1363_to_der(signature, 32) else {
                return Ok(false);
            };
            verify_data(spki_der, oids::ECDSA_WITH_SHA256, signing_input, &der_sig)
        }
        "ES384" => {
            let Ok(der_sig) = ecdsa_p1363_to_der(signature, 48) else {
                return Ok(false);
            };
            verify_data(spki_der, oids::ECDSA_WITH_SHA384, signing_input, &der_sig)
        }
        "ES512" => {
            let Ok(der_sig) = ecdsa_p1363_to_der(signature, 66) else {
                return Ok(false);
            };
            verify_data(spki_der, oids::ECDSA_WITH_SHA512, signing_input, &der_sig)
        }
        other => return Err(AppError::client(format!("Unsupported algorithm: {other}"))),
    };
    match res {
        Ok(v) => Ok(v),
        Err(_) => Ok(false),
    }
}

/// Converts ASN.1 DER `Ecdsa-Sig-Value` into fixed-width IEEE P1363 `R || S` (`2 * coord_len` bytes).
pub fn ecdsa_der_to_p1363(der_sig: &[u8], coord_len: usize) -> Result<Vec<u8>, AppError> {
    let seq = asn1::parse_single(der_sig)
        .map_err(|e| AppError::client(format!("Invalid DER ECDSA signature: {e}")))?;
    let items = seq
        .children()
        .map_err(|e| AppError::client(format!("Invalid DER ECDSA sequence: {e}")))?;
    if items.len() != 2 {
        return Err(AppError::client("ECDSA DER signature must have 2 integers"));
    }
    let r = strip_leading_zeros(
        items[0]
            .as_integer_bytes()
            .map_err(|e| AppError::client(format!("Invalid ECDSA r: {e}")))?,
    );
    let s = strip_leading_zeros(
        items[1]
            .as_integer_bytes()
            .map_err(|e| AppError::client(format!("Invalid ECDSA s: {e}")))?,
    );
    if r.len() > coord_len || s.len() > coord_len {
        return Err(AppError::client("ECDSA integer exceeds curve coordinate size"));
    }
    let mut out = vec![0u8; coord_len * 2];
    out[coord_len - r.len()..coord_len].copy_from_slice(r);
    out[coord_len * 2 - s.len()..coord_len * 2].copy_from_slice(s);
    Ok(out)
}

/// Converts fixed-width IEEE P1363 `R || S` (`2 * coord_len` bytes) into ASN.1 DER `Ecdsa-Sig-Value`.
pub fn ecdsa_p1363_to_der(p1363_sig: &[u8], coord_len: usize) -> Result<Vec<u8>, AppError> {
    if p1363_sig.len() != coord_len * 2 {
        return Err(AppError::client("Invalid P1363 ECDSA signature length"));
    }
    let r_der = encode_uint_be(&p1363_sig[..coord_len]);
    let s_der = encode_uint_be(&p1363_sig[coord_len..]);
    Ok(encode_sequence(&[&r_der, &s_der]))
}

fn verify_rsa_md5_digest(
    spki_der: &[u8],
    md5_hash: &[u8],
    signature: &[u8],
) -> Result<bool, AppError> {
    if md5_hash.len() != 16 {
        return Ok(false);
    }
    // RFC 8017 §9.2 DigestInfo prefix for MD5
    const MD5_PREFIX: [u8; 18] = [
        0x30, 0x20, 0x30, 0x0c, 0x06, 0x08, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x05, 0x05,
        0x00, 0x04, 0x10,
    ];
    let mut di = [0u8; 34];
    di[..18].copy_from_slice(&MD5_PREFIX);
    di[18..].copy_from_slice(md5_hash);
    let pub_key = decode_rsa_spki(spki_der)?;
    Ok(pub_key
        .verify(Pkcs1v15Sign::new_unprefixed(), &di, signature)
        .is_ok())
}

fn decode_rsa_spki(spki_der: &[u8]) -> Result<RsaPublicKey, AppError> {
    let spki = asn1::parse_single(spki_der)
        .map_err(|e| AppError::client(format!("Invalid RSA SPKI DER: {e}")))?;
    let parts = spki
        .children()
        .map_err(|e| AppError::client(format!("Invalid RSA SPKI sequence: {e}")))?;
    if parts.len() < 2 {
        return Err(AppError::client("Truncated RSA SubjectPublicKeyInfo"));
    }
    let alg_items = parts[0]
        .children()
        .map_err(|e| AppError::client(format!("Invalid RSA AlgorithmIdentifier: {e}")))?;
    if alg_items.is_empty() {
        return Err(AppError::client("Empty RSA AlgorithmIdentifier"));
    }
    let oid = alg_items[0]
        .as_oid()
        .map_err(|e| AppError::client(format!("Invalid RSA key OID: {e}")))?;
    if oid != oids::RSA_ENCRYPTION {
        return Err(AppError::client(format!(
            "Expected rsaEncryption SPKI, got OID {oid}"
        )));
    }
    let (_, bit_bytes) = parts[1]
        .as_bit_string()
        .map_err(|e| AppError::client(format!("Invalid RSA SPKI BIT STRING: {e}")))?;
    let rsa_seq = asn1::parse_single(bit_bytes)
        .map_err(|e| AppError::client(format!("Invalid RSAPublicKey DER: {e}")))?;
    let nums = rsa_seq
        .children()
        .map_err(|e| AppError::client(format!("Invalid RSAPublicKey sequence: {e}")))?;
    if nums.len() < 2 {
        return Err(AppError::client("Truncated RSAPublicKey"));
    }
    let n = RsaBigUint::from_bytes_be(strip_leading_zeros(
        nums[0]
            .as_integer_bytes()
            .map_err(|e| AppError::client(format!("Invalid RSA modulus: {e}")))?,
    ));
    let e = RsaBigUint::from_bytes_be(strip_leading_zeros(
        nums[1]
            .as_integer_bytes()
            .map_err(|e| AppError::client(format!("Invalid RSA exponent: {e}")))?,
    ));
    RsaPublicKey::new_with_max_size(n, e, RSA_MAX_MODULUS_BITS)
        .map_err(|e| AppError::client(format!("Invalid RSA public key parameters: {e}")))
}

fn decode_rsa_pkcs1_private(pkcs1_der: &[u8]) -> Result<RsaPrivateKey, AppError> {
    let seq = asn1::parse_single(pkcs1_der).map_err(|_| {
        AppError::key(ncanode_types::messages::KEY_CANT_EXTRACT_PRIVATE_KEY)
    })?;
    let items = seq.children().map_err(|_| {
        AppError::key(ncanode_types::messages::KEY_CANT_EXTRACT_PRIVATE_KEY)
    })?;
    if items.len() < 6 {
        return Err(AppError::key(
            ncanode_types::messages::KEY_CANT_EXTRACT_PRIVATE_KEY,
        ));
    }
    let to_uint = |idx: usize| -> Result<RsaBigUint, AppError> {
        let b = items[idx].as_integer_bytes().map_err(|_| {
            AppError::key(ncanode_types::messages::KEY_CANT_EXTRACT_PRIVATE_KEY)
        })?;
        Ok(RsaBigUint::from_bytes_be(strip_leading_zeros(b)))
    };
    let n = to_uint(1)?;
    let e = to_uint(2)?;
    let d = to_uint(3)?;
    let p = to_uint(4)?;
    let q = to_uint(5)?;
    let priv_key = RsaPrivateKey::from_components(n, e, d, vec![p, q]).map_err(|_| {
        AppError::key(ncanode_types::messages::KEY_CANT_EXTRACT_PRIVATE_KEY)
    })?;
    Ok(priv_key)
}

fn extract_rsa_private(key: &PrivateKeyMaterial) -> Result<RsaPrivateKey, AppError> {
    if !key.key_bytes.is_empty()
        && let Ok(pk) = decode_rsa_pkcs1_private(&key.key_bytes)
    {
        return Ok(pk);
    }
    if !key.pkcs8_der.is_empty() {
        let parsed = parse_pkcs8_private_key(&key.pkcs8_der, None)?;
        return decode_rsa_pkcs1_private(&parsed.key_bytes);
    }
    Err(AppError::key(
        ncanode_types::messages::KEY_CANT_EXTRACT_PRIVATE_KEY,
    ))
}

fn extract_ec_scalar_bytes(key: &PrivateKeyMaterial, expected_len: usize) -> Result<Vec<u8>, AppError> {
    if key.key_bytes.len() == expected_len {
        return Ok(key.key_bytes.clone());
    }
    if !key.pkcs8_der.is_empty() {
        let parsed = parse_pkcs8_private_key(&key.pkcs8_der, None)?;
        if parsed.key_bytes.len() == expected_len {
            return Ok(parsed.key_bytes);
        }
    }
    Err(AppError::client(format!(
        "ECDSA private key curve mismatch (expected {expected_len}-byte scalar)"
    )))
}

fn extract_gost_private(
    key: &PrivateKeyMaterial,
    fallback_alg: SignAlg,
) -> Result<(GostCurve, BigUint), AppError> {
    if !key.key_bytes.is_empty() {
        let curve = key
            .params_oid
            .as_deref()
            .and_then(GostCurve::by_oid)
            .or_else(|| GostCurve::default_for_sign_alg(key.sign_alg))
            .or_else(|| GostCurve::default_for_sign_alg(fallback_alg))
            .ok_or_else(|| AppError::client("Missing GOST curve parameters"))?;
        let d = BigUint::from_bytes_be(&key.key_bytes);
        return Ok((curve, d));
    }
    if !key.pkcs8_der.is_empty() {
        let (_, curve, d) = decode_gost_pkcs8(&key.pkcs8_der)?;
        return Ok((curve, d));
    }
    Err(AppError::key(
        ncanode_types::messages::KEY_CANT_EXTRACT_PRIVATE_KEY,
    ))
}

fn verify_ecdsa_any_curve_der(
    spki_der: &[u8],
    digest_bytes: &[u8],
    signature: &[u8],
) -> Result<bool, AppError> {
    let (curve_oid, sec1_bytes) = decode_ec_spki(spki_der)?;
    match curve_oid.as_str() {
        oids::SECP256R1 => {
            let vk = p256::ecdsa::VerifyingKey::from_sec1_bytes(&sec1_bytes)
                .map_err(|e| AppError::client(format!("Invalid P-256 public key: {e}")))?;
            let sig = if let Ok(s) = p256::ecdsa::Signature::from_der(signature) {
                s
            } else if signature.len() == 64
                && let Ok(s) = p256::ecdsa::Signature::from_slice(signature)
            {
                s
            } else {
                return Ok(false);
            };
            let sig = sig.normalize_s().unwrap_or(sig);
            Ok(vk.verify_prehash(digest_bytes, &sig).is_ok())
        }
        oids::SECP384R1 => {
            let vk = p384::ecdsa::VerifyingKey::from_sec1_bytes(&sec1_bytes)
                .map_err(|e| AppError::client(format!("Invalid P-384 public key: {e}")))?;
            let sig = if let Ok(s) = p384::ecdsa::Signature::from_der(signature) {
                s
            } else if signature.len() == 96
                && let Ok(s) = p384::ecdsa::Signature::from_slice(signature)
            {
                s
            } else {
                return Ok(false);
            };
            let sig = sig.normalize_s().unwrap_or(sig);
            Ok(vk.verify_prehash(digest_bytes, &sig).is_ok())
        }
        oids::SECP521R1 => {
            let vk = p521::ecdsa::VerifyingKey::from_sec1_bytes(&sec1_bytes)
                .map_err(|e| AppError::client(format!("Invalid P-521 public key: {e}")))?;
            let sig = if let Ok(s) = p521::ecdsa::Signature::from_der(signature) {
                s
            } else if signature.len() == 132
                && let Ok(s) = p521::ecdsa::Signature::from_slice(signature)
            {
                s
            } else {
                return Ok(false);
            };
            let sig = sig.normalize_s().unwrap_or(sig);
            Ok(vk.verify_prehash(digest_bytes, &sig).is_ok())
        }
        other => Err(AppError::client(format!(
            "Unsupported ECDSA curve OID: {other}"
        ))),
    }
}

fn decode_ec_spki(spki_der: &[u8]) -> Result<(String, Vec<u8>), AppError> {
    let spki = asn1::parse_single(spki_der)
        .map_err(|e| AppError::client(format!("Invalid EC SPKI DER: {e}")))?;
    let parts = spki
        .children()
        .map_err(|e| AppError::client(format!("Invalid EC SPKI sequence: {e}")))?;
    if parts.len() < 2 {
        return Err(AppError::client("Truncated EC SubjectPublicKeyInfo"));
    }
    let alg_items = parts[0]
        .children()
        .map_err(|e| AppError::client(format!("Invalid EC AlgorithmIdentifier: {e}")))?;
    if alg_items.len() < 2 {
        return Err(AppError::client("Missing EC curve OID in SPKI"));
    }
    let key_oid = alg_items[0]
        .as_oid()
        .map_err(|e| AppError::client(format!("Invalid EC key OID: {e}")))?;
    if key_oid != oids::ID_EC_PUBLIC_KEY {
        return Err(AppError::client(format!(
            "Expected id-ecPublicKey, got OID {key_oid}"
        )));
    }
    let curve_oid = alg_items[1]
        .as_oid()
        .map_err(|e| AppError::client(format!("Invalid EC curve OID: {e}")))?;
    let (_, bit_bytes) = parts[1]
        .as_bit_string()
        .map_err(|e| AppError::client(format!("Invalid EC SPKI BIT STRING: {e}")))?;
    Ok((curve_oid, bit_bytes.to_vec()))
}
