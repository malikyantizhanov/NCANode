//! JWT and JWS signing & verification (`GG2015`, `GG2004`, `ES256/384/512`, `RS256/384/512`).

pub mod backend;
pub mod jws;
pub mod jwt;
pub mod types;
pub mod x509;

pub use backend::{
    JoseBackend, KalkanJoseBackend, sign_with_standard_or_kalkan, verify_with_standard_or_kalkan,
};
pub use jws::{add_jws_signers, jws_to_compact, parse_compact_jws, sign_jws, verify_jws};
pub use jwt::{decode_jwt, decode_jwt_with_options, encode_jwt};
pub use types::{
    DecodedJwtContent, JoseAlg, JwsSignRequest, JwsSignResponse, JwsSignerInfo, JwsSignerRequest,
    JwsVerifyRequest, JwsVerifyResponse, JwtDecodeRequest, JwtDecodeResponse, JwtEncodeRequest,
    JwtEncodeResponse, JwtHeader, JwtPayload, JwtRequest, JwtVerifyOptions,
};

use chrono::{DateTime, Utc};
use ncanode_types::AppError;
use std::sync::Arc;

/// Validates that `alg` is one of the supported JOSE signature algorithms.
pub fn supported_jose_alg(alg: &str) -> Result<&'static str, AppError> {
    JoseAlg::from_header_str(alg).map(JoseAlg::as_str)
}

/// High-level stateless JOSE service wrapping a [`JoseBackend`].
#[derive(Clone)]
pub struct JoseService {
    backend: Arc<dyn JoseBackend>,
}

impl Default for JoseService {
    fn default() -> Self {
        Self::new(Arc::new(KalkanJoseBackend))
    }
}

impl JoseService {
    pub fn new(backend: Arc<dyn JoseBackend>) -> Self {
        Self { backend }
    }

    pub fn backend(&self) -> &dyn JoseBackend {
        self.backend.as_ref()
    }

    pub fn jwt_encode(&self, request: &JwtEncodeRequest) -> Result<JwtEncodeResponse, AppError> {
        encode_jwt(self.backend.as_ref(), request)
    }

    pub fn jwt_decode(
        &self,
        request: &JwtDecodeRequest,
        validation_time: DateTime<Utc>,
    ) -> Result<JwtDecodeResponse, AppError> {
        decode_jwt(self.backend.as_ref(), request, validation_time)
    }

    pub fn jwt_decode_with_options(
        &self,
        request: &JwtDecodeRequest,
        options: &JwtVerifyOptions,
    ) -> Result<JwtDecodeResponse, AppError> {
        decode_jwt_with_options(self.backend.as_ref(), request, options)
    }

    pub fn jws_sign(&self, request: &JwsSignRequest) -> Result<JwsSignResponse, AppError> {
        sign_jws(self.backend.as_ref(), request)
    }

    pub fn jws_add_signers(&self, request: &JwsSignRequest) -> Result<JwsSignResponse, AppError> {
        add_jws_signers(self.backend.as_ref(), request)
    }

    pub fn jws_verify(
        &self,
        request: &JwsVerifyRequest,
        validation_time: DateTime<Utc>,
    ) -> Result<JwsVerifyResponse, AppError> {
        verify_jws(self.backend.as_ref(), request, validation_time)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;
    use chrono::TimeZone;
    use ncanode_kalkan::{ParsedCert, Pkcs12KeyEntry, PrivateKeyMaterial, SignAlg};
    use ncanode_types::{
        CertificateKeyUsage, CertificateRevocation, CertificateRevocationStatus, messages,
    };
    use rsa::pkcs8::{EncodePrivateKey as _, EncodePublicKey as _};
    use serde_json::{Value, json};
    use sha2::{Digest as _, Sha256, Sha512};
    use std::collections::{HashMap, HashSet};

    /// Fixed reference validation date per AGENTS.md (`2026-09-02T11:00:00Z`).
    fn reference_date() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 9, 2, 11, 0, 0).unwrap()
    }

    /// Builds a minimal valid DER-encoded X.509v3 certificate wrapping `spki_der` and `sign_alg_oid`.
    fn build_synthetic_x509_der(
        serial: &[u8],
        cn: &str,
        sign_alg_oid: &[u8],
        spki_der: &[u8],
    ) -> Vec<u8> {
        fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
            let mut out = vec![tag];
            let len = content.len();
            if len < 0x80 {
                out.push(len as u8);
            } else if len <= 0xff {
                out.push(0x81);
                out.push(len as u8);
            } else {
                out.push(0x82);
                out.push((len >> 8) as u8);
                out.push((len & 0xff) as u8);
            }
            out.extend_from_slice(content);
            out
        }

        let version = der_tlv(0xa0, &der_tlv(0x02, &[0x02]));
        let serial_int = der_tlv(0x02, serial);
        let alg_id = der_tlv(
            0x30,
            &[der_tlv(0x06, sign_alg_oid), vec![0x05, 0x00]].concat(),
        );
        let cn_ava = der_tlv(
            0x30,
            &[
                der_tlv(0x06, &[0x55, 0x04, 0x03]),
                der_tlv(0x0c, cn.as_bytes()),
            ]
            .concat(),
        );
        let name = der_tlv(0x30, &der_tlv(0x31, &cn_ava));
        // Validity: 2026-05-08T00:00:00Z .. 2027-05-07T23:59:59Z
        let validity = der_tlv(
            0x30,
            &[
                der_tlv(0x18, b"20260508000000Z"),
                der_tlv(0x18, b"20270507235959Z"),
            ]
            .concat(),
        );
        let tbs = der_tlv(
            0x30,
            &[
                version,
                serial_int,
                alg_id.clone(),
                name.clone(),
                validity,
                name,
                spki_der.to_vec(),
            ]
            .concat(),
        );
        let mut sig_bits = vec![0x00];
        sig_bits.extend_from_slice(&[0xaa; 64]);
        let sig_val = der_tlv(0x03, &sig_bits);
        der_tlv(0x30, &[tbs, alg_id, sig_val].concat())
    }

    struct TestJoseBackend {
        entries: HashMap<String, (String, Pkcs12KeyEntry)>,
        active_revocations: bool,
    }

    impl TestJoseBackend {
        fn new(active_revocations: bool) -> Self {
            let mut entries = HashMap::new();

            // 1. GOST 2015-512 test key using real NCA GOST 2015 test CA cert metadata + synthetic SPKI
            let gost2015_spki = {
                // SPKI with GOST 2015-512 OID 1.2.398.3.10.1.1.2.3.2 (16 + 132 = 148 = 0x94 bytes)
                let mut v = vec![
                    0x30, 0x81, 0x94, 0x30, 0x0e, 0x06, 0x0a, 0x2a, 0x83, 0x0e, 0x03, 0x0a, 0x01,
                    0x01, 0x02, 0x03, 0x02, 0x05, 0x00, 0x03, 0x81, 0x81, 0x00,
                ];
                v.extend_from_slice(&[0x15u8; 128]);
                v
            };
            let gost2015_der = build_synthetic_x509_der(
                &[0x6c, 0x42, 0x56, 0x59],
                "ТЕСТОВ ТЕСТ",
                &[0x2a, 0x83, 0x0e, 0x03, 0x0a, 0x01, 0x01, 0x02, 0x03, 0x02],
                &gost2015_spki,
            );
            let gost2015_cert = x509::parse_cert_der_fallback(&gost2015_der).unwrap();

            // Real CA certificate from src/test/resources/ca/nca_gost2015_test.cer as chain cert
            let ca_path = concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../../src/test/resources/ca/nca_gost2015_test.cer"
            );
            let ca_bytes = std::fs::read(ca_path).expect("nca_gost2015_test.cer fixture");
            let ca_cert = x509::parse_cert_any(&ca_bytes).expect("parse real GOST 2015 CA cert");

            entries.insert(
                "KEY_GOST_2015".to_string(),
                (
                    "Qwerty12".to_string(),
                    Pkcs12KeyEntry {
                        alias: "gost2015".to_string(),
                        private_key: PrivateKeyMaterial {
                            sign_alg: SignAlg::Gost2015_512,
                            key_bytes: vec![0x15; 64],
                            params_oid: Some("1.2.398.3.10.1.1.2.3.2".to_string()),
                            pkcs8_der: Vec::new(),
                        },
                        certificate: gost2015_cert,
                        chain: vec![ca_cert],
                    },
                ),
            );

            // 2. GOST 2004 test key
            let gost2004_spki = {
                let mut v = vec![
                    0x30, 0x53, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x83, 0x0e, 0x03, 0x0a, 0x01, 0x01,
                    0x01, 0x02, 0x05, 0x00, 0x03, 0x42, 0x00,
                ];
                v.extend_from_slice(&[0x04u8; 65]);
                v
            };
            let gost2004_der = build_synthetic_x509_der(
                &[0x20, 0x04],
                "GOST 2004 USER",
                &[0x2a, 0x83, 0x0e, 0x03, 0x0a, 0x01, 0x01, 0x01, 0x02],
                &gost2004_spki,
            );
            let gost2004_cert = x509::parse_cert_der_fallback(&gost2004_der).unwrap();
            entries.insert(
                "KEY_GOST_2004".to_string(),
                (
                    "123456".to_string(),
                    Pkcs12KeyEntry {
                        alias: "gost2004".to_string(),
                        private_key: PrivateKeyMaterial {
                            sign_alg: SignAlg::Gost2004,
                            key_bytes: vec![0x04; 32],
                            params_oid: Some("1.2.398.3.10.1.1.1.2".to_string()),
                            pkcs8_der: Vec::new(),
                        },
                        certificate: gost2004_cert,
                        chain: Vec::new(),
                    },
                ),
            );

            // 3. Real pure-Rust P-256 ECDSA key (ES256)
            let p256_sk = p256::ecdsa::SigningKey::from_slice(&[0x26u8; 32]).unwrap();
            let p256_spki = p256_sk
                .verifying_key()
                .to_public_key_der()
                .unwrap()
                .into_vec();
            let p256_pkcs8 = p256_sk.to_pkcs8_der().unwrap().as_bytes().to_vec();
            let p256_cert_der = build_synthetic_x509_der(
                &[0x02, 0x56],
                "ECDSA P256 SIGNER",
                &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02],
                &p256_spki,
            );
            let p256_cert = x509::parse_cert_der_fallback(&p256_cert_der).unwrap();
            entries.insert(
                "KEY_ES256".to_string(),
                (
                    "pass256".to_string(),
                    Pkcs12KeyEntry {
                        alias: "es256".to_string(),
                        private_key: PrivateKeyMaterial {
                            sign_alg: SignAlg::EcdsaP256Sha256,
                            key_bytes: vec![0x26u8; 32],
                            params_oid: None,
                            pkcs8_der: p256_pkcs8,
                        },
                        certificate: p256_cert,
                        chain: Vec::new(),
                    },
                ),
            );

            // 4. Real pure-Rust P-384 ECDSA key (ES384)
            let p384_sk = p384::ecdsa::SigningKey::from_slice(&[0x38u8; 48]).unwrap();
            let p384_spki = p384_sk
                .verifying_key()
                .to_public_key_der()
                .unwrap()
                .into_vec();
            let p384_pkcs8 = p384_sk.to_pkcs8_der().unwrap().as_bytes().to_vec();
            let p384_cert_der = build_synthetic_x509_der(
                &[0x03, 0x84],
                "ECDSA P384 SIGNER",
                &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03],
                &p384_spki,
            );
            let p384_cert = x509::parse_cert_der_fallback(&p384_cert_der).unwrap();
            entries.insert(
                "KEY_ES384".to_string(),
                (
                    "pass384".to_string(),
                    Pkcs12KeyEntry {
                        alias: "es384".to_string(),
                        private_key: PrivateKeyMaterial {
                            sign_alg: SignAlg::EcdsaP384Sha384,
                            key_bytes: vec![0x38u8; 48],
                            params_oid: None,
                            pkcs8_der: p384_pkcs8,
                        },
                        certificate: p384_cert,
                        chain: Vec::new(),
                    },
                ),
            );

            // 5. Real pure-Rust P-521 ECDSA key (ES512)
            let mut p521_scalar = [0x11u8; 66];
            p521_scalar[0] = 0x00;
            let p521_sec = p521::SecretKey::from_slice(&p521_scalar).unwrap();
            let p521_spki = p521_sec
                .public_key()
                .to_public_key_der()
                .unwrap()
                .into_vec();
            let p521_pkcs8 = p521_sec.to_pkcs8_der().unwrap().as_bytes().to_vec();
            let p521_cert_der = build_synthetic_x509_der(
                &[0x05, 0x12],
                "ECDSA P521 SIGNER",
                &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x04],
                &p521_spki,
            );
            let p521_cert = x509::parse_cert_der_fallback(&p521_cert_der).unwrap();
            entries.insert(
                "KEY_ES512".to_string(),
                (
                    "pass512".to_string(),
                    Pkcs12KeyEntry {
                        alias: "es512".to_string(),
                        private_key: PrivateKeyMaterial {
                            sign_alg: SignAlg::EcdsaP521Sha512,
                            key_bytes: p521_scalar.to_vec(),
                            params_oid: None,
                            pkcs8_der: p521_pkcs8,
                        },
                        certificate: p521_cert,
                        chain: Vec::new(),
                    },
                ),
            );

            // 6. Real pure-Rust RSA-2048 key (RS256, RS384, RS512) using deterministic ChaCha/StdRng seed
            use rand::SeedableRng as _;
            let mut rng = rand::rngs::StdRng::seed_from_u64(0x004e_4341_3230_3236);
            let rsa_sk = rsa::RsaPrivateKey::new(&mut rng, 2048).unwrap();
            let rsa_spki = rsa_sk
                .to_public_key()
                .to_public_key_der()
                .unwrap()
                .into_vec();
            let rsa_pkcs8 = rsa_sk.to_pkcs8_der().unwrap().as_bytes().to_vec();
            let rsa_cert_der = build_synthetic_x509_der(
                &[0x09, 0x99],
                "RSA 2048 SIGNER",
                &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b],
                &rsa_spki,
            );
            let rsa_cert = x509::parse_cert_der_fallback(&rsa_cert_der).unwrap();
            entries.insert(
                "KEY_RSA".to_string(),
                (
                    "rsa123".to_string(),
                    Pkcs12KeyEntry {
                        alias: "rsa".to_string(),
                        private_key: PrivateKeyMaterial {
                            sign_alg: SignAlg::RsaSha256,
                            key_bytes: Vec::new(),
                            params_oid: None,
                            pkcs8_der: rsa_pkcs8,
                        },
                        certificate: rsa_cert,
                        chain: Vec::new(),
                    },
                ),
            );

            Self {
                entries,
                active_revocations,
            }
        }

        fn cert_b64(&self, key_id: &str) -> String {
            let der = &self.entries.get(key_id).unwrap().1.certificate.der;
            base64::engine::general_purpose::STANDARD.encode(der)
        }
    }

    impl JoseBackend for TestJoseBackend {
        fn read_pkcs12(
            &self,
            p12_base64: &str,
            alias: Option<&str>,
            password: &str,
        ) -> Result<Pkcs12KeyEntry, AppError> {
            let Some((expected_pw, entry)) = self.entries.get(p12_base64) else {
                return Err(AppError::key(messages::KEY_INVALID_FORMAT));
            };
            if password != expected_pw {
                return Err(AppError::key(messages::KEY_INVALID_PASSWORD));
            }
            if let Some(req_alias) = alias
                && req_alias != entry.alias
            {
                return Err(AppError::key(messages::key_alias_not_found(req_alias)));
            }
            Ok(entry.clone())
        }

        fn sign_jws_input(
            &self,
            alg: JoseAlg,
            entry: &Pkcs12KeyEntry,
            signing_input: &[u8],
        ) -> Result<Vec<u8>, AppError> {
            match alg {
                JoseAlg::GG2015 => {
                    // Deterministic 128-byte mock signature bound to SPKI + signing_input
                    let mut h1 = Sha512::new();
                    h1.update(b"GG2015-R:");
                    h1.update(&entry.certificate.spki_der);
                    h1.update(signing_input);
                    let mut h2 = Sha512::new();
                    h2.update(b"GG2015-S:");
                    h2.update(&entry.certificate.spki_der);
                    h2.update(signing_input);
                    let mut sig = Vec::with_capacity(128);
                    sig.extend_from_slice(&h1.finalize());
                    sig.extend_from_slice(&h2.finalize());
                    Ok(sig)
                }
                JoseAlg::GG2004 => {
                    // Deterministic 64-byte mock signature bound to SPKI + signing_input
                    let mut h1 = Sha256::new();
                    h1.update(b"GG2004-R:");
                    h1.update(&entry.certificate.spki_der);
                    h1.update(signing_input);
                    let mut h2 = Sha256::new();
                    h2.update(b"GG2004-S:");
                    h2.update(&entry.certificate.spki_der);
                    h2.update(signing_input);
                    let mut sig = Vec::with_capacity(64);
                    sig.extend_from_slice(&h1.finalize());
                    sig.extend_from_slice(&h2.finalize());
                    Ok(sig)
                }
                other => sign_with_standard_or_kalkan(other, &entry.private_key, signing_input),
            }
        }

        fn verify_jws_input(
            &self,
            alg: JoseAlg,
            cert: &ParsedCert,
            signing_input: &[u8],
            signature: &[u8],
        ) -> Result<bool, AppError> {
            match alg {
                JoseAlg::GG2015 => {
                    if signature.len() != 128 {
                        return Ok(false);
                    }
                    let mut h1 = Sha512::new();
                    h1.update(b"GG2015-R:");
                    h1.update(&cert.spki_der);
                    h1.update(signing_input);
                    let mut h2 = Sha512::new();
                    h2.update(b"GG2015-S:");
                    h2.update(&cert.spki_der);
                    h2.update(signing_input);
                    let mut expected = Vec::with_capacity(128);
                    expected.extend_from_slice(&h1.finalize());
                    expected.extend_from_slice(&h2.finalize());
                    Ok(signature == expected.as_slice())
                }
                JoseAlg::GG2004 => {
                    if signature.len() != 64 {
                        return Ok(false);
                    }
                    let mut h1 = Sha256::new();
                    h1.update(b"GG2004-R:");
                    h1.update(&cert.spki_der);
                    h1.update(signing_input);
                    let mut h2 = Sha256::new();
                    h2.update(b"GG2004-S:");
                    h2.update(&cert.spki_der);
                    h2.update(signing_input);
                    let mut expected = Vec::with_capacity(64);
                    expected.extend_from_slice(&h1.finalize());
                    expected.extend_from_slice(&h2.finalize());
                    Ok(signature == expected.as_slice())
                }
                other => {
                    verify_with_standard_or_kalkan(other, &cert.spki_der, signing_input, signature)
                }
            }
        }

        fn check_certificate(
            &self,
            cert: &ParsedCert,
            _extra_chain: &[ParsedCert],
            validation_time: DateTime<Utc>,
            check_ocsp: bool,
            check_crl: bool,
        ) -> Result<(bool, Vec<CertificateRevocationStatus>), AppError> {
            if !check_ocsp && !check_crl {
                return Ok((cert.is_date_valid(validation_time), Vec::new()));
            }
            if !self.active_revocations {
                return Ok((false, Vec::new()));
            }
            let mut revocations = Vec::new();
            if check_ocsp {
                revocations.push(CertificateRevocationStatus {
                    revoked: false,
                    by: CertificateRevocation::OCSP,
                    revocation_time: None,
                    reason: "OK".to_string(),
                });
            }
            if check_crl {
                revocations.push(CertificateRevocationStatus {
                    revoked: false,
                    by: CertificateRevocation::CRL,
                    revocation_time: None,
                    reason: "OK".to_string(),
                });
            }
            Ok((cert.is_date_valid(validation_time), revocations))
        }
    }

    #[test]
    fn test_supported_jose_alg_all_variants() {
        for alg in [
            "GG2015", "GG2004", "ES256", "ES384", "ES512", "RS256", "RS384", "RS512",
        ] {
            assert_eq!(supported_jose_alg(alg).unwrap(), alg);
        }
        let err = supported_jose_alg("UNSUPPORTED").unwrap_err();
        assert_eq!(err.status_code(), 400);
        assert!(
            err.to_string()
                .contains("Unsupported algorithm: UNSUPPORTED")
        );
    }

    #[test]
    fn test_jwt_encode_and_decode_all_algorithms() {
        let backend = Arc::new(TestJoseBackend::new(false));
        let svc = JoseService::new(backend.clone());
        let at = reference_date();

        let cases = [
            ("GG2015", "KEY_GOST_2015", "Qwerty12"),
            ("GG2004", "KEY_GOST_2004", "123456"),
            ("ES256", "KEY_ES256", "pass256"),
            ("ES384", "KEY_ES384", "pass384"),
            ("ES512", "KEY_ES512", "pass512"),
            ("RS256", "KEY_RSA", "rsa123"),
            ("RS384", "KEY_RSA", "rsa123"),
            ("RS512", "KEY_RSA", "rsa123"),
        ];

        for (alg, key_id, pw) in cases {
            let payload = JwtPayload::new()
                .with_claim("sub", "roundtrip_test")
                .with_claim("iss", "ncanode")
                .with_claim("address", json!({"city": "Almaty", "zip": "050000"}))
                .with_claim("roles", json!(["admin", "user"]))
                .with_claim("int", 7)
                .with_claim("long", 9_000_000_000_i64)
                .with_claim("double", 1.5_f64)
                .with_claim("bool", true)
                .with_claim("nullv", serde_json::Value::Null);

            let enc = svc
                .jwt_encode(&JwtEncodeRequest {
                    jwt: JwtRequest {
                        header: JwtHeader::new(alg, "JWT"),
                        payload,
                    },
                    key: key_id.to_string(),
                    password: pw.to_string(),
                    key_alias: None,
                    include_x5c: false,
                })
                .unwrap();

            assert_eq!(enc.status, 200);
            assert_eq!(enc.jwt.split('.').count(), 3);

            // Verify ES* raw signature byte lengths per RFC 7518
            let sig_bytes = jwt::b64url_decode(enc.jwt.split('.').nth(2).unwrap()).unwrap();
            match alg {
                "GG2015" => assert_eq!(sig_bytes.len(), 128),
                "GG2004" | "ES256" => assert_eq!(sig_bytes.len(), 64),
                "ES384" => assert_eq!(sig_bytes.len(), 96),
                "ES512" => assert_eq!(sig_bytes.len(), 132),
                _ => assert_eq!(sig_bytes.len(), 256),
            }

            let dec = svc
                .jwt_decode(
                    &JwtDecodeRequest {
                        jwt: enc.jwt.clone(),
                        key: backend.cert_b64(key_id),
                    },
                    at,
                )
                .unwrap();

            assert!(dec.valid, "expected valid=true for alg {alg}");
            assert_eq!(dec.jwt.header.get("alg"), Some(&json!(alg)));
            assert_eq!(dec.jwt.header.get("typ"), Some(&json!("JWT")));
            assert_eq!(dec.jwt.payload.get("sub"), Some(&json!("roundtrip_test")));
            assert_eq!(
                dec.jwt.payload.get("address"),
                Some(&json!({"city": "Almaty", "zip": "050000"}))
            );
            assert_eq!(
                dec.jwt.payload.get("roles"),
                Some(&json!(["admin", "user"]))
            );
            // null claims are omitted just like JwtService.java
            assert!(!dec.jwt.payload.contains_key("nullv"));
        }
    }

    #[test]
    fn test_jwt_wrong_key_and_error_cases() {
        let backend = Arc::new(TestJoseBackend::new(false));
        let svc = JoseService::new(backend.clone());
        let at = reference_date();

        let enc = svc
            .jwt_encode(&JwtEncodeRequest {
                jwt: JwtRequest {
                    header: JwtHeader::new("GG2015", "JWT"),
                    payload: JwtPayload::new().with_claim("sub", "test"),
                },
                key: "KEY_GOST_2015".to_string(),
                password: "Qwerty12".to_string(),
                key_alias: None,
                include_x5c: false,
            })
            .unwrap();

        // Decode with real NCA CA cert (different public key) -> HTTP 200 with valid=false
        let ca_path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../src/test/resources/ca/nca_gost2015_test.cer"
        );
        let ca_b64 =
            base64::engine::general_purpose::STANDARD.encode(std::fs::read(ca_path).unwrap());
        let dec = svc
            .jwt_decode(
                &JwtDecodeRequest {
                    jwt: enc.jwt,
                    key: ca_b64.clone(),
                },
                at,
            )
            .unwrap();
        assert!(!dec.valid);

        // Malformed JWT string -> Client error (400)
        let err = svc
            .jwt_decode(
                &JwtDecodeRequest {
                    jwt: "not-a-valid-jwt".to_string(),
                    key: ca_b64,
                },
                at,
            )
            .unwrap_err();
        assert_eq!(err.status_code(), 400);

        // Malformed Base64 key -> Client error (400)
        let err = svc
            .jwt_decode(
                &JwtDecodeRequest {
                    jwt: "a.b.c".to_string(),
                    key: "!!!not-base64!!!".to_string(),
                },
                at,
            )
            .unwrap_err();
        assert_eq!(err.status_code(), 400);
    }

    #[test]
    fn test_jwt_temporal_claims_and_embedded_x5c_at_fixed_date() {
        let backend = Arc::new(TestJoseBackend::new(false));
        let svc = JoseService::new(backend);
        let fixed_now = reference_date(); // 2026-09-02T11:00:00Z
        let t0 = fixed_now.timestamp();

        let enc = svc
            .jwt_encode(&JwtEncodeRequest {
                jwt: JwtRequest {
                    header: JwtHeader::new("ES256", "JWT"),
                    payload: JwtPayload::new()
                        .with_claim("iss", "https://pki.gov.kz")
                        .with_claim("sub", "IIN123456789011")
                        .with_claim("aud", json!(["ncanode", "smartbridge"]))
                        .with_claim("iat", t0 - 60)
                        .with_claim("nbf", t0 - 30)
                        .with_claim("exp", t0 + 300)
                        .with_claim("role", "signer"),
                },
                key: "KEY_ES256".to_string(),
                password: "pass256".to_string(),
                key_alias: None,
                include_x5c: true,
            })
            .unwrap();

        // Verify using embedded x5c (no explicit key supplied!) at fixed_now
        let opts = JwtVerifyOptions::at(fixed_now)
            .with_issuer("https://pki.gov.kz")
            .with_subject("IIN123456789011")
            .with_audience("ncanode")
            .with_claim("role", "signer");

        let ok = svc
            .jwt_decode_with_options(
                &JwtDecodeRequest {
                    jwt: enc.jwt.clone(),
                    key: String::new(),
                },
                &opts,
            )
            .unwrap();
        assert!(ok.valid);

        // At exp (t0 + 300): expired -> valid = false
        let expired_time = Utc.timestamp_opt(t0 + 300, 0).unwrap();
        let expired = svc
            .jwt_decode(
                &JwtDecodeRequest {
                    jwt: enc.jwt.clone(),
                    key: String::new(),
                },
                expired_time,
            )
            .unwrap();
        assert!(!expired.valid);

        // Before nbf (t0 - 31): not yet valid -> valid = false (and valid with 5s leeway)
        let early_time = Utc.timestamp_opt(t0 - 31, 0).unwrap();
        let early = svc
            .jwt_decode(
                &JwtDecodeRequest {
                    jwt: enc.jwt.clone(),
                    key: String::new(),
                },
                early_time,
            )
            .unwrap();
        assert!(!early.valid);

        let early_with_leeway = svc
            .jwt_decode_with_options(
                &JwtDecodeRequest {
                    jwt: enc.jwt.clone(),
                    key: String::new(),
                },
                &JwtVerifyOptions::at(early_time).with_leeway(5),
            )
            .unwrap();
        assert!(early_with_leeway.valid);

        // Before iat (t0 - 120): iat in future -> valid = false
        let before_iat = Utc.timestamp_opt(t0 - 120, 0).unwrap();
        let future_iat = svc
            .jwt_decode(
                &JwtDecodeRequest {
                    jwt: enc.jwt,
                    key: String::new(),
                },
                before_iat,
            )
            .unwrap();
        assert!(!future_iat.valid);
    }

    #[test]
    fn test_jws_sign_add_verify_general_flattened_compact_and_detached() {
        let backend = Arc::new(TestJoseBackend::new(false));
        let svc = JoseService::new(backend);
        let at = reference_date();

        let signer_gost = JwsSignerRequest {
            alg: "GG2015".to_string(),
            key: "KEY_GOST_2015".to_string(),
            password: "Qwerty12".to_string(),
            key_alias: None,
        };
        let signer_rsa = JwsSignerRequest {
            alg: "RS256".to_string(),
            key: "KEY_RSA".to_string(),
            password: "rsa123".to_string(),
            key_alias: None,
        };
        let signer_es = JwsSignerRequest {
            alg: "ES256".to_string(),
            key: "KEY_ES256".to_string(),
            password: "pass256".to_string(),
            key_alias: None,
        };

        // 1. Payload varieties: object, array, string scalar, number scalar
        for payload in [
            json!({"doc": {"id": 42}, "items": ["a", "b"]}),
            json!([1, 2, {"x": "y"}]),
            json!("just a string"),
            json!(12345),
        ] {
            let signed = svc
                .jws_sign(&JwsSignRequest {
                    jws: None,
                    payload: Some(payload.clone()),
                    detached: false,
                    typ: None,
                    signers: vec![signer_gost.clone()],
                })
                .unwrap();

            // Verify x5c chain contains both leaf and CA cert (len == 2)
            let prot_b64 = signed.jws["signatures"][0]["protected"].as_str().unwrap();
            let prot_hdr: serde_json::Value =
                serde_json::from_slice(&jwt::b64url_decode(prot_b64).unwrap()).unwrap();
            assert_eq!(prot_hdr["x5c"].as_array().unwrap().len(), 2);

            let verified = svc
                .jws_verify(
                    &JwsVerifyRequest {
                        jws: signed.jws.clone(),
                        payload: None,
                        revocation_check: HashSet::new(),
                    },
                    at,
                )
                .unwrap();
            assert!(verified.valid);
            assert_eq!(verified.signers.len(), 1);
            assert!(verified.signers[0].valid);
            assert_eq!(verified.payload, Some(payload));
        }

        // 2. Compact serialization -> verify AND -> sign/add -> multi-signer verify
        let single = svc
            .jws_sign(&JwsSignRequest {
                jws: None,
                payload: Some(json!({"compact": true})),
                detached: false,
                typ: Some("JOSE".to_string()),
                signers: vec![signer_es.clone()],
            })
            .unwrap();
        let compact_str = jws_to_compact(&single.jws).unwrap();
        assert_eq!(compact_str.split('.').count(), 3);

        let verified_compact = svc
            .jws_verify(
                &JwsVerifyRequest {
                    jws: Value::String(compact_str.clone()),
                    payload: None,
                    revocation_check: HashSet::new(),
                },
                at,
            )
            .unwrap();
        assert!(verified_compact.valid);
        assert_eq!(
            verified_compact.signers[0].header.get("typ"),
            Some(&json!("JOSE"))
        );

        // Add RSA + GOST signers onto Compact JWS, then verify all 3 signers
        let multi = svc
            .jws_add_signers(&JwsSignRequest {
                jws: Some(Value::String(compact_str)),
                payload: None,
                detached: false,
                typ: None,
                signers: vec![signer_rsa.clone(), signer_gost.clone()],
            })
            .unwrap();
        assert_eq!(multi.jws["signatures"].as_array().unwrap().len(), 3);

        let verified_multi = svc
            .jws_verify(
                &JwsVerifyRequest {
                    jws: multi.jws,
                    payload: None,
                    revocation_check: HashSet::new(),
                },
                at,
            )
            .unwrap();
        assert!(verified_multi.valid);
        assert_eq!(verified_multi.signers.len(), 3);
        assert!(verified_multi.signers.iter().all(|s| s.valid));

        // 3. Flattened JWS -> sign/add -> verify
        let flattened = parse_compact_jws(&jws_to_compact(&single.jws).unwrap()).unwrap();
        let from_flat = svc
            .jws_add_signers(&JwsSignRequest {
                jws: Some(flattened),
                payload: None,
                detached: false,
                typ: None,
                signers: vec![signer_rsa.clone()],
            })
            .unwrap();
        assert_eq!(from_flat.jws["signatures"].as_array().unwrap().len(), 2);

        // 4. Detached JWS: sign -> add_signers -> verify
        let detached_payload = json!({"detached": true, "n": 7});
        let det1 = svc
            .jws_sign(&JwsSignRequest {
                jws: None,
                payload: Some(detached_payload.clone()),
                detached: true,
                typ: None,
                signers: vec![signer_gost.clone()],
            })
            .unwrap();
        assert!(det1.jws.get("payload").is_none());

        // Missing payload on detached verify -> 400 Client error
        let err = svc
            .jws_verify(
                &JwsVerifyRequest {
                    jws: det1.jws.clone(),
                    payload: None,
                    revocation_check: HashSet::new(),
                },
                at,
            )
            .unwrap_err();
        assert_eq!(err.status_code(), 400);

        let det2 = svc
            .jws_add_signers(&JwsSignRequest {
                jws: Some(det1.jws),
                payload: Some(detached_payload.clone()),
                detached: true,
                typ: None,
                signers: vec![signer_rsa],
            })
            .unwrap();
        assert!(det2.jws.get("payload").is_none());

        let det_ok = svc
            .jws_verify(
                &JwsVerifyRequest {
                    jws: det2.jws,
                    payload: Some(detached_payload.clone()),
                    revocation_check: HashSet::new(),
                },
                at,
            )
            .unwrap();
        assert!(det_ok.valid);
        assert_eq!(det_ok.signers.len(), 2);
        assert_eq!(det_ok.payload, Some(detached_payload));
    }

    #[test]
    fn test_jws_tampering_missing_x5c_and_revocation_checks() {
        let svc_no_rev = JoseService::new(Arc::new(TestJoseBackend::new(false)));
        let svc_with_rev = JoseService::new(Arc::new(TestJoseBackend::new(true)));
        let at = reference_date();

        let signer = JwsSignerRequest {
            alg: "ES256".to_string(),
            key: "KEY_ES256".to_string(),
            password: "pass256".to_string(),
            key_alias: None,
        };

        let signed = svc_no_rev
            .jws_sign(&JwsSignRequest {
                jws: None,
                payload: Some(json!({"amount": 100})),
                detached: false,
                typ: None,
                signers: vec![signer],
            })
            .unwrap();

        // Tamper payload -> valid = false
        let mut tampered = signed.jws.clone();
        tampered["payload"] = Value::String(jwt::b64url_encode(br#"{"amount":999}"#));
        let bad = svc_no_rev
            .jws_verify(
                &JwsVerifyRequest {
                    jws: tampered,
                    payload: None,
                    revocation_check: HashSet::new(),
                },
                at,
            )
            .unwrap();
        assert!(!bad.valid);
        assert!(!bad.signers[0].valid);

        // Revocation check requested when no active status -> valid = false
        let mut rev_set = HashSet::new();
        rev_set.insert(CertificateRevocation::OCSP);
        let rev_fail = svc_no_rev
            .jws_verify(
                &JwsVerifyRequest {
                    jws: signed.jws.clone(),
                    payload: None,
                    revocation_check: rev_set.clone(),
                },
                at,
            )
            .unwrap();
        assert!(!rev_fail.valid);
        assert!(!rev_fail.signers[0].valid);

        // Revocation check requested when active status present -> valid = true
        let rev_ok = svc_with_rev
            .jws_verify(
                &JwsVerifyRequest {
                    jws: signed.jws.clone(),
                    payload: None,
                    revocation_check: rev_set,
                },
                at,
            )
            .unwrap();
        assert!(rev_ok.valid);
        assert!(rev_ok.signers[0].valid);
        assert_eq!(rev_ok.signers[0].certificate.revocations.len(), 1);

        // Strip x5c -> 400 Client error
        let mut no_x5c = signed.jws;
        let hdr_no_x5c = jwt::b64url_encode(br#"{"alg":"ES256","typ":"JWT"}"#);
        no_x5c["signatures"][0]["protected"] = Value::String(hdr_no_x5c);
        let err = svc_no_rev
            .jws_verify(
                &JwsVerifyRequest {
                    jws: no_x5c,
                    payload: None,
                    revocation_check: HashSet::new(),
                },
                at,
            )
            .unwrap_err();
        assert_eq!(err.status_code(), 400);
        assert!(err.to_string().contains("no x5c"));
    }

    #[test]
    fn test_real_x509_fixtures_parse_cleanly() {
        let ca_path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../src/test/resources/ca/nca_gost2015_test.cer"
        );
        let ca_bytes = std::fs::read(ca_path).unwrap();
        let cert = x509::parse_cert_any(&ca_bytes).unwrap();
        assert!(!cert.serial_hex.is_empty());
        assert!(cert.subject.common_name.is_some());
        assert!(cert.spki_der.len() > 64);
        assert_eq!(cert.key_usage, CertificateKeyUsage::UNKNOWN);
    }
}
