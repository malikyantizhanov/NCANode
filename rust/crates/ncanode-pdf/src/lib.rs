//! Incremental PDF signing, ByteRange verification, and PAdES B / T / LT / LTA (`/DSS`, `/VRI`, `/DocTimeStamp`).

pub mod cms_asn1;
pub mod incremental;
pub mod service;
pub mod types;

pub use incremental::{
    SignatureFieldSpec, append_dss_revision, append_signature_revision, decode_pdf_text_string,
    format_pdf_date, inspect_pdf, load_pdf_document, parse_pdf_date,
};
pub use service::{
    KalkanPdfBackend, NO_SIGNATURES_MESSAGE, PdfBackend, PdfService, SignerValidationContext,
    find_issuer_in_slice, grade_ades_signature, is_no_signatures_error, pdf_extend, pdf_sign,
    pdf_verify,
};
pub use types::{
    ExtractedDss, ExtractedPdfSignature, PdfExtendRequest, PdfSigKind, PdfSignRequest,
    PdfSignResponse, PdfSignerEntry, PdfSignerInfo, PdfVerificationResponse, PdfVerifyRequest,
    VriEntryData,
};

use ncanode_types::AppError;

/// Validates that `pdf_bytes` can be parsed as a PDF document.
pub fn verify_pdf_placeholder(pdf_bytes: &[u8]) -> Result<(), AppError> {
    load_pdf_document(pdf_bytes).map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cms_asn1::{der_tlv, encode_oid_tlv, parse_x509_cert_der};
    use base64::Engine as _;
    use chrono::{DateTime, TimeZone as _, Utc};
    use ncanode_kalkan::{ParsedCert, Pkcs12KeyEntry, PrivateKeyMaterial, SignAlg};
    use ncanode_pki::AdesValidationData;
    use ncanode_types::{
        AdesLevel, AdesSubIndication, AdesValidationStatus, CertificateRevocation, SignerRequest,
        messages,
    };
    use rsa::pkcs8::{EncodePrivateKey as _, EncodePublicKey as _};
    use rsa::signature::Signer as _;
    use std::collections::{HashMap, HashSet};
    use std::sync::Arc;

    /// Fixed reference validation date per AGENTS.md (`2026-09-02T11:00:00Z`).
    fn reference_date() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 9, 2, 11, 0, 0).unwrap()
    }

    fn fixture_bytes(rel_path: &str) -> Vec<u8> {
        let full = format!(
            "{}/../../../src/test/resources/{rel_path}",
            env!("CARGO_MANIFEST_DIR")
        );
        std::fs::read(&full).unwrap_or_else(|e| panic!("failed to read fixture {full}: {e}"))
    }

    fn build_x509_cert_der(
        serial: &[u8],
        subject_cn: &str,
        issuer_cn: &str,
        sign_alg_oid: &str,
        spki_der: &[u8],
        is_ca_or_tsa_eku: Option<&str>,
    ) -> Vec<u8> {
        let version = der_tlv(0xa0, &der_tlv(0x02, &[0x02]));
        let serial_int = der_tlv(0x02, serial);
        let alg_id = der_tlv(
            0x30,
            &[encode_oid_tlv(sign_alg_oid).unwrap(), vec![0x05, 0x00]].concat(),
        );
        let make_name = |cn: &str| {
            let ava = der_tlv(
                0x30,
                &[
                    encode_oid_tlv("2.5.4.3").unwrap(),
                    der_tlv(0x0c, cn.as_bytes()),
                ]
                .concat(),
            );
            der_tlv(0x30, &der_tlv(0x31, &ava))
        };
        let issuer = make_name(issuer_cn);
        let subject = make_name(subject_cn);
        let validity = der_tlv(
            0x30,
            &[
                der_tlv(0x18, b"20260508000000Z"),
                der_tlv(0x18, b"20270507235959Z"),
            ]
            .concat(),
        );

        let mut tbs_parts = vec![
            version,
            serial_int,
            alg_id.clone(),
            issuer,
            validity,
            subject,
            spki_der.to_vec(),
        ];
        if let Some(eku_oid) = is_ca_or_tsa_eku {
            let eku_seq = der_tlv(0x30, &encode_oid_tlv(eku_oid).unwrap());
            let ext = der_tlv(
                0x30,
                &[
                    encode_oid_tlv("2.5.29.37").unwrap(),
                    der_tlv(0x01, &[0xff]),
                    der_tlv(0x04, &eku_seq),
                ]
                .concat(),
            );
            tbs_parts.push(der_tlv(0xa3, &der_tlv(0x30, &ext)));
        }

        let tbs = der_tlv(0x30, &tbs_parts.concat());
        let mut sig_bits = vec![0x00];
        sig_bits.extend_from_slice(&[0x55; 64]);
        der_tlv(0x30, &[tbs, alg_id, der_tlv(0x03, &sig_bits)].concat())
    }

    /// Builds a real DER X.509 CRL issued by `issuer_dn_der` with no revoked certs (active/GOOD).
    fn build_empty_crl_der(issuer_dn_der: &[u8]) -> Vec<u8> {
        let alg_id = der_tlv(
            0x30,
            &[
                encode_oid_tlv("1.2.840.113549.1.1.11").unwrap(),
                vec![0x05, 0x00],
            ]
            .concat(),
        );
        let tbs = der_tlv(
            0x30,
            &[
                der_tlv(0x02, &[0x01]),
                alg_id.clone(),
                issuer_dn_der.to_vec(),
                der_tlv(0x18, b"20260901000000Z"),
                der_tlv(0x18, b"20261001000000Z"),
            ]
            .concat(),
        );
        let sig = der_tlv(0x03, &[0x00, 0xaa, 0xbb, 0xcc, 0xdd]);
        der_tlv(0x30, &[tbs, alg_id, sig].concat())
    }

    /// Builds a real RFC 3161 `TimeStampToken` (CMS `SignedData` + `id-ct-TSTInfo`) signed by our P-256 TSA key.
    fn build_real_rfc3161_token(
        tsa_sk: &p256::ecdsa::SigningKey,
        tsa_cert: &ParsedCert,
        data: &[u8],
        imprint_oid: &str,
        policy_oid: &str,
        gen_time: DateTime<Utc>,
    ) -> Result<Vec<u8>, AppError> {
        // Normalize GOST95 policy digest to SHA-256/Streebog-512 in standalone pure-Rust test TSA
        let effective_imprint_oid = if imprint_oid == "1.2.398.3.10.1.3.1" {
            "2.16.840.1.101.3.4.2.1"
        } else {
            imprint_oid
        };
        let imprint = cms_asn1::compute_digest_by_oid(effective_imprint_oid, data)?;

        // TSTInfo ::= SEQUENCE { version INTEGER(1), policy OID, messageImprint, serialNumber, genTime }
        let msg_imprint = der_tlv(
            0x30,
            &[
                der_tlv(
                    0x30,
                    &[encode_oid_tlv(effective_imprint_oid)?, vec![0x05, 0x00]].concat(),
                ),
                der_tlv(0x04, &imprint),
            ]
            .concat(),
        );
        let gen_str = gen_time.format("%Y%m%d%H%M%SZ").to_string();
        let tst_info = der_tlv(
            0x30,
            &[
                der_tlv(0x02, &[0x01]),
                encode_oid_tlv(policy_oid)?,
                msg_imprint,
                der_tlv(0x02, &[0x01, 0x23, 0x45]),
                der_tlv(0x18, gen_str.as_bytes()),
            ]
            .concat(),
        );

        let digest_oid = "2.16.840.1.101.3.4.2.1";
        let tst_digest = cms_asn1::compute_digest_by_oid(digest_oid, &tst_info)?;
        let cert_sha256 = cms_asn1::compute_digest_by_oid(digest_oid, &tsa_cert.der)?;
        let scv2 = der_tlv(
            0x30,
            &der_tlv(0x30, &der_tlv(0x30, &der_tlv(0x04, &cert_sha256))),
        );

        let mut attrs = [
            der_tlv(
                0x30,
                &[
                    encode_oid_tlv("1.2.840.113549.1.9.3")?,
                    der_tlv(0x31, &encode_oid_tlv("1.2.840.113549.1.9.16.1.4")?),
                ]
                .concat(),
            ),
            der_tlv(
                0x30,
                &[
                    encode_oid_tlv("1.2.840.113549.1.9.4")?,
                    der_tlv(0x31, &der_tlv(0x04, &tst_digest)),
                ]
                .concat(),
            ),
            der_tlv(
                0x30,
                &[
                    encode_oid_tlv("1.2.840.113549.1.9.16.2.47")?,
                    der_tlv(0x31, &scv2),
                ]
                .concat(),
            ),
        ];
        attrs.sort();
        let attrs_concat = attrs.concat();
        let attrs_set = der_tlv(0x31, &attrs_concat);
        let sig: p256::ecdsa::Signature = tsa_sk.sign(&attrs_set);
        let sig_der = sig.to_der().as_bytes().to_vec();

        let alg_sha256 = der_tlv(
            0x30,
            &[encode_oid_tlv(digest_oid)?, vec![0x05, 0x00]].concat(),
        );
        let alg_ecdsa = der_tlv(
            0x30,
            &[encode_oid_tlv("1.2.840.10045.4.3.2")?, vec![0x05, 0x00]].concat(),
        );
        let sid = der_tlv(
            0x30,
            &[
                tsa_cert.issuer_dn_der.clone(),
                der_tlv(0x02, &tsa_cert.serial_bytes),
            ]
            .concat(),
        );
        let signer_info = der_tlv(
            0x30,
            &[
                der_tlv(0x02, &[0x01]),
                sid,
                alg_sha256.clone(),
                der_tlv(0xa0, &attrs_concat),
                alg_ecdsa,
                der_tlv(0x04, &sig_der),
            ]
            .concat(),
        );
        let encap = der_tlv(
            0x30,
            &[
                encode_oid_tlv("1.2.840.113549.1.9.16.1.4")?,
                der_tlv(0xa0, &der_tlv(0x04, &tst_info)),
            ]
            .concat(),
        );
        let signed_data = der_tlv(
            0x30,
            &[
                der_tlv(0x02, &[0x03]),
                der_tlv(0x31, &alg_sha256),
                encap,
                der_tlv(0xa0, &tsa_cert.der),
                der_tlv(0x31, &signer_info),
            ]
            .concat(),
        );
        Ok(der_tlv(
            0x30,
            &[
                encode_oid_tlv("1.2.840.113549.1.7.2")?,
                der_tlv(0xa0, &signed_data),
            ]
            .concat(),
        ))
    }

    struct TestPdfBackend {
        keys: HashMap<String, (String, Pkcs12KeyEntry)>,
        ca_certs: Vec<ParsedCert>,
        tsa_sk: p256::ecdsa::SigningKey,
        tsa_cert: ParsedCert,
        fixed_tsp_time: DateTime<Utc>,
    }

    impl TestPdfBackend {
        fn new() -> Self {
            use rand::SeedableRng as _;
            let mut rng = rand::rngs::StdRng::seed_from_u64(0x0050_4144_4553_3236);

            // Synthetic test CA
            let ca_sk = p256::ecdsa::SigningKey::from_slice(&[0x77u8; 32]).unwrap();
            let ca_spki = ca_sk
                .verifying_key()
                .to_public_key_der()
                .unwrap()
                .into_vec();
            let ca_der = build_x509_cert_der(
                &[0x01],
                "TEST PADES ROOT CA",
                "TEST PADES ROOT CA",
                "1.2.840.10045.4.3.2",
                &ca_spki,
                None,
            );
            let test_ca = parse_x509_cert_der(&ca_der).unwrap();

            // Real NCA GOST 2015 test CA from fixtures (issuer of sample-signed-{b,t,lt,lta}.pdf!)
            let nca_ca = parse_x509_cert_der(&fixture_bytes("ca/nca_gost2015_test.cer")).unwrap();

            // TSA key & cert (issued by TEST PADES ROOT CA)
            let tsa_sk = p256::ecdsa::SigningKey::from_slice(&[0x88u8; 32]).unwrap();
            let tsa_spki = tsa_sk
                .verifying_key()
                .to_public_key_der()
                .unwrap()
                .into_vec();
            let tsa_der = build_x509_cert_der(
                &[0x02],
                "TEST TSA",
                "TEST PADES ROOT CA",
                "1.2.840.10045.4.3.2",
                &tsa_spki,
                Some("1.3.6.1.5.5.7.3.8"),
            );
            let tsa_cert = parse_x509_cert_der(&tsa_der).unwrap();

            // Signer 1: RSA-2048
            let rsa_sk = rsa::RsaPrivateKey::new(&mut rng, 2048).unwrap();
            let rsa_spki = rsa_sk
                .to_public_key()
                .to_public_key_der()
                .unwrap()
                .into_vec();
            let rsa_pkcs8 = rsa_sk.to_pkcs8_der().unwrap().as_bytes().to_vec();
            let rsa_cert_der = build_x509_cert_der(
                &[0x10, 0x01],
                "ИВАНОВ ИВАН",
                "TEST PADES ROOT CA",
                "1.2.840.113549.1.1.11",
                &rsa_spki,
                None,
            );
            let rsa_cert = parse_x509_cert_der(&rsa_cert_der).unwrap();

            // Signer 2: ECDSA P-256
            let ec_sk = p256::ecdsa::SigningKey::from_slice(&[0x33u8; 32]).unwrap();
            let ec_spki = ec_sk
                .verifying_key()
                .to_public_key_der()
                .unwrap()
                .into_vec();
            let ec_pkcs8 = ec_sk.to_pkcs8_der().unwrap().as_bytes().to_vec();
            let ec_cert_der = build_x509_cert_der(
                &[0x10, 0x02],
                "ПЕТРОВ ПЕТР",
                "TEST PADES ROOT CA",
                "1.2.840.10045.4.3.2",
                &ec_spki,
                None,
            );
            let ec_cert = parse_x509_cert_der(&ec_cert_der).unwrap();

            let mut keys = HashMap::new();
            keys.insert(
                "KEY_SIGNER_RSA".to_string(),
                (
                    "pass_rsa".to_string(),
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
            keys.insert(
                "KEY_SIGNER_EC".to_string(),
                (
                    "pass_ec".to_string(),
                    Pkcs12KeyEntry {
                        alias: "ec".to_string(),
                        private_key: PrivateKeyMaterial {
                            sign_alg: SignAlg::EcdsaP256Sha256,
                            key_bytes: vec![0x33u8; 32],
                            params_oid: None,
                            pkcs8_der: ec_pkcs8,
                        },
                        certificate: ec_cert,
                        chain: Vec::new(),
                    },
                ),
            );

            Self {
                keys,
                ca_certs: vec![test_ca, nca_ca],
                tsa_sk,
                tsa_cert,
                fixed_tsp_time: Utc.with_ymd_and_hms(2026, 9, 2, 10, 30, 0).unwrap(),
            }
        }
    }

    impl PdfBackend for TestPdfBackend {
        fn read_pkcs12(
            &self,
            p12_base64: &str,
            alias: Option<&str>,
            password: &str,
        ) -> Result<Pkcs12KeyEntry, AppError> {
            let Some((pw, entry)) = self.keys.get(p12_base64) else {
                return Err(AppError::key(messages::KEY_INVALID_FORMAT));
            };
            if password != pw {
                return Err(AppError::key(messages::KEY_INVALID_PASSWORD));
            }
            if let Some(a) = alias
                && a != entry.alias
            {
                return Err(AppError::key(messages::key_alias_not_found(a)));
            }
            Ok(entry.clone())
        }

        fn create_timestamp(
            &self,
            data: &[u8],
            hash_alg_oid: &str,
            tsa_policy_oid: &str,
        ) -> Result<Vec<u8>, AppError> {
            build_real_rfc3161_token(
                &self.tsa_sk,
                &self.tsa_cert,
                data,
                hash_alg_oid,
                tsa_policy_oid,
                self.fixed_tsp_time,
            )
        }

        fn collect_ades_validation_data(
            &self,
            signer_cert: &ParsedCert,
            extra_certs: &[ParsedCert],
        ) -> Result<AdesValidationData, AppError> {
            let mut certs = vec![signer_cert.clone()];
            if let Some(iss) = find_issuer_in_slice(signer_cert, &self.ca_certs)
                .or_else(|| find_issuer_in_slice(signer_cert, extra_certs))
            {
                certs.push(iss.clone());
                let crl_der = build_empty_crl_der(&iss.subject_dn_der);
                for extra in extra_certs {
                    if !certs.iter().any(|c| c.der == extra.der) {
                        certs.push(extra.clone());
                    }
                }
                let ocsp_fixture = fixture_bytes("ocsp/ocsp_response_individual_2015.bin");
                return Ok(AdesValidationData {
                    certificates: certs,
                    crls_der: vec![crl_der],
                    ocsps_der: vec![ocsp_fixture],
                });
            }
            Err(AppError::client(
                "No issuer CA found for signer certificate",
            ))
        }

        fn resolve_signer_validation(
            &self,
            signer_cert: &ParsedCert,
            extra_certs: &[ParsedCert],
            _best_signature_time: DateTime<Utc>,
            _check_ocsp: bool,
            _check_crl: bool,
        ) -> Result<SignerValidationContext, AppError> {
            let issuer_cert = find_issuer_in_slice(signer_cert, extra_certs)
                .or_else(|| find_issuer_in_slice(signer_cert, &self.ca_certs));
            Ok(SignerValidationContext {
                issuer_cert,
                ocsp_outcomes: Vec::new(),
                crl_outcome: None,
            })
        }
    }

    #[test]
    fn test_reference_pades_fixtures_b_t_lt_lta_at_fixed_date() {
        // Real KalkanPdfBackend loaded ONLY with real test CA cert (nca_gost2015_test.cer) — ZERO mocks!
        let nca_ca = parse_x509_cert_der(&fixture_bytes("ca/nca_gost2015_test.cer")).unwrap();
        let svc = PdfService::new(Arc::new(KalkanPdfBackend::with_ca_certs(vec![nca_ca])));
        let ref_date = reference_date(); // 2026-09-02T11:00:00Z

        let cases = [
            (
                "pades/sample-signed-b.pdf",
                AdesLevel::B,
                false,
                false,
                false,
            ),
            (
                "pades/sample-signed-t.pdf",
                AdesLevel::T,
                true,
                false,
                false,
            ),
            (
                "pades/sample-signed-lt.pdf",
                AdesLevel::LT,
                true,
                true,
                false,
            ),
            (
                "pades/sample-signed-lta.pdf",
                AdesLevel::LTA,
                true,
                true,
                true,
            ),
        ];

        for (file, expected_level, has_tsp, has_dss, has_doc_ts) in cases {
            let pdf_bytes = fixture_bytes(file);
            let (sigs, dss) = svc.inspect(&pdf_bytes).unwrap();

            assert_eq!(dss.present, has_dss, "DSS presence mismatch for {file}");
            assert_eq!(
                sigs.iter().any(|s| s.kind == PdfSigKind::DocTimeStamp),
                has_doc_ts,
                "DocTimeStamp presence mismatch for {file}"
            );

            let doc_sig = sigs
                .iter()
                .find(|s| s.kind == PdfSigKind::Signature)
                .expect("document signature");
            assert_eq!(doc_sig.sub_filter.as_deref(), Some("ETSI.CAdES.detached"));
            assert_eq!(doc_sig.name.as_deref(), Some("ТЕСТОВ ТЕСТ"));
            assert_eq!(doc_sig.reason.as_deref(), Some("Тестовая причина"));

            if file == "pades/sample-signed-lta.pdf" {
                assert_eq!(sigs.len(), 2);
                assert_eq!(
                    sigs[0].vri_key(),
                    "D04B900482F843C5AADD67FA59CD4B8FC19C114F"
                );
                assert_eq!(
                    sigs[1].vri_key(),
                    "09CFA1F9C1629A11209C16BF92E6E18B5297F276"
                );
                assert!(dss.vri.contains_key(&sigs[0].vri_key()));
                assert!(dss.vri.contains_key(&sigs[1].vri_key()));
            }

            let resp = svc
                .verify(
                    &PdfVerifyRequest {
                        pdf: base64::engine::general_purpose::STANDARD.encode(&pdf_bytes),
                        revocation_check: if has_dss {
                            HashSet::from([CertificateRevocation::OCSP, CertificateRevocation::CRL])
                        } else {
                            HashSet::new()
                        },
                    },
                    ref_date,
                )
                .unwrap();

            assert!(resp.valid, "expected valid=true for {file}: {resp:?}");
            assert_eq!(resp.signers.len(), 1);
            let s0 = &resp.signers[0];
            assert!(s0.valid);
            assert_eq!(s0.ades_level, Some(expected_level));
            assert_eq!(s0.status, Some(AdesValidationStatus::VALID));
            assert_eq!(s0.sub_indication, None);
            assert_eq!(s0.tsp.is_some(), has_tsp);
            assert_eq!(s0.digest_algorithm.as_deref(), Some("1.2.398.3.10.1.3.3"));
            let cert = s0.certificate.as_ref().unwrap();
            assert!(cert.valid);
            assert_eq!(
                cert.subject.as_ref().and_then(|s| s.iin.as_deref()),
                Some("123456789011")
            );
        }

        // Verify POE timestamp behavior on a future date (2030-01-01T00:00:00Z, after cert expiry):
        // - PAdES-B (no signature timestamp POE) -> INDETERMINATE / OUT_OF_BOUNDS_NO_POE
        // - PAdES-T/LT/LTA (verified signature timestamp POE in 2026) -> VALID!
        let future_date = Utc.with_ymd_and_hms(2030, 1, 1, 0, 0, 0).unwrap();
        let b_future = svc
            .verify(
                &PdfVerifyRequest {
                    pdf: base64::engine::general_purpose::STANDARD
                        .encode(fixture_bytes("pades/sample-signed-b.pdf")),
                    revocation_check: HashSet::new(),
                },
                future_date,
            )
            .unwrap();
        assert!(!b_future.valid);
        assert_eq!(
            b_future.signers[0].status,
            Some(AdesValidationStatus::INDETERMINATE)
        );
        assert_eq!(
            b_future.signers[0].sub_indication,
            Some(AdesSubIndication::OUT_OF_BOUNDS_NO_POE)
        );

        let lta_future = svc
            .verify(
                &PdfVerifyRequest {
                    pdf: base64::engine::general_purpose::STANDARD
                        .encode(fixture_bytes("pades/sample-signed-lta.pdf")),
                    revocation_check: HashSet::from([
                        CertificateRevocation::OCSP,
                        CertificateRevocation::CRL,
                    ]),
                },
                future_date,
            )
            .unwrap();
        assert!(lta_future.valid);
        assert_eq!(
            lta_future.signers[0].status,
            Some(AdesValidationStatus::VALID)
        );
    }

    #[test]
    fn test_sample_pdf_incremental_multi_signer_and_all_pades_levels() {
        let svc = PdfService::new(Arc::new(TestPdfBackend::new()));
        let ref_date = reference_date();
        let sample_bytes = fixture_bytes("pades/sample.pdf");
        let sample_b64 = base64::engine::general_purpose::STANDARD.encode(&sample_bytes);

        // 1. Two sequential signers on classic-xref sample.pdf -> prior bytes untouched & both valid!
        let two_signers_resp = svc
            .sign(
                &PdfSignRequest {
                    pdf: sample_b64.clone(),
                    signers: vec![
                        PdfSignerEntry {
                            reason: Some("Согласовано".to_string()),
                            location: Some("Almaty".to_string()),
                            contact_info: Some("ivanov@example.kz".to_string()),
                            signer: SignerRequest {
                                key: "KEY_SIGNER_RSA".to_string(),
                                password: "pass_rsa".to_string(),
                                key_alias: None,
                                reference_uri: None,
                            },
                        },
                        PdfSignerEntry {
                            reason: Some("Утверждено".to_string()),
                            location: Some("Astana".to_string()),
                            contact_info: Some("petrov@example.kz".to_string()),
                            signer: SignerRequest {
                                key: "KEY_SIGNER_EC".to_string(),
                                password: "pass_ec".to_string(),
                                key_alias: None,
                                reference_uri: None,
                            },
                        },
                    ],
                    with_tsp: false,
                    tsa_policy: None,
                    pades_level: Some(AdesLevel::B),
                },
                ref_date,
            )
            .unwrap();

        let two_signed_bytes = base64::engine::general_purpose::STANDARD
            .decode(&two_signers_resp.pdf)
            .unwrap();
        // Original sample.pdf bytes are 100% preserved at offset 0!
        assert_eq!(
            &two_signed_bytes[..sample_bytes.len()],
            sample_bytes.as_slice()
        );

        let verified_two = svc
            .verify(
                &PdfVerifyRequest {
                    pdf: two_signers_resp.pdf,
                    revocation_check: HashSet::new(),
                },
                ref_date,
            )
            .unwrap();
        assert!(verified_two.valid);
        assert_eq!(verified_two.signers.len(), 2);
        assert_eq!(
            verified_two.signers[0].reason.as_deref(),
            Some("Согласовано")
        );
        assert_eq!(
            verified_two.signers[1].reason.as_deref(),
            Some("Утверждено")
        );
        assert!(verified_two.signers.iter().all(|s| s.valid));

        // 2. Sign sample.pdf at every PAdES level: B, T, LT, LTA
        for target_level in [AdesLevel::B, AdesLevel::T, AdesLevel::LT, AdesLevel::LTA] {
            let signed = svc
                .sign(
                    &PdfSignRequest {
                        pdf: sample_b64.clone(),
                        signers: vec![PdfSignerEntry {
                            reason: Some("PAdES level test".to_string()),
                            location: Some("Almaty".to_string()),
                            contact_info: None,
                            signer: SignerRequest {
                                key: "KEY_SIGNER_RSA".to_string(),
                                password: "pass_rsa".to_string(),
                                key_alias: None,
                                reference_uri: None,
                            },
                        }],
                        with_tsp: false,
                        tsa_policy: None,
                        pades_level: Some(target_level),
                    },
                    ref_date,
                )
                .unwrap();

            let signed_bytes = base64::engine::general_purpose::STANDARD
                .decode(&signed.pdf)
                .unwrap();
            assert_eq!(&signed_bytes[..sample_bytes.len()], sample_bytes.as_slice());

            let rev_check = if matches!(target_level, AdesLevel::LT | AdesLevel::LTA) {
                HashSet::from([CertificateRevocation::CRL])
            } else {
                HashSet::new()
            };
            let verified = svc
                .verify(
                    &PdfVerifyRequest {
                        pdf: signed.pdf,
                        revocation_check: rev_check,
                    },
                    ref_date,
                )
                .unwrap();
            assert!(
                verified.valid,
                "failed verify at {target_level:?}: {verified:?}"
            );
            assert_eq!(verified.signers[0].ades_level, Some(target_level));
            assert_eq!(
                verified.signers[0].status,
                Some(AdesValidationStatus::VALID)
            );
        }
    }

    #[test]
    fn test_pdf_extend_xref_stream_fixture_and_idempotency() {
        let svc = PdfService::new(Arc::new(TestPdfBackend::new()));
        let ref_date = reference_date();

        // Rejects B and T targets with 400 Client error
        for bad_level in [AdesLevel::B, AdesLevel::T] {
            let err = svc
                .extend(&PdfExtendRequest {
                    pdf: base64::engine::general_purpose::STANDARD
                        .encode(fixture_bytes("pades/sample-signed-t.pdf")),
                    pades_level: bad_level,
                    tsa_policy: None,
                })
                .unwrap_err();
            assert_eq!(err.status_code(), 400);
        }

        // Extend real XRefStream fixture sample-signed-t.pdf -> LT -> LTA
        let t_bytes = fixture_bytes("pades/sample-signed-t.pdf");
        let t_b64 = base64::engine::general_purpose::STANDARD.encode(&t_bytes);

        let lt_resp = svc
            .extend(&PdfExtendRequest {
                pdf: t_b64,
                pades_level: AdesLevel::LT,
                tsa_policy: None,
            })
            .unwrap();
        let lt_bytes = base64::engine::general_purpose::STANDARD
            .decode(&lt_resp.pdf)
            .unwrap();
        assert_eq!(&lt_bytes[..t_bytes.len()], t_bytes.as_slice());

        // Idempotency: extending an already-LT PDF to LT again produces identical bytes!
        let lt_again = svc
            .extend(&PdfExtendRequest {
                pdf: lt_resp.pdf.clone(),
                pades_level: AdesLevel::LT,
                tsa_policy: None,
            })
            .unwrap();
        assert_eq!(lt_again.pdf, lt_resp.pdf);

        let lt_verify = svc
            .verify(
                &PdfVerifyRequest {
                    pdf: lt_resp.pdf.clone(),
                    revocation_check: HashSet::from([CertificateRevocation::CRL]),
                },
                ref_date,
            )
            .unwrap();
        assert!(lt_verify.valid);
        assert_eq!(lt_verify.signers[0].ades_level, Some(AdesLevel::LT));

        // Now extend LT -> LTA and verify original GOST-2015-512 signature + new DocTimeStamp both verify!
        let lta_resp = svc
            .extend(&PdfExtendRequest {
                pdf: lt_resp.pdf,
                pades_level: AdesLevel::LTA,
                tsa_policy: None,
            })
            .unwrap();

        // Idempotency: extending an already-LTA PDF to LTA again produces identical bytes!
        let lta_again = svc
            .extend(&PdfExtendRequest {
                pdf: lta_resp.pdf.clone(),
                pades_level: AdesLevel::LTA,
                tsa_policy: None,
            })
            .unwrap();
        assert_eq!(lta_again.pdf, lta_resp.pdf);

        let lta_verify = svc
            .verify(
                &PdfVerifyRequest {
                    pdf: lta_resp.pdf,
                    revocation_check: HashSet::from([CertificateRevocation::CRL]),
                },
                ref_date,
            )
            .unwrap();
        assert!(lta_verify.valid);
        assert_eq!(lta_verify.signers[0].ades_level, Some(AdesLevel::LTA));
        assert_eq!(
            lta_verify.signers[0].status,
            Some(AdesValidationStatus::VALID)
        );
    }

    #[test]
    fn test_pdf_verify_errors_and_tamper_detection() {
        let svc = PdfService::new(Arc::new(TestPdfBackend::new()));
        let ref_date = reference_date();

        // Unsigned sample.pdf -> NoSignaturesFound client error
        let unsigned_err = svc
            .verify(
                &PdfVerifyRequest {
                    pdf: base64::engine::general_purpose::STANDARD
                        .encode(fixture_bytes("pades/sample.pdf")),
                    revocation_check: HashSet::new(),
                },
                ref_date,
            )
            .unwrap_err();
        assert!(is_no_signatures_error(&unsigned_err));
        assert_eq!(unsigned_err.status_code(), 400);

        // Invalid PDF bytes -> Server error (500) matching PdfServiceTest.groovy
        let invalid_err = svc
            .verify(
                &PdfVerifyRequest {
                    pdf: base64::engine::general_purpose::STANDARD.encode(b"not a pdf"),
                    revocation_check: HashSet::new(),
                },
                ref_date,
            )
            .unwrap_err();
        assert_eq!(invalid_err.status_code(), 500);

        // Tampered byte inside signed ByteRange -> INVALID / SIG_CRYPTO_FAILURE
        let mut tampered = fixture_bytes("pades/sample-signed-b.pdf");
        tampered[100] ^= 0x01;
        let tampered_resp = svc
            .verify(
                &PdfVerifyRequest {
                    pdf: base64::engine::general_purpose::STANDARD.encode(&tampered),
                    revocation_check: HashSet::new(),
                },
                ref_date,
            )
            .unwrap();
        assert!(!tampered_resp.valid);
        assert_eq!(
            tampered_resp.signers[0].status,
            Some(AdesValidationStatus::INVALID)
        );
        assert_eq!(
            tampered_resp.signers[0].sub_indication,
            Some(AdesSubIndication::SIG_CRYPTO_FAILURE)
        );
    }
}
