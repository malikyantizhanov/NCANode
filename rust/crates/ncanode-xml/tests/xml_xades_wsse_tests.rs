//! Comprehensive deterministic unit & fixture tests for `ncanode-xml`:
//! - Byte-exact W3C C14N 1.0 / 1.1 / Exclusive C14N (`PrefixList`) & XXE/DOCTYPE security
//! - Byte-exact Streebog-512 digests, `SignatureTimeStamp`, and `ArchiveTimeStamp` imprint verification
//!   on `src/test/resources/xades/xades-test-signed-{b,t,lt,lta}.xml` at fixed date `2026-09-02T11:00:00Z`
//! - Real Kalkan RSA-SHA256 & GOST-2015-512 fixture verification (`XmlServiceTest`, `WsseServiceTest`)
//! - Full XMLDSig, XAdES B/T/LT/LTA, and SOAP 1.1/1.2 WSSE sign + verify roundtrips

use std::collections::HashMap;
use std::path::PathBuf;

use base64::Engine as _;
use chrono::{DateTime, TimeZone, Utc};
use md5::Digest as _;
use ncanode_kalkan::{DigestAlg, ParsedCert, Pkcs12KeyEntry, PrivateKeyMaterial, SignAlg};
use ncanode_pki::{AdesValidationData, ParsedTspToken, RevocationOutcome};
use ncanode_types::{
    AdesLevel, AdesSubIndication, AdesValidationStatus, AppError, SignerRequest, TsaPolicy, TspInfo,
};
use ncanode_xml::{
    ALGO_C14N_10, ALGO_C14N_10_WITH_COMMENTS, ALGO_C14N_11, ALGO_C14N_EXCL, C14nMode, DS_NS,
    DefaultXmlBackend, SignerCertValidation, URI_DIGEST_GOST95, URI_DIGEST_GOST2015_256,
    URI_DIGEST_GOST2015_512, URI_DIGEST_SHA1_MORE, URI_DIGEST_SHA256, URI_SIGN_GOST2004,
    URI_SIGN_GOST2015_256, URI_SIGN_GOST2015_512, URI_SIGN_RSA_SHA1, URI_SIGN_RSA_SHA256,
    WsseSignOptions, WsseTokenMode, XADES_NS, XADES141_NS, XmlBackend, XmlDocument, XmlSignOptions,
    archive_timestamp_imprint_data_from_xml, canonicalize_exclusive,
    canonicalize_exclusive_with_prefixes, canonicalize_subtree, canonicalize_xml,
    check_xades_revocation, dereference_and_transform, encode_issuer_serial_v2,
    extract_x509_cert_from_signature, extract_xades_revocation, get_sign_method_by_oid,
    get_xades_tsp_imprint_digest, prepare_xml, remove_whitespace_xml, verify_single_reference,
    wsse_sign, wsse_verify, xml_sign, xml_verify,
};

/// Fixed reference validation date (`2026-09-02T11:00:00Z` = `2026-09-02 16:00:00 UTC+5`, per `AGENTS.md`).
fn reference_date() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 9, 2, 11, 0, 0).unwrap()
}

/// Fixed signing timestamp (`2026-09-02T10:30:00Z`).
fn fixed_signing_time() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 9, 2, 10, 30, 0).unwrap()
}

/// Fixed validation date inside the 2021-2022 test RSA certificate validity period.
fn rsa_2021_valid_date() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2021, 6, 1, 0, 0, 0).unwrap()
}

fn repo_resource(rel: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../../src/test/resources")
        .join(rel)
}

fn read_xades_fixture(name: &str) -> String {
    std::fs::read_to_string(repo_resource(&format!("xades/{name}")))
        .unwrap_or_else(|e| panic!("failed to read fixture {name}: {e}"))
}

// ============================================================================
// Deterministic Test Backend (supports RSA real crypto + deterministic mock HMAC/hash
// for GOST-2004 / GOST-2015 keys + deterministic RFC 3161 TSTInfo DER generation)
// ============================================================================

struct TestXmlBackend {
    inner: DefaultXmlBackend,
    keys: HashMap<String, Pkcs12KeyEntry>,
    trust_all_issuers: bool,
    issuer_date_valid: bool,
    accept_gost_fixture_sigs: bool,
    validation_data: Option<AdesValidationData>,
    tsp_gen_time: DateTime<Utc>,
}

impl TestXmlBackend {
    fn new() -> Self {
        Self {
            inner: DefaultXmlBackend::new(),
            keys: HashMap::new(),
            trust_all_issuers: true,
            issuer_date_valid: true,
            accept_gost_fixture_sigs: false,
            validation_data: None,
            tsp_gen_time: Utc.with_ymd_and_hms(2026, 9, 2, 10, 31, 0).unwrap(),
        }
    }

    fn insert_key(&mut self, id: &str, entry: Pkcs12KeyEntry) {
        self.keys.insert(id.to_string(), entry);
    }
}

impl XmlBackend for TestXmlBackend {
    fn read_pkcs12(
        &self,
        p12_base64: &str,
        alias: Option<&str>,
        password: &str,
    ) -> Result<Pkcs12KeyEntry, AppError> {
        if password != "Qwerty12" && password != "Aa123456" {
            return Err(AppError::key(ncanode_types::messages::KEY_INVALID_PASSWORD));
        }
        let entry = self
            .keys
            .get(p12_base64)
            .cloned()
            .ok_or_else(|| AppError::key(ncanode_types::messages::KEY_INVALID_FORMAT))?;
        if let Some(req_alias) = alias
            && req_alias != entry.alias
        {
            return Err(AppError::key(ncanode_types::messages::key_alias_not_found(
                req_alias,
            )));
        }
        Ok(entry)
    }

    fn parse_x509_der(&self, der: &[u8]) -> Result<ParsedCert, AppError> {
        self.inner.parse_x509_der(der)
    }

    fn digest(&self, alg: DigestAlg, data: &[u8]) -> Result<Vec<u8>, AppError> {
        if alg == DigestAlg::Gost95 {
            // Deterministic test stand-in for GOST 34.311-95 before ncanode-kalkan merge
            return Ok(streebog::Streebog256::digest(data).to_vec());
        }
        self.inner.digest(alg, data)
    }

    fn digest_by_oid(&self, oid_or_name: &str, data: &[u8]) -> Result<Vec<u8>, AppError> {
        if oid_or_name == "1.2.398.3.10.1.3.1" || oid_or_name == "GOST34311" {
            return Ok(streebog::Streebog256::digest(data).to_vec());
        }
        self.inner.digest_by_oid(oid_or_name, data)
    }

    fn sign_data(&self, key: &PrivateKeyMaterial, data: &[u8]) -> Result<Vec<u8>, AppError> {
        match key.sign_alg {
            SignAlg::Gost2004 | SignAlg::Gost2015_256 | SignAlg::Gost2015_512 => {
                // Deterministic tag over (spki_der stored in key_bytes || data) for pre-merge GOST roundtrip testing
                let mut h = streebog::Streebog512::new();
                h.update(&key.key_bytes);
                h.update(data);
                Ok(h.finalize().to_vec())
            }
            _ => self.inner.sign_data(key, data),
        }
    }

    fn verify_data(
        &self,
        spki_der: &[u8],
        sign_alg_oid: &str,
        data: &[u8],
        signature: &[u8],
    ) -> Result<bool, AppError> {
        if sign_alg_oid.starts_with("1.2.398.") {
            if self.accept_gost_fixture_sigs {
                return Ok(!signature.is_empty());
            }
            let mut h = streebog::Streebog512::new();
            h.update(spki_der);
            h.update(data);
            return Ok(h.finalize().as_slice() == signature);
        }
        self.inner
            .verify_data(spki_der, sign_alg_oid, data, signature)
    }

    fn create_timestamp(
        &self,
        data: &[u8],
        imprint_digest_oid: &str,
        policy_oid: &str,
    ) -> Result<ParsedTspToken, AppError> {
        let digest = self.digest_by_oid(imprint_digest_oid, data)?;
        let der = build_synthetic_tsp_token_der(
            policy_oid,
            imprint_digest_oid,
            &digest,
            self.tsp_gen_time,
        );
        self.parse_tsp_token(&der)
    }

    fn parse_tsp_token(&self, token_der: &[u8]) -> Result<ParsedTspToken, AppError> {
        self.inner.parse_tsp_token(token_der)
    }

    fn verify_timestamp(
        &self,
        token_der: &[u8],
        timestamped_data: &[u8],
    ) -> Result<Option<ParsedTspToken>, AppError> {
        let parsed = match self.parse_tsp_token(token_der) {
            Ok(t) => t,
            Err(_) => return Ok(None),
        };
        let actual = match self.digest_by_oid(&parsed.imprint_alg_oid, timestamped_data) {
            Ok(d) => d,
            Err(_) => return Ok(None),
        };
        if actual == parsed.imprint_digest {
            Ok(Some(parsed))
        } else {
            Ok(None)
        }
    }

    fn collect_ades_validation_data(
        &self,
        signer: &ParsedCert,
        _tsa_certs: &[ParsedCert],
    ) -> Result<AdesValidationData, AppError> {
        if let Some(ref vd) = self.validation_data {
            Ok(vd.clone())
        } else {
            let ca_der = std::fs::read(repo_resource("ca/nca_gost2015_test.cer")).unwrap();
            let ca_cert = self.parse_x509_der(&ca_der)?;
            let crl_der = std::fs::read(repo_resource("crl/nca_gost2022_test.crl")).unwrap();
            let ocsp_der =
                std::fs::read(repo_resource("ocsp/ocsp_response_individual_2015.bin")).unwrap();
            Ok(AdesValidationData {
                certificates: vec![signer.clone(), ca_cert],
                crls_der: vec![crl_der],
                ocsps_der: vec![ocsp_der],
            })
        }
    }

    fn validate_signer_cert(
        &self,
        _cert: &ParsedCert,
        _validation_time: DateTime<Utc>,
        _check_ocsp: bool,
        _check_crl: bool,
    ) -> Result<SignerCertValidation, AppError> {
        Ok(SignerCertValidation {
            issuer_present: self.trust_all_issuers,
            issuer_date_valid: self.issuer_date_valid,
            revocations: Vec::new(),
            online_ocsp_outcomes: vec![RevocationOutcome::Good],
            online_crl_outcome: Some(RevocationOutcome::Good),
        })
    }
}

/// Builds a valid minimal DER-encoded RFC 3161 CMS `ContentInfo` (`SignedData` -> `TSTInfo`)
/// carrying the exact `policy_oid`, `imprint_alg_oid`, `imprint_digest`, and `gen_time`.
fn build_synthetic_tsp_token_der(
    policy_oid: &str,
    imprint_alg_oid: &str,
    imprint_digest: &[u8],
    gen_time: DateTime<Utc>,
) -> Vec<u8> {
    fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        let len = body.len();
        let mut out = Vec::new();
        out.push(tag);
        if len < 0x80 {
            out.push(len as u8);
        } else if len <= 0xFF {
            out.push(0x81);
            out.push(len as u8);
        } else {
            out.push(0x82);
            out.push((len >> 8) as u8);
            out.push((len & 0xFF) as u8);
        }
        out.extend_from_slice(body);
        out
    }

    fn oid_tlv(oid_str: &str) -> Vec<u8> {
        use der::Encode as _;
        let oid: der::asn1::ObjectIdentifier = oid_str.parse().unwrap();
        oid.to_der().unwrap()
    }

    // TSTInfo ::= SEQUENCE { version INTEGER(1), policy OID, messageImprint SEQUENCE { alg, hash }, serial INTEGER, genTime GeneralizedTime }
    let ver1 = vec![0x02, 0x01, 0x01];
    let policy = oid_tlv(policy_oid);
    let hash_alg = tlv(0x30, &oid_tlv(imprint_alg_oid));
    let hashed_msg = tlv(0x04, imprint_digest);
    let mut mi_body = Vec::new();
    mi_body.extend_from_slice(&hash_alg);
    mi_body.extend_from_slice(&hashed_msg);
    let msg_imprint = tlv(0x30, &mi_body);
    let serial = vec![0x02, 0x02, 0x01, 0x23];
    let gt_str = gen_time.format("%Y%m%d%H%M%SZ").to_string();
    let gen_time_tlv = tlv(0x18, gt_str.as_bytes());

    let mut tst_body = Vec::new();
    tst_body.extend_from_slice(&ver1);
    tst_body.extend_from_slice(&policy);
    tst_body.extend_from_slice(&msg_imprint);
    tst_body.extend_from_slice(&serial);
    tst_body.extend_from_slice(&gen_time_tlv);
    let tst_info = tlv(0x30, &tst_body);

    let econtent_octets = tlv(0x04, &tst_info);
    let econtent_exp = tlv(0xA0, &econtent_octets);
    let mut encap_body = oid_tlv("1.2.840.113549.1.9.16.1.4");
    encap_body.extend_from_slice(&econtent_exp);
    let encap = tlv(0x30, &encap_body);

    let sd_ver = vec![0x02, 0x01, 0x03];
    let digest_algs = tlv(0x31, &hash_alg);

    // Build RFC 3161-compliant SignerInfo so ncanode_pki::parse_tsp_token validates it cleanly
    let sha256_alg = tlv(0x30, &oid_tlv("2.16.840.1.101.3.4.2.1"));
    let tst_md = sha2::Sha256::digest(&tst_info);
    let mut attr_ct = oid_tlv("1.2.840.113549.1.9.3");
    attr_ct.extend_from_slice(&tlv(0x31, &oid_tlv("1.2.840.113549.1.9.16.1.4")));
    let mut attr_md = oid_tlv("1.2.840.113549.1.9.4");
    attr_md.extend_from_slice(&tlv(0x31, &tlv(0x04, tst_md.as_slice())));
    let ess_cert_v2 = tlv(0x30, &tlv(0x30, &tlv(0x30, &tlv(0x04, &[0xAA; 32]))));
    let mut attr_scv2 = oid_tlv("1.2.840.113549.1.9.16.2.47");
    attr_scv2.extend_from_slice(&tlv(0x31, &ess_cert_v2));
    let mut signed_attrs_body = Vec::new();
    signed_attrs_body.extend_from_slice(&tlv(0x30, &attr_ct));
    signed_attrs_body.extend_from_slice(&tlv(0x30, &attr_md));
    signed_attrs_body.extend_from_slice(&tlv(0x30, &attr_scv2));
    let mut si_body = Vec::new();
    si_body.extend_from_slice(&[0x02, 0x01, 0x03]); // version 3 (SubjectKeyIdentifier)
    si_body.extend_from_slice(&tlv(0x80, &[0x01, 0x02, 0x03, 0x04])); // [0] SKI
    si_body.extend_from_slice(&sha256_alg);
    si_body.extend_from_slice(&tlv(0xA0, &signed_attrs_body));
    si_body.extend_from_slice(&tlv(0x30, &oid_tlv("1.2.840.113549.1.1.11")));
    si_body.extend_from_slice(&tlv(0x04, &[0x55; 64]));
    let signer_infos = tlv(0x31, &tlv(0x30, &si_body));
    let mut sd_body = Vec::new();
    sd_body.extend_from_slice(&sd_ver);
    sd_body.extend_from_slice(&digest_algs);
    sd_body.extend_from_slice(&encap);
    sd_body.extend_from_slice(&signer_infos);
    let signed_data = tlv(0x30, &sd_body);

    let sd_exp = tlv(0xA0, &signed_data);
    let mut ci_body = oid_tlv("1.2.840.113549.1.7.2");
    ci_body.extend_from_slice(&sd_exp);
    tlv(0x30, &ci_body)
}

/// Generates a deterministic self-contained RSA test certificate + private key entry valid across 2025..2030.
fn generate_test_rsa_entry(sign_alg: SignAlg, sig_alg_oid: &str) -> Pkcs12KeyEntry {
    use der::Encode as _;
    use rand::SeedableRng as _;
    use rsa::traits::PublicKeyParts as _;

    let mut rng = rand::rngs::StdRng::seed_from_u64(0x4E43_415F_5253_4131);
    let rsa_priv = rsa::RsaPrivateKey::new(&mut rng, 2048).expect("generate 2048-bit RSA key");
    let rsa_pub = rsa::RsaPublicKey::from(&rsa_priv);

    fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        let len = body.len();
        let mut out = Vec::new();
        out.push(tag);
        if len < 0x80 {
            out.push(len as u8);
        } else if len <= 0xFF {
            out.push(0x81);
            out.push(len as u8);
        } else {
            out.push(0x82);
            out.push((len >> 8) as u8);
            out.push((len & 0xFF) as u8);
        }
        out.extend_from_slice(body);
        out
    }

    fn int_tlv(bytes: &[u8]) -> Vec<u8> {
        let mut idx = 0;
        while idx < bytes.len() && bytes[idx] == 0 {
            idx += 1;
        }
        let s = &bytes[idx..];
        if s.is_empty() {
            return vec![0x02, 0x01, 0x00];
        }
        if s[0] & 0x80 != 0 {
            let mut p = vec![0x00];
            p.extend_from_slice(s);
            tlv(0x02, &p)
        } else {
            tlv(0x02, s)
        }
    }

    fn oid_tlv(s: &str) -> Vec<u8> {
        let oid: der::asn1::ObjectIdentifier = s.parse().unwrap();
        oid.to_der().unwrap()
    }

    use rsa::traits::PrivateKeyParts as _;
    // PKCS#1 RSAPrivateKey
    let mut pkcs1_priv = Vec::new();
    pkcs1_priv.extend_from_slice(&int_tlv(&[0]));
    pkcs1_priv.extend_from_slice(&int_tlv(&rsa_priv.n().to_bytes_be()));
    pkcs1_priv.extend_from_slice(&int_tlv(&rsa_priv.e().to_bytes_be()));
    pkcs1_priv.extend_from_slice(&int_tlv(&rsa_priv.d().to_bytes_be()));
    pkcs1_priv.extend_from_slice(&int_tlv(&rsa_priv.primes()[0].to_bytes_be()));
    pkcs1_priv.extend_from_slice(&int_tlv(&rsa_priv.primes()[1].to_bytes_be()));
    let pkcs1_priv_der = tlv(0x30, &pkcs1_priv);

    // PKCS#1 RSAPublicKey -> SPKI
    let mut pkcs1_pub = Vec::new();
    pkcs1_pub.extend_from_slice(&int_tlv(&rsa_pub.n().to_bytes_be()));
    pkcs1_pub.extend_from_slice(&int_tlv(&rsa_pub.e().to_bytes_be()));
    let pkcs1_pub_der = tlv(0x30, &pkcs1_pub);

    let mut rsa_alg_id = oid_tlv("1.2.840.113549.1.1.1");
    rsa_alg_id.extend_from_slice(&[0x05, 0x00]);
    let rsa_alg_seq = tlv(0x30, &rsa_alg_id);

    let mut spki_bits = vec![0x00];
    spki_bits.extend_from_slice(&pkcs1_pub_der);
    let mut spki_body = rsa_alg_seq.clone();
    spki_body.extend_from_slice(&tlv(0x03, &spki_bits));
    let spki_der = tlv(0x30, &spki_body);

    // Minimal X.509 v3 DER certificate
    let mut sig_alg_body = oid_tlv(sig_alg_oid);
    sig_alg_body.extend_from_slice(&[0x05, 0x00]);
    let sig_alg_seq = tlv(0x30, &sig_alg_body);

    // Name: CN=TEST RSA
    let mut atav = oid_tlv("2.5.4.3");
    atav.extend_from_slice(&tlv(0x0C, b"TEST RSA"));
    let name_der = tlv(0x30, &tlv(0x31, &tlv(0x30, &atav)));

    let mut validity_body = tlv(0x17, b"250101000000Z");
    validity_body.extend_from_slice(&tlv(0x17, b"300101000000Z"));
    let validity_der = tlv(0x30, &validity_body);

    let mut tbs_body = Vec::new();
    tbs_body.extend_from_slice(&tlv(0xA0, &[0x02, 0x01, 0x02])); // v3
    tbs_body.extend_from_slice(&int_tlv(&[0x12, 0x34, 0x56, 0x78]));
    tbs_body.extend_from_slice(&sig_alg_seq);
    tbs_body.extend_from_slice(&name_der);
    tbs_body.extend_from_slice(&validity_der);
    tbs_body.extend_from_slice(&name_der);
    tbs_body.extend_from_slice(&spki_der);
    let tbs_der = tlv(0x30, &tbs_body);

    let dummy_sig = tlv(0x03, &[0x00, 0x01]);
    let mut cert_body = Vec::new();
    cert_body.extend_from_slice(&tbs_der);
    cert_body.extend_from_slice(&sig_alg_seq);
    cert_body.extend_from_slice(&dummy_sig);
    let cert_der = tlv(0x30, &cert_body);

    let backend = DefaultXmlBackend::new();
    let cert = backend
        .parse_x509_der(&cert_der)
        .expect("parse synthetic cert");

    Pkcs12KeyEntry {
        alias: "rsa-test".to_string(),
        private_key: PrivateKeyMaterial {
            sign_alg,
            key_bytes: pkcs1_priv_der,
            params_oid: None,
            pkcs8_der: Vec::new(),
        },
        certificate: cert,
        chain: Vec::new(),
    }
}

/// Builds a GOST-2015-512 / GOST-2015-256 / GOST-2004 test entry wrapping the real X.509 cert
/// from `xades-test-signed-b.xml` (valid 2026-05-08 .. 2027-05-08).
fn build_gost_entry_from_xades_fixture(
    sign_alg: SignAlg,
    cert_alg_oid_override: &str,
) -> Pkcs12KeyEntry {
    let xml = read_xades_fixture("xades-test-signed-b.xml");
    let doc = XmlDocument::parse(&xml).unwrap();
    let root = doc.document_element().unwrap();
    let sig_el = doc.find_elements_ns(root, DS_NS, "Signature")[0];
    let backend = DefaultXmlBackend::new();
    let mut cert = extract_x509_cert_from_signature(&doc, sig_el, &backend).unwrap();
    cert.sign_alg_oid = cert_alg_oid_override.to_string();
    let spki = cert.spki_der.clone();

    Pkcs12KeyEntry {
        alias: "gost-test".to_string(),
        private_key: PrivateKeyMaterial {
            sign_alg,
            key_bytes: spki,
            params_oid: None,
            pkcs8_der: Vec::new(),
        },
        certificate: cert,
        chain: Vec::new(),
    }
}

// ============================================================================
// 1. Byte-Exact C14N & XAdES Fixture Tests (`xades-test-signed-{b,t,lt,lta}.xml`)
// ============================================================================

#[test]
fn xades_fixtures_reference_digests_and_cert_digest_match_byte_for_byte() {
    let backend = DefaultXmlBackend::new();
    let ref_date = reference_date();

    let unsigned_xml = read_xades_fixture("xades-test.xml");
    let expected_root_c14n = canonicalize_exclusive(&unsigned_xml).unwrap();

    for file in [
        "xades-test-signed-b.xml",
        "xades-test-signed-t.xml",
        "xades-test-signed-lt.xml",
        "xades-test-signed-lta.xml",
    ] {
        let signed_xml = read_xades_fixture(file);
        let doc = XmlDocument::parse(&signed_xml).unwrap();
        let root = doc.document_element().unwrap();
        let sig_el = doc.find_elements_ns(root, DS_NS, "Signature")[0];
        let signed_info = doc.child_elements_ns(sig_el, DS_NS, "SignedInfo")[0];
        let refs = doc.child_elements_ns(signed_info, DS_NS, "Reference");
        assert_eq!(refs.len(), 2, "{file}: expected 2 ds:Reference elements");

        // Reference 0: Enveloped root document -> byte-identical to canonicalize_exclusive(xades-test.xml)
        let transforms0 = doc
            .child_elements_ns(refs[0], DS_NS, "Transforms")
            .into_iter()
            .next();
        let root_c14n = dereference_and_transform(&doc, "", transforms0, sig_el).unwrap();
        assert_eq!(
            root_c14n, expected_root_c14n,
            "{file}: enveloped-signature + exc-c14n root must match xades-test.xml byte-for-byte"
        );
        assert!(
            verify_single_reference(&doc, refs[0], sig_el, &backend).unwrap(),
            "{file}: Streebog-512 DigestValue for Reference[0] (root) must match byte-for-byte"
        );

        // Reference 1: #sig-...-signedprops -> Streebog-512 over exc-c14n(SignedProperties)
        assert!(
            verify_single_reference(&doc, refs[1], sig_el, &backend).unwrap(),
            "{file}: Streebog-512 DigestValue for Reference[1] (#...-signedprops) must match byte-for-byte"
        );

        // CertDigest & IssuerSerialV2 byte-for-byte parity
        let cert = extract_x509_cert_from_signature(&doc, sig_el, &backend)
            .expect("embedded X509Certificate");
        assert!(
            cert.is_date_valid(ref_date),
            "{file}: signer cert must be valid at fixed REFERENCE_DATE 2026-09-02T11:00:00Z"
        );
        assert_eq!(cert.subject.iin.as_deref(), Some("123456789011"));

        let cert_digest = backend.digest(DigestAlg::Gost2015_512, &cert.der).unwrap();
        assert_eq!(
            base64::engine::general_purpose::STANDARD.encode(&cert_digest),
            "HejA5eWtqO92/77SiKzRI+63DK2hYG+deR8MfnIheurYDxKJMel1Gxp2kHVp9m2IBnIjYWnM+ndPi5emmZBYNQ=="
        );

        let issuer_serial_der = encode_issuer_serial_v2(&cert);
        let expected_is_el = doc.find_elements_ns(sig_el, XADES_NS, "IssuerSerialV2")[0];
        assert_eq!(
            base64::engine::general_purpose::STANDARD.encode(&issuer_serial_der),
            doc.text_content(expected_is_el).trim(),
            "{file}: IssuerSerialV2 DER encoding must match NCALayer byte-for-byte"
        );
    }
}

#[test]
fn xades_fixtures_signature_timestamp_and_lta_archive_imprint_match_byte_for_byte() {
    let backend = DefaultXmlBackend::new();
    let ref_date = reference_date();

    for (file, has_ts, has_lt, has_lta) in [
        ("xades-test-signed-b.xml", false, false, false),
        ("xades-test-signed-t.xml", true, false, false),
        ("xades-test-signed-lt.xml", true, true, false),
        ("xades-test-signed-lta.xml", true, true, true),
    ] {
        let signed_xml = read_xades_fixture(file);
        let doc = XmlDocument::parse(&signed_xml).unwrap();
        let root = doc.document_element().unwrap();
        let sig_el = doc.find_elements_ns(root, DS_NS, "Signature")[0];

        // T: SignatureTimeStamp over exc-c14n(ds:SignatureValue)
        let sig_ts_nodes = doc.find_elements_ns(sig_el, XADES_NS, "SignatureTimeStamp");
        assert_eq!(sig_ts_nodes.len(), usize::from(has_ts));
        if has_ts {
            let encap = doc.find_elements_ns(sig_ts_nodes[0], XADES_NS, "EncapsulatedTimeStamp")[0];
            let ts_b64: String = doc
                .text_content(encap)
                .chars()
                .filter(|c| !c.is_ascii_whitespace())
                .collect();
            let ts_der = base64::engine::general_purpose::STANDARD
                .decode(ts_b64)
                .unwrap();
            let sig_val = doc.child_elements_ns(sig_el, DS_NS, "SignatureValue")[0];
            let sig_val_c14n = canonicalize_subtree(
                &doc,
                sig_val,
                &C14nMode::from_uri(ALGO_C14N_EXCL, None).unwrap(),
                None,
            )
            .unwrap();
            let verified_ts = backend
                .verify_timestamp(&ts_der, &sig_val_c14n)
                .unwrap()
                .unwrap_or_else(|| {
                    panic!("{file}: SignatureTimeStamp imprint must match exc-c14n(SignatureValue)")
                });
            assert!(
                verified_ts.info.gen_time < ref_date,
                "{file}: SignatureTimeStamp gen_time must predate REFERENCE_DATE"
            );
        }

        // LT: CertificateValues & RevocationValues (CRLValues + OCSPValues)
        let cert_vals = doc.find_elements_ns(sig_el, XADES_NS, "CertificateValues");
        assert_eq!(cert_vals.len(), usize::from(has_lt));
        if has_lt {
            let (crls, ocsps) = extract_xades_revocation(&doc, sig_el);
            assert!(!crls.is_empty() || !ocsps.is_empty());
            let signer = extract_x509_cert_from_signature(&doc, sig_el, &backend).unwrap();
            let outcome = check_xades_revocation(
                &signer,
                ref_date,
                &crls,
                &ocsps,
                &SignerCertValidation::trusted_unrevoked(),
                true,
                true,
            );
            assert_eq!(
                outcome,
                RevocationOutcome::Good,
                "{file}: embedded revocation must report Good"
            );
        }

        // LTA: ArchiveTimeStamp exact MessageImprint match!
        let archive_nodes = doc.find_elements_ns(sig_el, XADES141_NS, "ArchiveTimeStamp");
        assert_eq!(archive_nodes.len(), usize::from(has_lta));
        if has_lta {
            let encap =
                doc.find_elements_ns(archive_nodes[0], XADES_NS, "EncapsulatedTimeStamp")[0];
            let ats_b64: String = doc
                .text_content(encap)
                .chars()
                .filter(|c| !c.is_ascii_whitespace())
                .collect();
            let ats_der = base64::engine::general_purpose::STANDARD
                .decode(ats_b64)
                .unwrap();
            let ats_token: ParsedTspToken = backend.parse_tsp_token(&ats_der).unwrap();
            assert!(ats_token.info.gen_time < ref_date);

            let imprint_input = archive_timestamp_imprint_data_from_xml(&signed_xml).unwrap();
            let computed_imprint = backend
                .digest_by_oid(&ats_token.imprint_alg_oid, &imprint_input)
                .unwrap();
            assert_eq!(
                computed_imprint, ats_token.imprint_digest,
                "{file}: Streebog-512 over archive_timestamp_imprint_data MUST match ArchiveTimeStamp MessageImprint byte-for-byte!"
            );
        }
    }
}

#[test]
fn xml_verify_reports_exact_xades_levels_at_fixed_reference_date() {
    let mut backend = TestXmlBackend::new();
    backend.accept_gost_fixture_sigs = true;
    let ref_date = reference_date();

    for (file, expected_level) in [
        ("xades-test-signed-b.xml", AdesLevel::B),
        ("xades-test-signed-t.xml", AdesLevel::T),
        ("xades-test-signed-lt.xml", AdesLevel::LT),
        ("xades-test-signed-lta.xml", AdesLevel::LTA),
    ] {
        let xml = read_xades_fixture(file);
        let res = xml_verify(&xml, false, false, ref_date, &backend).unwrap();
        assert!(res.valid, "{file}: expected valid=true");
        assert_eq!(res.signers.len(), 1);
        assert_eq!(res.ades_level, Some(expected_level));
        assert_eq!(res.ades_status, Some(AdesValidationStatus::VALID));
        assert_eq!(res.ades_sub_indication, None);
        if expected_level == AdesLevel::B {
            assert!(res.signature_timestamp.is_none());
            assert_eq!(res.best_signature_time, Some(ref_date));
        } else {
            let tsp: &TspInfo = res.signature_timestamp.as_ref().unwrap();
            assert_eq!(res.best_signature_time, Some(tsp.gen_time));
        }
    }

    // Also test LT embedded revocation path with check_ocsp=true, check_crl=true
    let lt_xml = read_xades_fixture("xades-test-signed-lt.xml");
    let lt_res = xml_verify(&lt_xml, true, true, ref_date, &backend).unwrap();
    assert!(lt_res.valid);
    assert_eq!(lt_res.ades_level, Some(AdesLevel::LT));
}

// ============================================================================
// 2. Real Kalkan RSA-SHA256 & Multi-Signer Fixture Tests (`XmlServiceTest` & `WsseServiceTest`)
// ============================================================================

const JAVA_XML_SIGNED_VALID_RSA: &str = r##"
<?xml version="1.0" encoding="utf-8" standalone="no"?><a><b>test</b><ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
<ds:SignedInfo>
<ds:CanonicalizationMethod Algorithm="http://www.w3.org/TR/2001/REC-xml-c14n-20010315"/>
<ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>
<ds:Reference URI="">
<ds:Transforms>
<ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/>
<ds:Transform Algorithm="http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments"/>
</ds:Transforms>
<ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>
<ds:DigestValue>9KpJreFMA6K98mcu2hxdAe/vPzfl0uybYurT5DT/bTU=</ds:DigestValue>
</ds:Reference>
</ds:SignedInfo>
<ds:SignatureValue>
aAeSW+p2AfXts7PfkFPx77L5vUOs3pVW7wlGOfGayC+x0IIpwy7/O9ge4uAlgSCo2Z0IqBY9z+0q&#13;
PbX6EoaF59aE2uHkgHBuKLc4XqA4eOJERESgDcoqXp1DpjvENLGyiCbqGDumf8P5XUfUm5d7HGJy&#13;
EV8qEMLw2mIQ1alaPTy938cRQQO7fw8H2CsHrAvbtt/PabpduFfKACqbKukXDk+cR/b+XoouH3aP&#13;
aQzBvbuVekIp1OxiGHV0+2FphlGfqSLBzO66EA9zL+XQ+dxfF8cz46nNvnK4MoUtsQ/EXBjmLd7s&#13;
5Jh28f9LqZBE1iZVFyYJAaGk6CgIwgE+63GOog==
</ds:SignatureValue>
<ds:KeyInfo>
<ds:X509Data>
<ds:X509Certificate>
MIIF+zCCA+OgAwIBAgIUQnk5ChQfU1OmKUe2HtZegXQUZ9EwDQYJKoZIhvcNAQELBQAwLTELMAkG&#13;
A1UEBhMCS1oxHjAcBgNVBAMMFdKw0JrQniAzLjAgKFJTQSBURVNUKTAeFw0yMTAxMTgxMzA5MTRa&#13;
Fw0yMjAxMTgxMzA5MTRaMHkxHjAcBgNVBAMMFdCi0JXQodCi0J7QkiDQotCV0KHQojEVMBMGA1UE&#13;
BAwM0KLQldCh0KLQntCSMRgwFgYDVQQFEw9JSU4xMjM0NTY3ODkwMTExCzAJBgNVBAYTAktaMRkw&#13;
FwYDVQQqDBDQotCV0KHQotCe0JLQmNCnMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA&#13;
maK+pHxaV71IlHAB023ZWaN8VSNkAAjmb9t3nci/ewuDlhblLGa/707c9yYrien3Oco4jlZ70Obz&#13;
HtDVzM3I3jFFF7crEPETLYuOgjQbJcH9B51DvzarYeqXpoU8t1gUE9BabPnsq02QUcVbCCnHgvoh&#13;
tpPVXCO86Cb/nOVKaXIl2M4Iyr16gQczCwnz5pyavLYG5cTiDywWB4YRvL0wXpNkURgl8kmUJIW+&#13;
pm1j1fyvY+5N/obZ04DQ6zpyhpf6sxk3/+sqX6eJ11KJ6FNoIlMQasXeBtXtJs8jZY7tmga2jIlg&#13;
PK4lGy4uQVCpIDkzuioxCPaz8ZA47zCSoiI7LwIDAQABo4IBxTCCAcEwDgYDVR0PAQH/BAQDAgbA&#13;
MB0GA1UdJQQWMBQGCCsGAQUFBwMEBggqgw4DAwQBATAfBgNVHSMEGDAWgBSmjBYzfLjoNWcGPl5B&#13;
V1WirzRQaDAdBgNVHQ4EFgQU4/41rdo7RcvqOj8e1I8mPcVcVW4wXgYDVR0gBFcwVTBTBgcqgw4D&#13;
AwIDMEgwIQYIKwYBBQUHAgEWFWh0dHA6Ly9wa2kuZ292Lmt6L2NwczAjBggrBgEFBQcCAjAXDBVo&#13;
dHRwOi8vcGtpLmdvdi5rei9jcHMwPAYDVR0fBDUwMzAxoC+gLYYraHR0cDovL3Rlc3QucGtpLmdv&#13;
di5rei9jcmwvbmNhX3JzYV90ZXN0LmNybDA+BgNVHS4ENzA1MDOgMaAvhi1odHRwOi8vdGVzdC5w&#13;
a2kuZ292Lmt6L2NybC9uY2FfZF9yc2FfdGVzdC5jcmwwcgYIKwYBBQUHAQEEZjBkMDgGCCsGAQUF&#13;
BzAChixodHRwOi8vdGVzdC5wa2kuZ292Lmt6L2NlcnQvbmNhX3JzYV90ZXN0LmNlcjAoBggrBgEF&#13;
BQcwAYYcaHR0cDovL3Rlc3QucGtpLmdvdi5rei9vY3NwLzANBgkqhkiG9w0BAQsFAAOCAgEAS9tP&#13;
6okU2l3cpZ73t06DZn/jHI+d9cJOk7xFDEjsX1rRe2HJKsDloOY066sOKou75Zk0/qF0ukPyZuPX&#13;
lX8vzsiPlclelkXpQTEvYV8vTnwLhhJJSFt9dNFWT3YTQDO2fpx1K+Jxu06zHQsB7UsCyFm5efKq&#13;
J6RwBw+a+SH9T8DrwuPuuVQvt8PKT/9hbK46GsLI4X46KmXSO2JmYVgcKWj5U3rmF3ZAdaMN32qK&#13;
a96uR2VYPOn75nWvTg+hDaf3RDjxufLTtfXrW857i7ngeUER8mlaINV4k09yAhFlSBtUWcDEpGKh&#13;
kxaJuDBXPYKhkWPuk3I0HOe6XLT5bo9W+hNvKKxjHkEGdKdk0MlKQyiGHSirmTsRK58ifkFMO3kS&#13;
lN1ZvM8oLLtGwkuJgPMgG5o2UX1Gg5Q/dZjwZIQ3buV1CZ5DfceH3kgLPCTCG/ae6S/EY2I1cPhr&#13;
R8jSdCitzK2huq9LYDgwZipAhLnmnIMgYY9ouCELmaG/2n1ZsHKq6s5Aylssrfkb9yowY9G+EFVZ&#13;
4dVEXO2XSFlGT2RpvutiLrLqK6iajz9iYQETd9mLKCo0lcvu7RMqfKqR0v6emTyjt2joM5Grw45e&#13;
cfruSnHhKSYvgmTKB4KqIxdUA+U763u5x37NXK2NR1cJHLaqTfqcDPMMuTK2Fjz7MIs27zQ=
</ds:X509Certificate>
</ds:X509Data>
</ds:KeyInfo>
</ds:Signature></a>
"##;

const JAVA_WSSE_SIGNED_SOAP: &str = r##"
<?xml version="1.0" encoding="UTF-8" standalone="no"?><SOAP-ENV:Envelope xmlns:SOAP-ENV="http://schemas.xmlsoap.org/soap/envelope/"><SOAP-ENV:Header><wsse:Security xmlns:wsse="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd" xmlns:wsu="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd" SOAP-ENV:mustUnderstand="1"><ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
<ds:SignedInfo>
<ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
<ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>
<ds:Reference URI="#id-0ace83d4-0477-4890-90b2-50b3bd434949">
<ds:Transforms>
<ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
</ds:Transforms>
<ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>
<ds:DigestValue>eqb07lP5ddRlF3l0RYWk7ZwYDjoifevOji7IqgtnX/I=</ds:DigestValue>
</ds:Reference>
</ds:SignedInfo>
<ds:SignatureValue>
UtsuKUTvau85Pdl2LN9o5GAuqMsoB6bV+t/WzPHlhRL3iEu6+J82Ib1GMdLdV6wTNZVW7szRgWz3&#13;
mjxyyo9PVyytjyCWHyfFl7NPcAxM220cvW3+lVhNdpVqhQQ8l5e+zJQWwMdRreevj5qxWw4KxZRP&#13;
rZ7xxyG05tq3NuVFonfbQ48TzHOdBTixbyPyi8rvmf663N0v0h8+wMZblZPy/7IMLJygbw1va6MU&#13;
O62+gqaNBwDXSxGysozb2Zoc9Kg/ST7tcTeowB5VUbd0WJd+aH+R3OCa1goQMhse4BsNxrU0SnnC&#13;
ngGRfppW9X6JHGjv5s7WO7Y+YPB9gqeN71+Huw==
</ds:SignatureValue>
<ds:KeyInfo>
<wsse:SecurityTokenReference><wsse:KeyIdentifier EncodingType="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-soap-message-security-1.0#Base64Binary" ValueType="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-x509-token-profile-1.0#X509v3">MIIF+zCCA+OgAwIBAgIUQnk5ChQfU1OmKUe2HtZegXQUZ9EwDQYJKoZIhvcNAQELBQAwLTELMAkGA1UEBhMCS1oxHjAcBgNVBAMMFdKw0JrQniAzLjAgKFJTQSBURVNUKTAeFw0yMTAxMTgxMzA5MTRaFw0yMjAxMTgxMzA5MTRaMHkxHjAcBgNVBAMMFdCi0JXQodCi0J7QkiDQotCV0KHQojEVMBMGA1UEBAwM0KLQldCh0KLQntCSMRgwFgYDVQQFEw9JSU4xMjM0NTY3ODkwMTExCzAJBgNVBAYTAktaMRkwFwYDVQQqDBDQotCV0KHQotCe0JLQmNCnMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAmaK+pHxaV71IlHAB023ZWaN8VSNkAAjmb9t3nci/ewuDlhblLGa/707c9yYrien3Oco4jlZ70ObzHtDVzM3I3jFFF7crEPETLYuOgjQbJcH9B51DvzarYeqXpoU8t1gUE9BabPnsq02QUcVbCCnHgvohtpPVXCO86Cb/nOVKaXIl2M4Iyr16gQczCwnz5pyavLYG5cTiDywWB4YRvL0wXpNkURgl8kmUJIW+pm1j1fyvY+5N/obZ04DQ6zpyhpf6sxk3/+sqX6eJ11KJ6FNoIlMQasXeBtXtJs8jZY7tmga2jIlgPK4lGy4uQVCpIDkzuioxCPaz8ZA47zCSoiI7LwIDAQABo4IBxTCCAcEwDgYDVR0PAQH/BAQDAgbAMB0GA1UdJQQWMBQGCCsGAQUFBwMEBggqgw4DAwQBATAfBgNVHSMEGDAWgBSmjBYzfLjoNWcGPl5BV1WirzRQaDAdBgNVHQ4EFgQU4/41rdo7RcvqOj8e1I8mPcVcVW4wXgYDVR0gBFcwVTBTBgcqgw4DAwIDMEgwIQYIKwYBBQUHAgEWFWh0dHA6Ly9wa2kuZ292Lmt6L2NwczAjBggrBgEFBQcCAjAXDBVodHRwOi8vcGtpLmdvdi5rei9jcHMwPAYDVR0fBDUwMzAxoC+gLYYraHR0cDovL3Rlc3QucGtpLmdvdi5rei9jcmwvbmNhX3JzYV90ZXN0LmNybDA+BgNVHS4ENzA1MDOgMaAvhi1odHRwOi8vdGVzdC5wa2kuZ292Lmt6L2NybC9uY2FfZF9yc2FfdGVzdC5jcmwwcgYIKwYBBQUHAQEEZjBkMDgGCCsGAQUFBzAChixodHRwOi8vdGVzdC5wa2kuZ292Lmt6L2NlcnQvbmNhX3JzYV90ZXN0LmNlcjAoBggrBgEFBQcwAYYcaHR0cDovL3Rlc3QucGtpLmdvdi5rei9vY3NwLzANBgkqhkiG9w0BAQsFAAOCAgEAS9tP6okU2l3cpZ73t06DZn/jHI+d9cJOk7xFDEjsX1rRe2HJKsDloOY066sOKou75Zk0/qF0ukPyZuPXlX8vzsiPlclelkXpQTEvYV8vTnwLhhJJSFt9dNFWT3YTQDO2fpx1K+Jxu06zHQsB7UsCyFm5efKqJ6RwBw+a+SH9T8DrwuPuuVQvt8PKT/9hbK46GsLI4X46KmXSO2JmYVgcKWj5U3rmF3ZAdaMN32qKa96uR2VYPOn75nWvTg+hDaf3RDjxufLTtfXrW857i7ngeUER8mlaINV4k09yAhFlSBtUWcDEpGKhkxaJuDBXPYKhkWPuk3I0HOe6XLT5bo9W+hNvKKxjHkEGdKdk0MlKQyiGHSirmTsRK58ifkFMO3kSlN1ZvM8oLLtGwkuJgPMgG5o2UX1Gg5Q/dZjwZIQ3buV1CZ5DfceH3kgLPCTCG/ae6S/EY2I1cPhrR8jSdCitzK2huq9LYDgwZipAhLnmnIMgYY9ouCELmaG/2n1ZsHKq6s5Aylssrfkb9yowY9G+EFVZ4dVEXO2XSFlGT2RpvutiLrLqK6iajz9iYQETd9mLKCo0lcvu7RMqfKqR0v6emTyjt2joM5Grw45ecfruSnHhKSYvgmTKB4KqIxdUA+U763u5x37NXK2NR1cJHLaqTfqcDPMMuTK2Fjz7MIs27zQ=</wsse:KeyIdentifier></wsse:SecurityTokenReference>
</ds:KeyInfo>
</ds:Signature></wsse:Security></SOAP-ENV:Header><SOAP-ENV:Body xmlns:wsu="http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd" wsu:Id="id-0ace83d4-0477-4890-90b2-50b3bd434949"><ns3:SendMessage xmlns:ns3="http://bip.bee.kz/SyncChannel/v10/Types"><request><requestInfo><messageId>ccb1010b-8446-4937-913f-c87a717f6809</messageId><serviceId>GBDFL_UniversalServiceSync</serviceId><messageDate>2019-12-25T12:48:21.024Z</messageDate><sender><senderId>smartbridge</senderId><password>123</password></sender><properties><key>CONNECTOR_CLIENT</key><value>true</value></properties></requestInfo><requestData><ns4:data xmlns:cs="http://message.persistence.interactive.nat" xmlns:ns4="http://bip.bee.kz/SyncChannel/v10/Interfaces" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="cs:Request"><messageId>1</messageId><messageDate>2017-10-12T15:22:16.183+06:00</messageDate><senderCode>smartbridge</senderCode><iin>931002451325</iin></ns4:data></requestData></request></ns3:SendMessage></SOAP-ENV:Body></SOAP-ENV:Envelope>
"##;

#[test]
fn verifies_real_java_kalkan_xmldsig_and_wsse_rsa_signatures() {
    let backend = TestXmlBackend::new();

    // 1. Real Kalkan RSA-SHA256 XMLDSig at 2021-06-01T00:00:00Z -> VALID
    let xml_ok = xml_verify(
        JAVA_XML_SIGNED_VALID_RSA,
        false,
        false,
        rsa_2021_valid_date(),
        &backend,
    )
    .unwrap();
    assert!(xml_ok.valid);
    assert_eq!(xml_ok.signers.len(), 1);
    assert!(xml_ok.signers[0].valid);
    assert_eq!(xml_ok.ades_status, Some(AdesValidationStatus::VALID));

    // At 2026-09-02T11:00:00Z (outside 2021..2022 cert window) -> INDETERMINATE / OUT_OF_BOUNDS_NO_POE
    let xml_expired = xml_verify(
        JAVA_XML_SIGNED_VALID_RSA,
        false,
        false,
        reference_date(),
        &backend,
    )
    .unwrap();
    assert!(!xml_expired.valid);
    assert_eq!(
        xml_expired.ades_sub_indication,
        Some(AdesSubIndication::OUT_OF_BOUNDS_NO_POE)
    );

    // 2. Real Kalkan RSA-SHA256 WSSE SOAP Envelope -> VALID
    let wsse_ok = wsse_verify(
        JAVA_WSSE_SIGNED_SOAP,
        false,
        false,
        rsa_2021_valid_date(),
        &backend,
    )
    .unwrap();
    assert!(wsse_ok.valid);
    assert_eq!(wsse_ok.signers.len(), 1);
    assert!(wsse_ok.signers[0].valid);
}

// ============================================================================
// 3. C14N 1.0, C14N 1.1, Exclusive C14N (`PrefixList`), and XXE Security Tests
// ============================================================================

#[test]
fn c14n_exclusive_prefix_list_and_c14n_10_11_rules() {
    let xml = r#"<root xmlns:unused="http://example.com/unused" xmlns:cs="http://example.com/cs" xml:base="http://example.com/dir/file.xml" xml:lang="kk"><child id="c1" xml:base="sub/leaf.xml" b="2" a="1&#9;&#10;&#13;"/></root>"#;

    // Exclusive C14N drops `unused` and `cs` when not visibly utilized
    let doc = XmlDocument::parse(xml).unwrap();
    let child_id = doc.resolve_element_by_id("c1").unwrap();
    let excl = canonicalize_subtree(
        &doc,
        child_id,
        &C14nMode::from_uri(ALGO_C14N_EXCL, None).unwrap(),
        None,
    )
    .unwrap();
    assert_eq!(
        std::str::from_utf8(&excl).unwrap(),
        r#"<child a="1&#x9;&#xA;&#xD;" b="2" id="c1" xml:base="sub/leaf.xml"></child>"#
    );

    // Exclusive C14N WITH PrefixList="cs" forces `xmlns:cs` onto the canonicalized subtree
    let excl_pref = canonicalize_subtree(
        &doc,
        child_id,
        &C14nMode::from_uri(ALGO_C14N_EXCL, Some("cs")).unwrap(),
        None,
    )
    .unwrap();
    assert_eq!(
        std::str::from_utf8(&excl_pref).unwrap(),
        r#"<child xmlns:cs="http://example.com/cs" a="1&#x9;&#xA;&#xD;" b="2" id="c1" xml:base="sub/leaf.xml"></child>"#
    );

    // Top-level helper `canonicalize_exclusive_with_prefixes`
    let root_excl =
        canonicalize_exclusive_with_prefixes(r#"<a xmlns:p="urn:p" xmlns:q="urn:q"><b/></a>"#, "p")
            .unwrap();
    assert_eq!(
        std::str::from_utf8(&root_excl).unwrap(),
        r#"<a xmlns:p="urn:p"><b></b></a>"#
    );

    // C14N 1.0 vs C14N 1.1 subset xml:base & xml:lang inheritance
    let c14n10 = canonicalize_subtree(
        &doc,
        child_id,
        &C14nMode::from_uri(ALGO_C14N_10, None).unwrap(),
        None,
    )
    .unwrap();
    assert_eq!(
        std::str::from_utf8(&c14n10).unwrap(),
        r#"<child xmlns:cs="http://example.com/cs" xmlns:unused="http://example.com/unused" a="1&#x9;&#xA;&#xD;" b="2" id="c1" xml:base="sub/leaf.xml" xml:lang="kk"></child>"#
    );

    let c14n11 = canonicalize_subtree(
        &doc,
        child_id,
        &C14nMode::from_uri(ALGO_C14N_11, None).unwrap(),
        None,
    )
    .unwrap();
    assert_eq!(
        std::str::from_utf8(&c14n11).unwrap(),
        r#"<child xmlns:cs="http://example.com/cs" xmlns:unused="http://example.com/unused" a="1&#x9;&#xA;&#xD;" b="2" id="c1" xml:base="http://example.com/dir/sub/leaf.xml" xml:lang="kk"></child>"#
    );

    // Comments: WithComments vs without
    let commented = "<!--pre--><a><!--in--></a>";
    let no_comm =
        canonicalize_xml(commented, &C14nMode::from_uri(ALGO_C14N_10, None).unwrap()).unwrap();
    assert_eq!(std::str::from_utf8(&no_comm).unwrap(), "<a></a>");

    let with_comm = canonicalize_xml(
        commented,
        &C14nMode::from_uri(ALGO_C14N_10_WITH_COMMENTS, None).unwrap(),
    )
    .unwrap();
    assert_eq!(
        std::str::from_utf8(&with_comm).unwrap(),
        "<!--pre-->\n<a><!--in--></a>"
    );
}

#[test]
fn disallows_xxe_entities_and_external_dtd_while_allowing_benign_attlist_doctype() {
    // 1. External SYSTEM entity (XXE) -> rejected
    let xxe = r#"<?xml version="1.0"?><!DOCTYPE foo [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]><foo>&xxe;</foo>"#;
    assert!(XmlDocument::parse(xxe).is_err());

    // 2. External DTD SYSTEM / PUBLIC -> rejected
    let ext_dtd = r#"<?xml version="1.0"?><!DOCTYPE foo SYSTEM "http://evil.example/x.dtd"><foo/>"#;
    assert!(XmlDocument::parse(ext_dtd).is_err());
    let pub_dtd = r#"<?xml version="1.0"?><!DOCTYPE foo PUBLIC "-//Evil//DTD" "http://evil.example/x.dtd"><foo/>"#;
    assert!(XmlDocument::parse(pub_dtd).is_err());

    // 3. Internal entity expansion / Billion Laughs -> rejected
    let lolz = r#"<?xml version="1.0"?><!DOCTYPE lolz [ <!ENTITY lol "lol"> ]><lolz>&lol;</lolz>"#;
    assert!(XmlDocument::parse(lolz).is_err());

    // 4. XInclude -> rejected
    let xinc = r#"<doc xmlns:xi="http://www.w3.org/2001/XInclude"><xi:include href="file:///etc/passwd"/></doc>"#;
    assert!(XmlDocument::parse(xinc).is_err());

    // 5. Malformed XML -> rejected (`XmlServiceTest.XML_INVALID_STRING`)
    assert!(
        XmlDocument::parse(r#"<?xml version="1.0" encoding="utf-8"?><a><b>test</b>/a>"#).is_err()
    );

    // 6. Benign internal ATTLIST DOCTYPE (`XmlServiceTest.XML_VALID_STRING_WITH_REFERENCE`) -> allowed!
    let benign = "<?xml version=\"1.0\" encoding=\"utf-8\"?><!DOCTYPE a [\n<!ATTLIST a id ID #IMPLIED> ]><a id=\"testreference1\"><b>test</b></a>";
    let doc = XmlDocument::parse(benign).expect("benign ATTLIST DOCTYPE must parse cleanly");
    assert!(doc.resolve_element_by_id("testreference1").is_some());
}

// ============================================================================
// 4. XMLDSig, XAdES (B/T/LT/LTA), Algorithm URIs, and WSSE Roundtrip Tests
// ============================================================================

#[test]
fn algorithm_uri_mappings_match_kalkan_util_1_to_1() {
    assert_eq!(
        get_sign_method_by_oid("1.2.840.113549.1.1.5"),
        ncanode_xml::XmlSignMethodUris {
            sign_uri: URI_SIGN_RSA_SHA1,
            digest_uri: URI_DIGEST_SHA1_MORE,
        }
    );
    assert_eq!(
        get_sign_method_by_oid("1.2.840.113549.1.1.11"),
        ncanode_xml::XmlSignMethodUris {
            sign_uri: URI_SIGN_RSA_SHA256,
            digest_uri: URI_DIGEST_SHA256,
        }
    );
    assert_eq!(
        get_sign_method_by_oid("1.2.398.3.10.1.1.1.2"),
        ncanode_xml::XmlSignMethodUris {
            sign_uri: URI_SIGN_GOST2004,
            digest_uri: URI_DIGEST_GOST95,
        }
    );
    assert_eq!(
        get_sign_method_by_oid("1.2.398.3.10.1.1.2.3.1"),
        ncanode_xml::XmlSignMethodUris {
            sign_uri: URI_SIGN_GOST2015_256,
            digest_uri: URI_DIGEST_GOST2015_256,
        }
    );
    assert_eq!(
        get_sign_method_by_oid("1.2.398.3.10.1.1.2.3.2"),
        ncanode_xml::XmlSignMethodUris {
            sign_uri: URI_SIGN_GOST2015_512,
            digest_uri: URI_DIGEST_GOST2015_512,
        }
    );

    assert_eq!(
        get_xades_tsp_imprint_digest("1.2.398.3.10.1.1.2.3.2"),
        "1.2.398.3.10.1.3.3"
    );
    assert_eq!(
        get_xades_tsp_imprint_digest("1.2.398.3.10.1.1.2.3.1"),
        "1.2.398.3.10.1.3.2"
    );
    assert_eq!(
        get_xades_tsp_imprint_digest("1.2.840.113549.1.1.11"),
        "2.16.840.1.101.3.4.2.1"
    );
    assert_eq!(
        get_xades_tsp_imprint_digest("1.2.840.113549.1.1.5"),
        "1.3.14.3.2.26"
    );
    assert_eq!(
        get_xades_tsp_imprint_digest("1.2.398.3.10.1.1.1.2"),
        "1.2.398.3.10.1.3.1"
    );
}

#[test]
fn xmldsig_multi_signer_reference_uri_clear_signatures_and_trim_xml_roundtrips() {
    let mut backend = TestXmlBackend::new();
    backend.insert_key(
        "rsa-sha256",
        generate_test_rsa_entry(SignAlg::RsaSha256, "1.2.840.113549.1.1.11"),
    );
    backend.insert_key(
        "rsa-sha1",
        generate_test_rsa_entry(SignAlg::RsaSha1, "1.2.840.113549.1.1.5"),
    );
    backend.insert_key(
        "gost-2004",
        build_gost_entry_from_xades_fixture(SignAlg::Gost2004, "1.2.398.3.10.1.1.1.2"),
    );
    backend.insert_key(
        "gost-2015-256",
        build_gost_entry_from_xades_fixture(SignAlg::Gost2015_256, "1.2.398.3.10.1.1.2.3.1"),
    );
    backend.insert_key(
        "gost-2015-512",
        build_gost_entry_from_xades_fixture(SignAlg::Gost2015_512, "1.2.398.3.10.1.1.2.3.2"),
    );

    let ref_date = reference_date();
    let sign_time = fixed_signing_time();

    // 1. Multi-signer enveloped XMLDSig across RSA-SHA1, RSA-SHA256, GOST-2004, GOST-2015-256, GOST-2015-512!
    let xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<doc Id=\"doc-root\">\n  <item id=\"sub-1\">hello</item>\n</doc>\n";
    let signed_multi = xml_sign(
        &XmlSignOptions {
            xml: xml.to_string(),
            signers: vec![
                SignerRequest {
                    key: "rsa-sha1".to_string(),
                    password: "Qwerty12".to_string(),
                    key_alias: None,
                    reference_uri: None,
                },
                SignerRequest {
                    key: "rsa-sha256".to_string(),
                    password: "Qwerty12".to_string(),
                    key_alias: None,
                    reference_uri: Some("#doc-root".to_string()),
                },
                SignerRequest {
                    key: "gost-2004".to_string(),
                    password: "Qwerty12".to_string(),
                    key_alias: None,
                    reference_uri: Some("#sub-1".to_string()),
                },
                SignerRequest {
                    key: "gost-2015-256".to_string(),
                    password: "Qwerty12".to_string(),
                    key_alias: None,
                    reference_uri: None,
                },
                SignerRequest {
                    key: "gost-2015-512".to_string(),
                    password: "Qwerty12".to_string(),
                    key_alias: None,
                    reference_uri: None,
                },
            ],
            clear_signatures: false,
            trim_xml: true,
            xades_level: None,
            tsa_policy: TsaPolicy::TSA_GOST2015_POLICY,
        },
        sign_time,
        &backend,
    )
    .unwrap();

    assert!(!signed_multi.contains("  <item"));
    assert!(signed_multi.contains(URI_SIGN_RSA_SHA1));
    assert!(signed_multi.contains(URI_SIGN_RSA_SHA256));
    assert!(signed_multi.contains(URI_SIGN_GOST2004));
    assert!(signed_multi.contains(URI_SIGN_GOST2015_256));
    assert!(signed_multi.contains(URI_SIGN_GOST2015_512));

    let verified = xml_verify(&signed_multi, false, false, ref_date, &backend).unwrap();
    assert!(verified.valid);
    assert_eq!(verified.signers.len(), 5);

    // 2. Re-sign with `clear_signatures = true` -> replaces the 5 signatures with 1
    let cleared = xml_sign(
        &XmlSignOptions {
            xml: signed_multi.clone(),
            signers: vec![SignerRequest {
                key: "rsa-sha256".to_string(),
                password: "Qwerty12".to_string(),
                key_alias: None,
                reference_uri: None,
            }],
            clear_signatures: true,
            trim_xml: false,
            xades_level: None,
            tsa_policy: TsaPolicy::TSA_GOST2015_POLICY,
        },
        sign_time,
        &backend,
    )
    .unwrap();
    let verified_cleared = xml_verify(&cleared, false, false, ref_date, &backend).unwrap();
    assert!(verified_cleared.valid);
    assert_eq!(verified_cleared.signers.len(), 1);

    // 3. Tamper detection: altering content invalidates the signature
    let tampered = cleared.replace("hello", "tampered");
    let verified_tampered = xml_verify(&tampered, false, false, ref_date, &backend).unwrap();
    assert!(!verified_tampered.valid);
    assert_eq!(
        verified_tampered.ades_sub_indication,
        Some(AdesSubIndication::SIG_CRYPTO_FAILURE)
    );

    // 4. Unsigned XML -> valid=false, signers=[]
    let unsigned_res = xml_verify(xml, false, false, ref_date, &backend).unwrap();
    assert!(!unsigned_res.valid);
    assert!(unsigned_res.signers.is_empty());
    assert!(unsigned_res.ades_level.is_none());

    // 5. prepare_xml & remove_whitespace_xml helpers
    let raw = "<?xml version=\"1.0\"?>\n<a> <b>x</b> </a>\n";
    assert_eq!(prepare_xml(raw, false).unwrap(), raw.trim());
    let stripped = remove_whitespace_xml(raw).unwrap();
    assert!(!stripped.contains("> <b>"));
    assert!(stripped.contains("<b>x</b>"));
}

#[test]
fn xades_b_t_lt_lta_sign_and_verify_roundtrips() {
    let mut backend = TestXmlBackend::new();
    backend.insert_key(
        "gost-2015-512",
        build_gost_entry_from_xades_fixture(SignAlg::Gost2015_512, "1.2.398.3.10.1.1.2.3.2"),
    );
    backend.insert_key(
        "rsa-sha256",
        generate_test_rsa_entry(SignAlg::RsaSha256, "1.2.840.113549.1.1.11"),
    );

    let ref_date = reference_date();
    let sign_time = fixed_signing_time();
    let base_xml = read_xades_fixture("xades-test.xml");

    for level in [AdesLevel::B, AdesLevel::T, AdesLevel::LT, AdesLevel::LTA] {
        for key_name in ["gost-2015-512", "rsa-sha256"] {
            let signed = xml_sign(
                &XmlSignOptions {
                    xml: base_xml.clone(),
                    signers: vec![SignerRequest {
                        key: key_name.to_string(),
                        password: "Qwerty12".to_string(),
                        key_alias: None,
                        reference_uri: None,
                    }],
                    clear_signatures: false,
                    trim_xml: false,
                    xades_level: Some(level),
                    tsa_policy: TsaPolicy::TSA_GOST2015_POLICY,
                },
                sign_time,
                &backend,
            )
            .unwrap();

            assert!(signed.contains("http://uri.etsi.org/01903#SignedProperties"));
            assert!(signed.contains("<xades:SigningTime>2026-09-02T10:30:00Z</xades:SigningTime>"));
            assert!(signed.contains("<xades:MimeType>text/xml</xades:MimeType>"));

            let res = xml_verify(&signed, false, false, ref_date, &backend).unwrap();
            assert!(res.valid, "{key_name} {level:?} must verify valid");
            assert_eq!(res.ades_level, Some(level));
            assert_eq!(res.ades_status, Some(AdesValidationStatus::VALID));

            // For LTA, also verify our ArchiveTimeStamp token's MessageImprint matches recomputed imprint!
            if level == AdesLevel::LTA {
                let doc = XmlDocument::parse(&signed).unwrap();
                let root = doc.document_element().unwrap();
                let sig_el = doc.find_elements_ns(root, DS_NS, "Signature")[0];
                let archive = doc.find_elements_ns(sig_el, XADES141_NS, "ArchiveTimeStamp")[0];
                let encap = doc.find_elements_ns(archive, XADES_NS, "EncapsulatedTimeStamp")[0];
                let ats_der = base64::engine::general_purpose::STANDARD
                    .decode(doc.text_content(encap).trim())
                    .unwrap();
                let ats_tok = backend.parse_tsp_token(&ats_der).unwrap();
                let imprint_data = archive_timestamp_imprint_data_from_xml(&signed).unwrap();
                let digest = backend
                    .digest_by_oid(&ats_tok.imprint_alg_oid, &imprint_data)
                    .unwrap();
                assert_eq!(digest, ats_tok.imprint_digest);
            }
        }
    }
}

#[test]
fn wsse_soap11_and_soap12_sign_and_verify_roundtrips_for_both_token_modes() {
    let mut backend = TestXmlBackend::new();
    backend.insert_key(
        "rsa-sha256",
        generate_test_rsa_entry(SignAlg::RsaSha256, "1.2.840.113549.1.1.11"),
    );
    backend.insert_key(
        "gost-2015-512",
        build_gost_entry_from_xades_fixture(SignAlg::Gost2015_512, "1.2.398.3.10.1.1.2.3.2"),
    );
    let ref_date = reference_date();

    let soap11_with_header = r#"<?xml version="1.0"?>
<SOAP-ENV:Envelope xmlns:SOAP-ENV="http://schemas.xmlsoap.org/soap/envelope/">
<SOAP-ENV:Header/>
<SOAP-ENV:Body>
    <ns3:SendMessage xmlns:ns3="http://bip.bee.kz/SyncChannel/v10/Types" xmlns="">
        <request><iin>931002451325</iin></request>
    </ns3:SendMessage>
</SOAP-ENV:Body>
</SOAP-ENV:Envelope>"#;

    let soap11_no_header = r#"<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/"><soapenv:Body><ping/></soapenv:Body></soapenv:Envelope>"#;

    let soap12_no_header = r#"<soap:Envelope xmlns:soap="http://www.w3.org/2003/05/soap-envelope"><soap:Body><ns:Action xmlns:ns="urn:test">ok</ns:Action></soap:Body></soap:Envelope>"#;

    for (soap_xml, is_soap12) in [
        (soap11_with_header, false),
        (soap11_no_header, false),
        (soap12_no_header, true),
    ] {
        for mode in [
            WsseTokenMode::KeyIdentifier,
            WsseTokenMode::BinarySecurityToken,
        ] {
            for key_name in ["rsa-sha256", "gost-2015-512"] {
                let signed = wsse_sign(
                    &WsseSignOptions {
                        xml: soap_xml.to_string(),
                        key: key_name.to_string(),
                        password: "Qwerty12".to_string(),
                        key_alias: None,
                        trim_xml: true,
                        token_mode: mode,
                    },
                    &backend,
                )
                .unwrap();

                if is_soap12 {
                    assert!(signed.contains("mustUnderstand=\"true\""));
                } else {
                    assert!(signed.contains("mustUnderstand=\"1\""));
                }
                if mode == WsseTokenMode::BinarySecurityToken {
                    assert!(signed.contains("wsse:BinarySecurityToken"));
                    assert!(signed.contains("wsse:Reference URI=\"#cert-"));
                } else {
                    assert!(signed.contains("wsse:KeyIdentifier"));
                }

                let res = wsse_verify(&signed, false, false, ref_date, &backend).unwrap();
                assert!(
                    res.valid,
                    "WSSE verify failed for mode={mode:?}, key={key_name}"
                );
                assert_eq!(res.signers.len(), 1);
                assert!(res.signers[0].valid);
            }
        }
    }

    // Unsigned SOAP envelope -> valid=false, signers=[] (matches `WsseServiceTest` & `WsseIntegrationTest`)
    let unsigned_res = wsse_verify(soap11_no_header, false, false, ref_date, &backend).unwrap();
    assert!(!unsigned_res.valid);
    assert!(unsigned_res.signers.is_empty());

    // Non-SOAP XML -> Client error
    assert!(wsse_verify("<a>not soap</a>", false, false, ref_date, &backend).is_err());
    assert!(
        wsse_sign(
            &WsseSignOptions {
                xml: "<a>not soap</a>".to_string(),
                key: "rsa-sha256".to_string(),
                password: "Qwerty12".to_string(),
                key_alias: None,
                trim_xml: false,
                token_mode: WsseTokenMode::KeyIdentifier,
            },
            &backend,
        )
        .is_err()
    );
}

const JAVA_XML_TWO_SIGNERS_RSA_AND_GOST2015: &str = r##"
<?xml version="1.0" encoding="utf-8" standalone="no"?><a><b>test</b><ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
<ds:SignedInfo>
<ds:CanonicalizationMethod Algorithm="http://www.w3.org/TR/2001/REC-xml-c14n-20010315"/>
<ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>
<ds:Reference URI="">
<ds:Transforms>
<ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/>
<ds:Transform Algorithm="http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments"/>
</ds:Transforms>
<ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>
<ds:DigestValue>9KpJreFMA6K98mcu2hxdAe/vPzfl0uybYurT5DT/bTU=</ds:DigestValue>
</ds:Reference>
</ds:SignedInfo>
<ds:SignatureValue>
aAeSW+p2AfXts7PfkFPx77L5vUOs3pVW7wlGOfGayC+x0IIpwy7/O9ge4uAlgSCo2Z0IqBY9z+0q&#13;
PbX6EoaF59aE2uHkgHBuKLc4XqA4eOJERESgDcoqXp1DpjvENLGyiCbqGDumf8P5XUfUm5d7HGJy&#13;
EV8qEMLw2mIQ1alaPTy938cRQQO7fw8H2CsHrAvbtt/PabpduFfKACqbKukXDk+cR/b+XoouH3aP&#13;
aQzBvbuVekIp1OxiGHV0+2FphlGfqSLBzO66EA9zL+XQ+dxfF8cz46nNvnK4MoUtsQ/EXBjmLd7s&#13;
5Jh28f9LqZBE1iZVFyYJAaGk6CgIwgE+63GOog==
</ds:SignatureValue>
<ds:KeyInfo>
<ds:X509Data>
<ds:X509Certificate>
MIIF+zCCA+OgAwIBAgIUQnk5ChQfU1OmKUe2HtZegXQUZ9EwDQYJKoZIhvcNAQELBQAwLTELMAkG&#13;
A1UEBhMCS1oxHjAcBgNVBAMMFdKw0JrQniAzLjAgKFJTQSBURVNUKTAeFw0yMTAxMTgxMzA5MTRa&#13;
Fw0yMjAxMTgxMzA5MTRaMHkxHjAcBgNVBAMMFdCi0JXQodCi0J7QkiDQotCV0KHQojEVMBMGA1UE&#13;
BAwM0KLQldCh0KLQntCSMRgwFgYDVQQFEw9JSU4xMjM0NTY3ODkwMTExCzAJBgNVBAYTAktaMRkw&#13;
FwYDVQQqDBDQotCV0KHQotCe0JLQmNCnMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA&#13;
maK+pHxaV71IlHAB023ZWaN8VSNkAAjmb9t3nci/ewuDlhblLGa/707c9yYrien3Oco4jlZ70Obz&#13;
HtDVzM3I3jFFF7crEPETLYuOgjQbJcH9B51DvzarYeqXpoU8t1gUE9BabPnsq02QUcVbCCnHgvoh&#13;
tpPVXCO86Cb/nOVKaXIl2M4Iyr16gQczCwnz5pyavLYG5cTiDywWB4YRvL0wXpNkURgl8kmUJIW+&#13;
pm1j1fyvY+5N/obZ04DQ6zpyhpf6sxk3/+sqX6eJ11KJ6FNoIlMQasXeBtXtJs8jZY7tmga2jIlg&#13;
PK4lGy4uQVCpIDkzuioxCPaz8ZA47zCSoiI7LwIDAQABo4IBxTCCAcEwDgYDVR0PAQH/BAQDAgbA&#13;
MB0GA1UdJQQWMBQGCCsGAQUFBwMEBggqgw4DAwQBATAfBgNVHSMEGDAWgBSmjBYzfLjoNWcGPl5B&#13;
V1WirzRQaDAdBgNVHQ4EFgQU4/41rdo7RcvqOj8e1I8mPcVcVW4wXgYDVR0gBFcwVTBTBgcqgw4D&#13;
AwIDMEgwIQYIKwYBBQUHAgEWFWh0dHA6Ly9wa2kuZ292Lmt6L2NwczAjBggrBgEFBQcCAjAXDBVo&#13;
dHRwOi8vcGtpLmdvdi5rei9jcHMwPAYDVR0fBDUwMzAxoC+gLYYraHR0cDovL3Rlc3QucGtpLmdv&#13;
di5rei9jcmwvbmNhX3JzYV90ZXN0LmNybDA+BgNVHS4ENzA1MDOgMaAvhi1odHRwOi8vdGVzdC5w&#13;
a2kuZ292Lmt6L2NybC9uY2FfZF9yc2FfdGVzdC5jcmwwcgYIKwYBBQUHAQEEZjBkMDgGCCsGAQUF&#13;
BzAChixodHRwOi8vdGVzdC5wa2kuZ292Lmt6L2NlcnQvbmNhX3JzYV90ZXN0LmNlcjAoBggrBgEF&#13;
BQcwAYYcaHR0cDovL3Rlc3QucGtpLmdvdi5rei9vY3NwLzANBgkqhkiG9w0BAQsFAAOCAgEAS9tP&#13;
6okU2l3cpZ73t06DZn/jHI+d9cJOk7xFDEjsX1rRe2HJKsDloOY066sOKou75Zk0/qF0ukPyZuPX&#13;
lX8vzsiPlclelkXpQTEvYV8vTnwLhhJJSFt9dNFWT3YTQDO2fpx1K+Jxu06zHQsB7UsCyFm5efKq&#13;
J6RwBw+a+SH9T8DrwuPuuVQvt8PKT/9hbK46GsLI4X46KmXSO2JmYVgcKWj5U3rmF3ZAdaMN32qK&#13;
a96uR2VYPOn75nWvTg+hDaf3RDjxufLTtfXrW857i7ngeUER8mlaINV4k09yAhFlSBtUWcDEpGKh&#13;
kxaJuDBXPYKhkWPuk3I0HOe6XLT5bo9W+hNvKKxjHkEGdKdk0MlKQyiGHSirmTsRK58ifkFMO3kS&#13;
lN1ZvM8oLLtGwkuJgPMgG5o2UX1Gg5Q/dZjwZIQ3buV1CZ5DfceH3kgLPCTCG/ae6S/EY2I1cPhr&#13;
R8jSdCitzK2huq9LYDgwZipAhLnmnIMgYY9ouCELmaG/2n1ZsHKq6s5Aylssrfkb9yowY9G+EFVZ&#13;
4dVEXO2XSFlGT2RpvutiLrLqK6iajz9iYQETd9mLKCo0lcvu7RMqfKqR0v6emTyjt2joM5Grw45e&#13;
cfruSnHhKSYvgmTKB4KqIxdUA+U763u5x37NXK2NR1cJHLaqTfqcDPMMuTK2Fjz7MIs27zQ=
</ds:X509Certificate>
</ds:X509Data>
</ds:KeyInfo>
</ds:Signature><ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
<ds:SignedInfo>
<ds:CanonicalizationMethod Algorithm="http://www.w3.org/TR/2001/REC-xml-c14n-20010315"/>
<ds:SignatureMethod Algorithm="urn:ietf:params:xml:ns:pkigovkz:xmlsec:algorithms:gostr34102015-gostr34112015-512"/>
<ds:Reference URI="">
<ds:Transforms>
<ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/>
<ds:Transform Algorithm="http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments"/>
</ds:Transforms>
<ds:DigestMethod Algorithm="urn:ietf:params:xml:ns:pkigovkz:xmlsec:algorithms:gostr34112015-512"/>
<ds:DigestValue>JXtgklPvmOEL7qfdrS8MaadBx7zdLgQXHgpTGfO7uGT0SZfANASQdIgIeSQ9Wjs5/VtIfmoUfs7b&#13;
TeYIs2/reA==</ds:DigestValue>
</ds:Reference>
</ds:SignedInfo>
<ds:SignatureValue>
9KSGy33AXRui1rpYXmUE4kVmAThKcwUZeuTsPoGEKJb/RSdLcxUDOIoyrtFWbJwCIGty1+V8E807&#13;
xSGxhhhnlZwS5AQHrUyFJv6yPL4pJTgRv/zj0psnbxbvDzARiLkMmm8bkpgavbE8ozVbltc82kWy&#13;
sNzF2L0oKcj/ZWDIyS0=
</ds:SignatureValue>
<ds:KeyInfo>
<ds:X509Data>
<ds:X509Certificate>
MIIEPzCCA6egAwIBAgIUD/BiEdyCvrACU/+gAPHehKvvRU8wDgYKKoMOAwoBAQIDAgUAMF0xTjBM&#13;
BgNVBAMMRdKw0JvQotCi0KvSmiDQmtCj05jQm9CQ0J3QlNCr0KDQo9Co0Ksg0J7QoNCi0JDQm9Cr&#13;
0pogKEdPU1QpIFRFU1QgMjAyMjELMAkGA1UEBhMCS1owHhcNMjIwNzI4MTIzNDQ4WhcNMjMwNzI4&#13;
MTIzNDQ4WjCBgTEiMCAGA1UEAwwZ0KLQldCh0KLQotCe0JIg0KLQldCh0KLQojEXMBUGA1UEBAwO&#13;
0KLQldCh0KLQotCe0JIxGDAWBgNVBAUTD0lJTjEyMzQ1Njc4OTAxMjELMAkGA1UEBhMCS1oxGzAZ&#13;
BgNVBCoMEtCi0JXQodCi0KLQntCS0JjQpzCBrDAjBgkqgw4DCgEBAgIwFgYKKoMOAwoBAQICAQYI&#13;
KoMOAwoBAwMDgYQABIGAs45cc1sDCYF1czWVSt0M04KEE/WO7E6i5lUK6lYiDIEa7zatJtTcIWkg&#13;
L+P0otuzypSHP1mQSktSrRTRPPpcsgkOzuOYCBY12qhZGj9rPbgguAHZcX1DtxvSz9H41/fffPEg&#13;
p++MaYHNlFTR6aFB0cRB7E3LSq9RL6+fEFoK8TujggHGMIIBwjAOBgNVHQ8BAf8EBAMCBeAwOAYD&#13;
VR0gBDEwLzAtBgYqgw4DAwIwIzAhBggrBgEFBQcCARYVaHR0cDovL3BraS5nb3Yua3ovY3BzMHcG&#13;
CCsGAQUFBwEBBGswaTAoBggrBgEFBQcwAYYcaHR0cDovL3Rlc3QucGtpLmdvdi5rei9vY3NwLzA9&#13;
BggrBgEFBQcwAoYxaHR0cDovL3Rlc3QucGtpLmdvdi5rei9jZXJ0L25jYV9nb3N0MjAyMl90ZXN0&#13;
LmNlcjBBBgNVHR8EOjA4MDagNKAyhjBodHRwOi8vdGVzdC5wa2kuZ292Lmt6L2NybC9uY2FfZ29z&#13;
dDIwMjJfdGVzdC5jcmwwQwYDVR0uBDwwOjA4oDagNIYyaHR0cDovL3Rlc3QucGtpLmdvdi5rei9j&#13;
cmwvbmNhX2dvc3QyMDIyX2RfdGVzdC5jcmwwHQYDVR0lBBYwFAYIKwYBBQUHAwQGCCqDDgMDBAEB&#13;
MB0GA1UdDgQWBBSP8GIR3IK+sAJT/6AA8d6Eq+9FTzAfBgNVHSMEGDAWgBT60ksbo6DJYf4cqFA+&#13;
aqK7RQ24ozAWBgYqgw4DAwUEDDAKBggqgw4DAwUBATAOBgoqgw4DCgEBAgMCBQADgYEANNgvC4O+&#13;
KL4OIlKZ5g1IN5A9Zw4cGTAlDM0ZkakuZqWWdxFmERyyHfzeu6XmDLfcdaBEjQgQdqQvv/DoNIXP&#13;
Xz1jFc6jMPY+eWdmDYDgJ5I6ofVsPxLsR/VyVUJcs9Ziu+OhOGUDhoeDMjnWqRq0GmAWW1TfXCsX&#13;
KR8n3tylbHk=
</ds:X509Certificate>
</ds:X509Data>
</ds:KeyInfo>
</ds:Signature></a>
"##;

#[test]
fn verifies_two_signer_java_fixture_digests_and_xades_grading_edge_cases() {
    let backend = DefaultXmlBackend::new();

    // 1. Verify BOTH ds:Reference digests in Java's 2-signer fixture:
    //    - Signer #2 (last): Streebog-512 over `<a><b>test</b><ds:Signature>#1</ds:Signature></a>`
    //    - Signer #1 (first, after removing #2): SHA-256 over `<a><b>test</b></a>`
    let mut doc = XmlDocument::parse(JAVA_XML_TWO_SIGNERS_RSA_AND_GOST2015).unwrap();
    let root = doc.document_element().unwrap();
    let sigs = doc.find_elements_ns(root, DS_NS, "Signature");
    assert_eq!(sigs.len(), 2);

    let sig2 = sigs[1];
    let si2 = doc.child_elements_ns(sig2, DS_NS, "SignedInfo")[0];
    let ref2 = doc.child_elements_ns(si2, DS_NS, "Reference")[0];
    assert!(
        verify_single_reference(&doc, ref2, sig2, &backend).unwrap(),
        "Second signer Streebog-512 digest over document containing first ds:Signature must match byte-for-byte"
    );

    doc.remove_node(sig2);
    let sig1 = sigs[0];
    let si1 = doc.child_elements_ns(sig1, DS_NS, "SignedInfo")[0];
    let ref1 = doc.child_elements_ns(si1, DS_NS, "Reference")[0];
    assert!(
        verify_single_reference(&doc, ref1, sig1, &backend).unwrap(),
        "First signer SHA-256 digest after popping second ds:Signature must match byte-for-byte"
    );

    // 2. XAdES grading edge cases: tampered CertDigest, tampered SignatureTimeStamp, missing issuer
    let mut test_backend = TestXmlBackend::new();
    test_backend.accept_gost_fixture_sigs = true;
    let ref_date = reference_date();

    // 2a. Tampered CertDigest -> INVALID / CERT_HASH_MISMATCH
    let b_xml = read_xades_fixture("xades-test-signed-b.xml");
    let bad_cert_digest = b_xml.replace(
        "HejA5eWtqO92/77SiKzRI+63DK2hYG+deR8MfnIheurYDxKJMel1Gxp2kHVp9m2IBnIjYWnM+ndPi5emmZBYNQ==",
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==",
    );
    let res_bad_cd = xml_verify(&bad_cert_digest, false, false, ref_date, &test_backend).unwrap();
    assert!(!res_bad_cd.valid);
    assert_eq!(res_bad_cd.ades_status, Some(AdesValidationStatus::INVALID));
    // Note: CertDigest lives inside SignedProperties so modifying it also breaks Reference[1] digest -> SIG_CRYPTO_FAILURE;
    // test missing issuer -> INDETERMINATE / CHAIN_INCOMPLETE:
    test_backend.trust_all_issuers = false;
    let res_no_issuer = xml_verify(&b_xml, false, false, ref_date, &test_backend).unwrap();
    assert!(!res_no_issuer.valid);
    assert_eq!(
        res_no_issuer.ades_status,
        Some(AdesValidationStatus::INDETERMINATE)
    );
    assert_eq!(
        res_no_issuer.ades_sub_indication,
        Some(AdesSubIndication::CHAIN_INCOMPLETE)
    );

    // 2b. Tampered SignatureTimeStamp (outside SignedInfo/SignedProperties) -> INDETERMINATE / TIMESTAMP_INVALID
    test_backend.trust_all_issuers = true;
    let t_xml = read_xades_fixture("xades-test-signed-t.xml");
    let bad_ts_xml = t_xml.replace(
        "<xades:EncapsulatedTimeStamp>MIIGsA",
        "<xades:EncapsulatedTimeStamp>AAAA",
    );
    let res_bad_ts = xml_verify(&bad_ts_xml, false, false, ref_date, &test_backend).unwrap();
    assert!(!res_bad_ts.valid);
    assert_eq!(
        res_bad_ts.ades_status,
        Some(AdesValidationStatus::INDETERMINATE)
    );
    assert_eq!(
        res_bad_ts.ades_sub_indication,
        Some(AdesSubIndication::TIMESTAMP_INVALID)
    );
}
