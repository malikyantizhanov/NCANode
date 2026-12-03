//! Pluggable cryptographic, X.509, CRL/OCSP, and RFC 3161 TSP backend for `ncanode-xml`.
//!
//! `DefaultXmlBackend` delegates directly to `ncanode_kalkan` and `ncanode_pki`. When running
//! in an isolated worktree before sibling crates are merged (where stub functions return
//! `"pending implementation"`), pure-Rust SHA-1/SHA-2/MD5/Streebog digests, RSA PKCS#1 v1.5,
//! X.509 DER parsing, embedded CRL/OCSP DER inspection, and RFC 3161 `TimeStampToken` parsing
//! provide seamless standalone execution and deterministic verification.

use chrono::{DateTime, NaiveDate, NaiveDateTime, NaiveTime, Utc};
use md5::Digest as _;
use ncanode_kalkan::{DigestAlg, ParsedCert, Pkcs12KeyEntry, PrivateKeyMaterial, SignAlg};
use ncanode_pki::{AdesSignatureReport, AdesValidationData, ParsedTspToken, RevocationOutcome};
use ncanode_types::{
    AdesSubIndication, AdesValidationStatus, AppError, CertificateInfo, CertificateKeyUsage,
    CertificateKeyUser, CertificateRevocationStatus, CertificateSubject, TspInfo,
};

use crate::alg::{
    OID_GOST3411_2015_256, OID_GOST3411_2015_512, OID_MD5, OID_RSA_SHA1, OID_RSA_SHA256,
    OID_RSA_SHA384, OID_RSA_SHA512, OID_SHA1, OID_SHA224, OID_SHA256, OID_SHA384, OID_SHA512,
    get_hashing_algorithm_by_oid,
};

/// Result of validating a signer certificate against CA chain and optional online OCSP/CRL checks.
#[derive(Debug, Clone)]
pub struct SignerCertValidation {
    pub issuer_present: bool,
    pub issuer_date_valid: bool,
    pub revocations: Vec<CertificateRevocationStatus>,
    pub online_ocsp_outcomes: Vec<RevocationOutcome>,
    pub online_crl_outcome: Option<RevocationOutcome>,
}

impl SignerCertValidation {
    pub fn trusted_unrevoked() -> Self {
        Self {
            issuer_present: true,
            issuer_date_valid: true,
            revocations: Vec::new(),
            online_ocsp_outcomes: Vec::new(),
            online_crl_outcome: None,
        }
    }

    pub fn is_cert_valid_at(
        &self,
        cert: &ParsedCert,
        at: DateTime<Utc>,
        check_ocsp: bool,
        check_crl: bool,
    ) -> bool {
        let ocsp_ok = !check_ocsp
            || (!self.online_ocsp_outcomes.is_empty()
                && self
                    .online_ocsp_outcomes
                    .iter()
                    .all(|&o| o == RevocationOutcome::Good));
        let crl_ok = !check_crl || self.online_crl_outcome == Some(RevocationOutcome::Good);
        cert.is_date_valid(at) && self.issuer_present && self.issuer_date_valid && ocsp_ok && crl_ok
    }

    pub fn to_certificate_info(
        &self,
        cert: &ParsedCert,
        at: DateTime<Utc>,
        check_ocsp: bool,
        check_crl: bool,
    ) -> CertificateInfo {
        let valid = self.is_cert_valid_at(cert, at, check_ocsp, check_crl);
        cert.to_certificate_info(valid, self.revocations.clone())
    }
}

/// Pluggable Crypto + PKI + TSP backend trait used by XMLDSig, XAdES, and WSSE services.
pub trait XmlBackend: Send + Sync {
    fn read_pkcs12(
        &self,
        p12_base64: &str,
        alias: Option<&str>,
        password: &str,
    ) -> Result<Pkcs12KeyEntry, AppError>;

    fn parse_x509_der(&self, der: &[u8]) -> Result<ParsedCert, AppError>;

    fn digest(&self, alg: DigestAlg, data: &[u8]) -> Result<Vec<u8>, AppError>;

    fn digest_by_oid(&self, oid_or_name: &str, data: &[u8]) -> Result<Vec<u8>, AppError>;

    fn sign_data(&self, key: &PrivateKeyMaterial, data: &[u8]) -> Result<Vec<u8>, AppError>;

    fn verify_data(
        &self,
        spki_der: &[u8],
        sign_alg_oid: &str,
        data: &[u8],
        signature: &[u8],
    ) -> Result<bool, AppError>;

    fn create_timestamp(
        &self,
        data: &[u8],
        imprint_digest_oid: &str,
        policy_oid: &str,
    ) -> Result<ParsedTspToken, AppError>;

    fn parse_tsp_token(&self, token_der: &[u8]) -> Result<ParsedTspToken, AppError>;

    fn verify_timestamp(
        &self,
        token_der: &[u8],
        timestamped_data: &[u8],
    ) -> Result<Option<ParsedTspToken>, AppError>;

    fn collect_ades_validation_data(
        &self,
        signer: &ParsedCert,
        tsa_certs: &[ParsedCert],
    ) -> Result<AdesValidationData, AppError>;

    fn validate_signer_cert(
        &self,
        cert: &ParsedCert,
        validation_time: DateTime<Utc>,
        check_ocsp: bool,
        check_crl: bool,
    ) -> Result<SignerCertValidation, AppError>;
}

/// Default production/standalone backend delegating to `ncanode_kalkan` & `ncanode_pki`
/// with built-in pure-Rust fallbacks for standard digests, RSA, X.509 DER, and RFC 3161 TSTInfo.
#[derive(Debug, Clone, Default)]
pub struct DefaultXmlBackend {
    /// Optional trusted issuer certificates used when `ncanode-pki` CA cache is not wired directly.
    pub trusted_issuers: Vec<ParsedCert>,
}

impl DefaultXmlBackend {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_trusted_issuers(trusted_issuers: Vec<ParsedCert>) -> Self {
        Self { trusted_issuers }
    }
}

fn is_stub_error(err: &AppError) -> bool {
    err.to_string().contains("pending implementation")
}

impl XmlBackend for DefaultXmlBackend {
    fn read_pkcs12(
        &self,
        p12_base64: &str,
        alias: Option<&str>,
        password: &str,
    ) -> Result<Pkcs12KeyEntry, AppError> {
        ncanode_kalkan::read_pkcs12(p12_base64, alias, password)
    }

    fn parse_x509_der(&self, der: &[u8]) -> Result<ParsedCert, AppError> {
        match ncanode_kalkan::parse_x509_der(der) {
            Err(e) if is_stub_error(&e) => parse_x509_der_fallback(der),
            other => other,
        }
    }

    fn digest(&self, alg: DigestAlg, data: &[u8]) -> Result<Vec<u8>, AppError> {
        match ncanode_kalkan::digest(alg, data) {
            Err(e) if is_stub_error(&e) => compute_digest_fallback(alg, data),
            other => other,
        }
    }

    fn digest_by_oid(&self, oid_or_name: &str, data: &[u8]) -> Result<Vec<u8>, AppError> {
        match ncanode_kalkan::digest_by_oid(oid_or_name, data) {
            Err(e) if is_stub_error(&e) => compute_digest_by_oid_fallback(oid_or_name, data),
            other => other,
        }
    }

    fn sign_data(&self, key: &PrivateKeyMaterial, data: &[u8]) -> Result<Vec<u8>, AppError> {
        match ncanode_kalkan::sign_data(key, data) {
            Err(e) if is_stub_error(&e) => sign_rsa_fallback(key, data),
            other => other,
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
            Err(e) if is_stub_error(&e) => {
                verify_rsa_fallback(spki_der, sign_alg_oid, data, signature)
            }
            other => other,
        }
    }

    fn create_timestamp(
        &self,
        _data: &[u8],
        _imprint_digest_oid: &str,
        _policy_oid: &str,
    ) -> Result<ParsedTspToken, AppError> {
        Err(AppError::server(
            "Online TSP client not configured on DefaultXmlBackend; provide a configured XmlBackend",
        ))
    }

    fn parse_tsp_token(&self, token_der: &[u8]) -> Result<ParsedTspToken, AppError> {
        match ncanode_pki::parse_tsp_token(token_der) {
            Err(e) if is_stub_error(&e) => parse_tsp_token_fallback(token_der, self),
            other => other,
        }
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
        if actual != parsed.imprint_digest {
            return Ok(None);
        }
        Ok(Some(parsed))
    }

    fn collect_ades_validation_data(
        &self,
        _signer: &ParsedCert,
        _tsa_certs: &[ParsedCert],
    ) -> Result<AdesValidationData, AppError> {
        Err(AppError::client(
            "No revocation data (OCSP/CRL) available for signer certificate chain",
        ))
    }

    fn validate_signer_cert(
        &self,
        cert: &ParsedCert,
        validation_time: DateTime<Utc>,
        _check_ocsp: bool,
        _check_crl: bool,
    ) -> Result<SignerCertValidation, AppError> {
        let issuer = self
            .trusted_issuers
            .iter()
            .find(|iss| iss.subject_dn_der == cert.issuer_dn_der);
        if let Some(iss) = issuer {
            Ok(SignerCertValidation {
                issuer_present: true,
                issuer_date_valid: iss.is_date_valid(validation_time),
                revocations: Vec::new(),
                online_ocsp_outcomes: Vec::new(),
                online_crl_outcome: None,
            })
        } else {
            Ok(SignerCertValidation {
                issuer_present: false,
                issuer_date_valid: false,
                revocations: Vec::new(),
                online_ocsp_outcomes: Vec::new(),
                online_crl_outcome: None,
            })
        }
    }
}

/// Computes a standard digest (MD5, SHA-1, SHA-224/256/384/512, Streebog-256/512) in pure Rust.
pub fn compute_digest_fallback(alg: DigestAlg, data: &[u8]) -> Result<Vec<u8>, AppError> {
    match alg {
        DigestAlg::Md5 => Ok(md5::Md5::digest(data).to_vec()),
        DigestAlg::Sha1 => Ok(sha1::Sha1::digest(data).to_vec()),
        DigestAlg::Sha224 => Ok(sha2::Sha224::digest(data).to_vec()),
        DigestAlg::Sha256 => Ok(sha2::Sha256::digest(data).to_vec()),
        DigestAlg::Sha384 => Ok(sha2::Sha384::digest(data).to_vec()),
        DigestAlg::Sha512 => Ok(sha2::Sha512::digest(data).to_vec()),
        DigestAlg::Gost2015_256 => Ok(streebog::Streebog256::digest(data).to_vec()),
        DigestAlg::Gost2015_512 => Ok(streebog::Streebog512::digest(data).to_vec()),
        DigestAlg::Gost95 => Err(AppError::server(
            "GOST 34.311-95 requires merged ncanode-kalkan provider",
        )),
    }
}

pub fn compute_digest_by_oid_fallback(oid_or_name: &str, data: &[u8]) -> Result<Vec<u8>, AppError> {
    let alg = match oid_or_name {
        OID_MD5 | "MD5" => DigestAlg::Md5,
        OID_SHA1 | "SHA-1" | "SHA1" => DigestAlg::Sha1,
        OID_SHA224 | "SHA-224" | "SHA224" => DigestAlg::Sha224,
        OID_SHA256 | "SHA-256" | "SHA256" => DigestAlg::Sha256,
        OID_SHA384 | "SHA-384" | "SHA384" => DigestAlg::Sha384,
        OID_SHA512 | "SHA-512" | "SHA512" => DigestAlg::Sha512,
        OID_GOST3411_2015_256 | "GOST3411-2015-256" => DigestAlg::Gost2015_256,
        OID_GOST3411_2015_512 | "GOST3411-2015-512" => DigestAlg::Gost2015_512,
        "GOST34311" | "1.2.398.3.10.1.3.1" => DigestAlg::Gost95,
        other => {
            return Err(AppError::client(format!(
                "Unsupported digest OID or name: {other}"
            )));
        }
    };
    compute_digest_fallback(alg, data)
}

fn sign_rsa_fallback(key: &PrivateKeyMaterial, data: &[u8]) -> Result<Vec<u8>, AppError> {
    use rsa::pkcs1v15::Pkcs1v15Sign;

    // Parse PKCS#8 PrivateKeyInfo -> privateKey OCTET STRING -> PKCS#1 RSAPrivateKey
    let pkcs1_bytes = if !key.pkcs8_der.is_empty() {
        extract_pkcs8_private_key_octets(&key.pkcs8_der)?
    } else {
        key.key_bytes.as_slice()
    };
    let rsa_priv = parse_pkcs1_rsa_private_key(pkcs1_bytes)?;

    match key.sign_alg {
        SignAlg::RsaSha1 => {
            let hashed = sha1::Sha1::digest(data);
            rsa_priv
                .sign(Pkcs1v15Sign::new::<sha1::Sha1>(), &hashed)
                .map_err(|e| AppError::server(format!("RSA-SHA1 sign error: {e}")))
        }
        SignAlg::RsaSha256 => {
            let hashed = sha2::Sha256::digest(data);
            rsa_priv
                .sign(Pkcs1v15Sign::new::<sha2::Sha256>(), &hashed)
                .map_err(|e| AppError::server(format!("RSA-SHA256 sign error: {e}")))
        }
        SignAlg::RsaSha384 => {
            let hashed = sha2::Sha384::digest(data);
            rsa_priv
                .sign(Pkcs1v15Sign::new::<sha2::Sha384>(), &hashed)
                .map_err(|e| AppError::server(format!("RSA-SHA384 sign error: {e}")))
        }
        SignAlg::RsaSha512 => {
            let hashed = sha2::Sha512::digest(data);
            rsa_priv
                .sign(Pkcs1v15Sign::new::<sha2::Sha512>(), &hashed)
                .map_err(|e| AppError::server(format!("RSA-SHA512 sign error: {e}")))
        }
        _ => Err(AppError::server(format!(
            "Algorithm {:?} requires merged ncanode-kalkan provider",
            key.sign_alg
        ))),
    }
}

fn verify_rsa_fallback(
    spki_der: &[u8],
    sign_alg_oid: &str,
    data: &[u8],
    signature: &[u8],
) -> Result<bool, AppError> {
    use rsa::pkcs1v15::Pkcs1v15Sign;

    let rsa_pub = parse_spki_rsa_public_key(spki_der)?;

    let res = match sign_alg_oid {
        OID_RSA_SHA1 => {
            let hashed = sha1::Sha1::digest(data);
            rsa_pub.verify(Pkcs1v15Sign::new::<sha1::Sha1>(), &hashed, signature)
        }
        OID_RSA_SHA256 => {
            let hashed = sha2::Sha256::digest(data);
            rsa_pub.verify(Pkcs1v15Sign::new::<sha2::Sha256>(), &hashed, signature)
        }
        OID_RSA_SHA384 => {
            let hashed = sha2::Sha384::digest(data);
            rsa_pub.verify(Pkcs1v15Sign::new::<sha2::Sha384>(), &hashed, signature)
        }
        OID_RSA_SHA512 => {
            let hashed = sha2::Sha512::digest(data);
            rsa_pub.verify(Pkcs1v15Sign::new::<sha2::Sha512>(), &hashed, signature)
        }
        other => {
            return Err(AppError::server(format!(
                "Signature OID {other} requires merged ncanode-kalkan provider"
            )));
        }
    };
    Ok(res.is_ok())
}

// ============================================================================
// Pure-Rust ASN.1 DER Reader & Builders (IssuerSerialV2, X.509, TSTInfo, CRL/OCSP)
// ============================================================================

/// Encodes `xades:IssuerSerialV2` DER (`IssuerSerial ::= SEQUENCE { GeneralNames { [4] Name }, CertificateSerialNumber }`)
/// matching `XadesSignatureWrapper.issuerSerialV2()` 1-to-1.
pub fn encode_issuer_serial_v2(cert: &ParsedCert) -> Vec<u8> {
    // GeneralName ::= [4] EXPLICIT Name (tag 0xA4)
    let directory_name = encode_tlv(0xA4, &cert.issuer_dn_der);
    // GeneralNames ::= SEQUENCE OF GeneralName
    let general_names = encode_tlv(0x30, &directory_name);
    // serialNumber ::= INTEGER
    let serial_int = encode_der_integer_positive(&cert.serial_bytes);

    let mut body = Vec::with_capacity(general_names.len() + serial_int.len());
    body.extend_from_slice(&general_names);
    body.extend_from_slice(&serial_int);
    encode_tlv(0x30, &body)
}

/// Checks embedded XAdES CRL/OCSP revocation values + online status, matching `AdesVerificationService.checkRevocation`.
pub fn check_xades_revocation(
    signer: &ParsedCert,
    best_signature_time: DateTime<Utc>,
    embedded_crls_der: &[Vec<u8>],
    embedded_ocsps_der: &[Vec<u8>],
    online: &SignerCertValidation,
    check_ocsp: bool,
    check_crl: bool,
) -> RevocationOutcome {
    if !check_ocsp && !check_crl {
        return RevocationOutcome::Skipped;
    }

    let mut seen = Vec::new();
    let signer_serial_norm = strip_leading_zeroes(&signer.serial_bytes);

    for ocsp_der in embedded_ocsps_der {
        if let Some(outcome) =
            check_embedded_ocsp_der(ocsp_der, signer_serial_norm, best_signature_time)
        {
            seen.push(outcome);
        }
    }

    for crl_der in embedded_crls_der {
        if let Some(outcome) = check_embedded_crl_der(
            crl_der,
            &signer.issuer_dn_der,
            signer_serial_norm,
            best_signature_time,
        ) {
            seen.push(outcome);
        }
    }

    if check_ocsp {
        seen.extend(online.online_ocsp_outcomes.iter().copied());
    }
    if check_crl && let Some(o) = online.online_crl_outcome {
        seen.push(o);
    }

    // Strictest outcome wins (exact priority from `AdesVerificationService.checkRevocation`).
    for candidate in [
        RevocationOutcome::RevokedBeforeSigning,
        RevocationOutcome::RevokedAfterSigning,
        RevocationOutcome::Unknown,
        RevocationOutcome::Good,
    ] {
        if seen.contains(&candidate) {
            return candidate;
        }
    }
    RevocationOutcome::Missing
}

/// Exact port of `AdesVerificationService.grade(...)`.
#[allow(clippy::too_many_arguments)]
pub fn grade_ades_signature(
    signer_cert: Option<&ParsedCert>,
    cryptographically_valid: bool,
    signing_cert_hash_valid: bool,
    signature_timestamp_present: bool,
    signature_timestamp_valid: bool,
    issuer_present_and_valid: bool,
    best_signature_time: DateTime<Utc>,
    revocation: RevocationOutcome,
) -> AdesSignatureReport {
    let Some(cert) = signer_cert else {
        return AdesSignatureReport {
            status: AdesValidationStatus::INDETERMINATE,
            sub_indication: Some(AdesSubIndication::NO_SIGNING_CERTIFICATE_FOUND),
            message: "Signer certificate not found".to_string(),
        };
    };
    if !cryptographically_valid {
        return AdesSignatureReport {
            status: AdesValidationStatus::INVALID,
            sub_indication: Some(AdesSubIndication::SIG_CRYPTO_FAILURE),
            message: "Signature value does not verify".to_string(),
        };
    }
    if !signing_cert_hash_valid {
        return AdesSignatureReport {
            status: AdesValidationStatus::INVALID,
            sub_indication: Some(AdesSubIndication::CERT_HASH_MISMATCH),
            message: "SigningCertificateV2 digest does not match the signer certificate"
                .to_string(),
        };
    }
    if signature_timestamp_present && !signature_timestamp_valid {
        return AdesSignatureReport {
            status: AdesValidationStatus::INDETERMINATE,
            sub_indication: Some(AdesSubIndication::TIMESTAMP_INVALID),
            message: "Signature timestamp failed verification".to_string(),
        };
    }
    if !cert.is_date_valid(best_signature_time) {
        return AdesSignatureReport {
            status: AdesValidationStatus::INDETERMINATE,
            sub_indication: Some(AdesSubIndication::OUT_OF_BOUNDS_NO_POE),
            message: format!(
                "Signer certificate outside its validity period at {best_signature_time}"
            ),
        };
    }
    if !issuer_present_and_valid {
        return AdesSignatureReport {
            status: AdesValidationStatus::INDETERMINATE,
            sub_indication: Some(AdesSubIndication::CHAIN_INCOMPLETE),
            message: "No trusted issuer certificate for the signer".to_string(),
        };
    }

    match revocation {
        RevocationOutcome::RevokedBeforeSigning => AdesSignatureReport {
            status: AdesValidationStatus::INVALID,
            sub_indication: Some(AdesSubIndication::CERT_REVOKED),
            message: "Signer certificate was revoked before the proven signing time".to_string(),
        },
        RevocationOutcome::RevokedAfterSigning
        | RevocationOutcome::Good
        | RevocationOutcome::Skipped => AdesSignatureReport {
            status: AdesValidationStatus::VALID,
            sub_indication: None,
            message: "OK".to_string(),
        },
        RevocationOutcome::Missing => AdesSignatureReport {
            status: AdesValidationStatus::INDETERMINATE,
            sub_indication: Some(AdesSubIndication::REVOCATION_DATA_MISSING),
            message: format!("No revocation data covering {best_signature_time}"),
        },
        RevocationOutcome::Unknown => AdesSignatureReport {
            status: AdesValidationStatus::INDETERMINATE,
            sub_indication: Some(AdesSubIndication::REVOCATION_DATA_MISSING),
            message: "Revocation status unknown for the signer certificate".to_string(),
        },
    }
}

// --- Low-level DER helpers ---

#[derive(Clone, Copy)]
struct DerItem<'a> {
    tag: u8,
    full_tlv: &'a [u8],
    value: &'a [u8],
}

fn read_der_item<'a>(input: &'a [u8], pos: &mut usize) -> Result<DerItem<'a>, AppError> {
    if *pos >= input.len() {
        return Err(AppError::client("Unexpected EOF in ASN.1 DER"));
    }
    let start = *pos;
    let tag = input[*pos];
    *pos += 1;
    if *pos >= input.len() {
        return Err(AppError::client("Truncated ASN.1 DER length"));
    }
    let len_byte = input[*pos];
    *pos += 1;
    let len = if len_byte & 0x80 == 0 {
        len_byte as usize
    } else {
        let num_octets = (len_byte & 0x7F) as usize;
        if num_octets == 0 || num_octets > 4 || *pos + num_octets > input.len() {
            return Err(AppError::client("Invalid ASN.1 DER multi-byte length"));
        }
        let mut l = 0usize;
        for _ in 0..num_octets {
            l = (l << 8) | (input[*pos] as usize);
            *pos += 1;
        }
        l
    };
    if *pos + len > input.len() {
        return Err(AppError::client("ASN.1 DER value exceeds buffer"));
    }
    let value = &input[*pos..*pos + len];
    *pos += len;
    let full_tlv = &input[start..*pos];
    Ok(DerItem {
        tag,
        full_tlv,
        value,
    })
}

pub(crate) fn encode_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let len = content.len();
    let mut out = Vec::with_capacity(1 + 5 + len);
    out.push(tag);
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xFF {
        out.push(0x81);
        out.push(len as u8);
    } else if len <= 0xFFFF {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push((len & 0xFF) as u8);
    } else if len <= 0xFF_FFFF {
        out.push(0x83);
        out.push((len >> 16) as u8);
        out.push(((len >> 8) & 0xFF) as u8);
        out.push((len & 0xFF) as u8);
    } else {
        out.push(0x84);
        out.push((len >> 24) as u8);
        out.push(((len >> 16) & 0xFF) as u8);
        out.push(((len >> 8) & 0xFF) as u8);
        out.push((len & 0xFF) as u8);
    }
    out.extend_from_slice(content);
    out
}

fn encode_der_integer_positive(bytes: &[u8]) -> Vec<u8> {
    let stripped = strip_leading_zeroes(bytes);
    if stripped.is_empty() {
        return vec![0x02, 0x01, 0x00];
    }
    if stripped[0] & 0x80 != 0 {
        let mut padded = Vec::with_capacity(1 + stripped.len());
        padded.push(0x00);
        padded.extend_from_slice(stripped);
        encode_tlv(0x02, &padded)
    } else {
        encode_tlv(0x02, stripped)
    }
}

fn strip_leading_zeroes(bytes: &[u8]) -> &[u8] {
    let mut idx = 0;
    while idx < bytes.len() && bytes[idx] == 0 {
        idx += 1;
    }
    &bytes[idx..]
}

fn serial_bytes_to_java_hex(bytes: &[u8]) -> String {
    let stripped = strip_leading_zeroes(bytes);
    if stripped.is_empty() {
        return "0".to_string();
    }
    let full = hex::encode(stripped);
    let trimmed = full.trim_start_matches('0');
    if trimmed.is_empty() {
        "0".to_string()
    } else {
        trimmed.to_string()
    }
}

fn decode_oid(bytes: &[u8]) -> Result<String, AppError> {
    let oid = der::asn1::ObjectIdentifier::from_bytes(bytes)
        .map_err(|e| AppError::client(format!("Invalid OID DER: {e}")))?;
    Ok(oid.to_string())
}

fn parse_asn1_time(item: DerItem<'_>) -> Result<DateTime<Utc>, AppError> {
    let s = std::str::from_utf8(item.value)
        .map_err(|_| AppError::client("Invalid UTF-8 in ASN.1 time"))?;
    let s_no_z = s.strip_suffix('Z').unwrap_or(s);
    let (main_part, frac_nanos) = match s_no_z.split_once('.') {
        Some((m, frac)) => {
            let mut f = frac.to_string();
            f.truncate(9);
            while f.len() < 9 {
                f.push('0');
            }
            let nanos = f.parse::<u32>().unwrap_or(0);
            (m, nanos)
        }
        None => (s_no_z, 0),
    };

    if item.tag == 0x17 {
        // UTCTime: YYMMDDHHMMSS
        if main_part.len() < 12 {
            return Err(AppError::client("Invalid UTCTime length"));
        }
        let yy: i32 = main_part[0..2]
            .parse()
            .map_err(|_| AppError::client("Bad UTCTime year"))?;
        let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
        let month: u32 = main_part[2..4]
            .parse()
            .map_err(|_| AppError::client("Bad UTCTime month"))?;
        let day: u32 = main_part[4..6]
            .parse()
            .map_err(|_| AppError::client("Bad UTCTime day"))?;
        let hour: u32 = main_part[6..8]
            .parse()
            .map_err(|_| AppError::client("Bad UTCTime hour"))?;
        let min: u32 = main_part[8..10]
            .parse()
            .map_err(|_| AppError::client("Bad UTCTime minute"))?;
        let sec: u32 = main_part[10..12]
            .parse()
            .map_err(|_| AppError::client("Bad UTCTime second"))?;
        let date = NaiveDate::from_ymd_opt(year, month, day)
            .ok_or_else(|| AppError::client("Bad date"))?;
        let time = NaiveTime::from_hms_nano_opt(hour, min, sec, frac_nanos)
            .ok_or_else(|| AppError::client("Bad time"))?;
        Ok(NaiveDateTime::new(date, time).and_utc())
    } else if item.tag == 0x18 {
        // GeneralizedTime: YYYYMMDDHHMMSS
        if main_part.len() < 14 {
            return Err(AppError::client("Invalid GeneralizedTime length"));
        }
        let year: i32 = main_part[0..4]
            .parse()
            .map_err(|_| AppError::client("Bad GeneralizedTime year"))?;
        let month: u32 = main_part[4..6]
            .parse()
            .map_err(|_| AppError::client("Bad GeneralizedTime month"))?;
        let day: u32 = main_part[6..8]
            .parse()
            .map_err(|_| AppError::client("Bad GeneralizedTime day"))?;
        let hour: u32 = main_part[8..10]
            .parse()
            .map_err(|_| AppError::client("Bad GeneralizedTime hour"))?;
        let min: u32 = main_part[10..12]
            .parse()
            .map_err(|_| AppError::client("Bad GeneralizedTime minute"))?;
        let sec: u32 = main_part[12..14]
            .parse()
            .map_err(|_| AppError::client("Bad GeneralizedTime second"))?;
        let date = NaiveDate::from_ymd_opt(year, month, day)
            .ok_or_else(|| AppError::client("Bad date"))?;
        let time = NaiveTime::from_hms_nano_opt(hour, min, sec, frac_nanos)
            .ok_or_else(|| AppError::client("Bad time"))?;
        Ok(NaiveDateTime::new(date, time).and_utc())
    } else {
        Err(AppError::client(format!(
            "Unsupported ASN.1 Time tag: 0x{:02x}",
            item.tag
        )))
    }
}

pub fn parse_x509_der_fallback(der: &[u8]) -> Result<ParsedCert, AppError> {
    let mut pos = 0;
    let cert_seq = read_der_item(der, &mut pos)?;
    if cert_seq.tag != 0x30 {
        return Err(AppError::client(
            "Invalid X.509 certificate: expected SEQUENCE",
        ));
    }

    let mut cpos = 0;
    let tbs = read_der_item(cert_seq.value, &mut cpos)?;
    let sig_alg_seq = read_der_item(cert_seq.value, &mut cpos)?;
    let sig_bits = read_der_item(cert_seq.value, &mut cpos)?;

    let mut apos = 0;
    let sig_oid_item = read_der_item(sig_alg_seq.value, &mut apos)?;
    let sign_alg_oid = decode_oid(sig_oid_item.value)?;
    let sign_alg_name = sign_alg_name_from_oid(&sign_alg_oid);

    if sig_bits.tag != 0x03 || sig_bits.value.is_empty() {
        return Err(AppError::client("Invalid X.509 signatureValue BIT STRING"));
    }
    let signature_bytes = sig_bits.value[1..].to_vec();

    // Parse TBSCertificate
    let mut tpos = 0;
    let first = read_der_item(tbs.value, &mut tpos)?;
    let serial_item = if first.tag == 0xA0 {
        read_der_item(tbs.value, &mut tpos)?
    } else {
        first
    };
    let serial_bytes = strip_leading_zeroes(serial_item.value).to_vec();
    let serial_hex = serial_bytes_to_java_hex(serial_item.value);

    // tbs.signature AlgorithmIdentifier
    let _tbs_sig_alg = read_der_item(tbs.value, &mut tpos)?;

    // issuer Name
    let issuer_item = read_der_item(tbs.value, &mut tpos)?;
    let issuer_dn_der = issuer_item.full_tlv.to_vec();
    let issuer = parse_x500_name(issuer_item.value);

    // validity SEQUENCE { notBefore, notAfter }
    let validity_item = read_der_item(tbs.value, &mut tpos)?;
    let mut vpos = 0;
    let nb_item = read_der_item(validity_item.value, &mut vpos)?;
    let na_item = read_der_item(validity_item.value, &mut vpos)?;
    let not_before = parse_asn1_time(nb_item)?;
    let not_after = parse_asn1_time(na_item)?;

    // subject Name
    let subject_item = read_der_item(tbs.value, &mut tpos)?;
    let subject_dn_der = subject_item.full_tlv.to_vec();
    let subject = parse_x500_name(subject_item.value);

    // subjectPublicKeyInfo
    let spki_item = read_der_item(tbs.value, &mut tpos)?;
    let spki_der = spki_item.full_tlv.to_vec();

    let mut key_usage = CertificateKeyUsage::UNKNOWN;
    let mut key_users = Vec::new();
    let mut crl_urls = Vec::new();
    let mut subject_key_id = None;
    let mut authority_key_id = None;

    while tpos < tbs.value.len() {
        let ext_outer = read_der_item(tbs.value, &mut tpos)?;
        if ext_outer.tag == 0xA3 {
            let mut epos = 0;
            if let Ok(exts_seq) = read_der_item(ext_outer.value, &mut epos) {
                let mut lpos = 0;
                while lpos < exts_seq.value.len() {
                    let Ok(ext_seq) = read_der_item(exts_seq.value, &mut lpos) else {
                        break;
                    };
                    parse_x509_extension(
                        ext_seq.value,
                        &mut key_usage,
                        &mut key_users,
                        &mut crl_urls,
                        &mut subject_key_id,
                        &mut authority_key_id,
                    );
                }
            }
        }
    }

    Ok(ParsedCert {
        der: cert_seq.full_tlv.to_vec(),
        tbs_der: tbs.full_tlv.to_vec(),
        serial_bytes,
        serial_hex,
        sign_alg_oid,
        sign_alg_name,
        not_before,
        not_after,
        subject_dn_der,
        issuer_dn_der,
        subject,
        issuer,
        key_usage,
        key_users,
        spki_der,
        signature_bytes,
        crl_urls,
        subject_key_id,
        authority_key_id,
    })
}

fn parse_x509_extension(
    ext_bytes: &[u8],
    key_usage: &mut CertificateKeyUsage,
    key_users: &mut Vec<CertificateKeyUser>,
    _crl_urls: &mut Vec<String>,
    subject_key_id: &mut Option<Vec<u8>>,
    authority_key_id: &mut Option<Vec<u8>>,
) {
    let mut pos = 0;
    let Ok(oid_item) = read_der_item(ext_bytes, &mut pos) else {
        return;
    };
    let Ok(oid) = decode_oid(oid_item.value) else {
        return;
    };
    let Ok(mut next_item) = read_der_item(ext_bytes, &mut pos) else {
        return;
    };
    if next_item.tag == 0x01 {
        // critical BOOLEAN
        let Ok(val_item) = read_der_item(ext_bytes, &mut pos) else {
            return;
        };
        next_item = val_item;
    }
    if next_item.tag != 0x04 {
        return;
    }
    let ext_val = next_item.value;
    match oid.as_str() {
        "2.5.29.15" => {
            // KeyUsage BIT STRING: bit 0 = digitalSignature (0x80), bit 1 = nonRepudiation (0x40)
            let mut kpos = 0;
            if let Ok(bs) = read_der_item(ext_val, &mut kpos)
                && bs.tag == 0x03
                && bs.value.len() >= 2
            {
                let b0 = bs.value[1];
                let digital_sig = (b0 & 0x80) != 0;
                let non_repud = (b0 & 0x40) != 0;
                if digital_sig && non_repud {
                    *key_usage = CertificateKeyUsage::SIGN;
                } else if digital_sig {
                    *key_usage = CertificateKeyUsage::AUTH;
                }
            }
        }
        "2.5.29.37" => {
            // ExtKeyUsageSyntax ::= SEQUENCE OF KeyPurposeId
            let mut kpos = 0;
            if let Ok(seq) = read_der_item(ext_val, &mut kpos)
                && seq.tag == 0x30
            {
                let mut sp = 0;
                while sp < seq.value.len() {
                    if let Ok(oi) = read_der_item(seq.value, &mut sp)
                        && let Ok(eku_oid) = decode_oid(oi.value)
                        && let Some(ku) = CertificateKeyUser::from_oid(&eku_oid)
                        && !key_users.contains(&ku)
                    {
                        key_users.push(ku);
                    }
                }
            }
        }
        "2.5.29.14" => {
            let mut kpos = 0;
            if let Ok(os) = read_der_item(ext_val, &mut kpos)
                && os.tag == 0x04
            {
                *subject_key_id = Some(os.value.to_vec());
            }
        }
        "2.5.29.35" => {
            let mut kpos = 0;
            if let Ok(seq) = read_der_item(ext_val, &mut kpos)
                && seq.tag == 0x30
            {
                let mut sp = 0;
                while sp < seq.value.len() {
                    if let Ok(it) = read_der_item(seq.value, &mut sp)
                        && it.tag == 0x80
                    {
                        *authority_key_id = Some(it.value.to_vec());
                    }
                }
            }
        }
        _ => {}
    }
}

fn parse_x500_name(rdn_seq_value: &[u8]) -> CertificateSubject {
    let mut subj = CertificateSubject::default();
    let mut parts = Vec::new();
    let mut pos = 0;
    while pos < rdn_seq_value.len() {
        let Ok(rdn_set) = read_der_item(rdn_seq_value, &mut pos) else {
            break;
        };
        let mut spos = 0;
        while spos < rdn_set.value.len() {
            let Ok(atav) = read_der_item(rdn_set.value, &mut spos) else {
                break;
            };
            let mut apos = 0;
            let Ok(oid_it) = read_der_item(atav.value, &mut apos) else {
                continue;
            };
            let Ok(val_it) = read_der_item(atav.value, &mut apos) else {
                continue;
            };
            let Ok(oid) = decode_oid(oid_it.value) else {
                continue;
            };
            let val_str = decode_asn1_string(val_it);
            match oid.as_str() {
                "2.5.4.3" => {
                    subj.common_name = Some(val_str.clone());
                    parts.push(format!("CN={val_str}"));
                }
                "2.5.4.4" => {
                    subj.sur_name = Some(val_str.clone());
                    parts.push(format!("SURNAME={val_str}"));
                }
                "2.5.4.5" => {
                    if let Some(bin) = val_str.strip_prefix("BIN") {
                        subj.bin = Some(bin.to_string());
                    } else {
                        subj.iin =
                            Some(val_str.strip_prefix("IIN").unwrap_or(&val_str).to_string());
                    }
                    parts.push(format!("SERIALNUMBER={val_str}"));
                }
                "2.5.4.6" => {
                    subj.country = Some(val_str.clone());
                    parts.push(format!("C={val_str}"));
                }
                "2.5.4.7" => {
                    subj.locality = Some(val_str.clone());
                    parts.push(format!("L={val_str}"));
                }
                "2.5.4.8" => {
                    subj.state = Some(val_str.clone());
                    parts.push(format!("ST={val_str}"));
                }
                "2.5.4.10" => {
                    subj.organization = Some(val_str.clone());
                    parts.push(format!("O={val_str}"));
                }
                "2.5.4.11" => {
                    subj.bin = Some(val_str.strip_prefix("BIN").unwrap_or(&val_str).to_string());
                    parts.push(format!("OU={val_str}"));
                }
                "2.5.4.42" => {
                    subj.last_name = Some(val_str.clone());
                    parts.push(format!("G={val_str}"));
                }
                "1.2.840.113549.1.9.1" => {
                    subj.email = Some(val_str.clone());
                    parts.push(format!("EMAILADDRESS={val_str}"));
                }
                _ => {}
            }
        }
    }
    parts.reverse();
    subj.dn = Some(parts.join(", "));
    subj
}

fn decode_asn1_string(item: DerItem<'_>) -> String {
    if item.tag == 0x1E {
        // BMPString (UTF-16BE)
        let units: Vec<u16> = item
            .value
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_be_bytes(*c))
            .collect();
        String::from_utf16_lossy(&units)
    } else {
        String::from_utf8_lossy(item.value).to_string()
    }
}

fn sign_alg_name_from_oid(oid: &str) -> String {
    match oid {
        OID_RSA_SHA1 => "SHA1withRSA".to_string(),
        OID_RSA_SHA256 => "SHA256withRSA".to_string(),
        OID_RSA_SHA384 => "SHA384withRSA".to_string(),
        OID_RSA_SHA512 => "SHA512withRSA".to_string(),
        "1.2.398.3.10.1.1.1.2" => "ECGOST34310".to_string(),
        "1.2.398.3.10.1.1.2.3.1" => "ECGOST3410-2015-256".to_string(),
        "1.2.398.3.10.1.1.2.3.2" => "ECGOST3410-2015-512".to_string(),
        other => other.to_string(),
    }
}

fn extract_pkcs8_private_key_octets(pkcs8_der: &[u8]) -> Result<&[u8], AppError> {
    let mut pos = 0;
    let seq = read_der_item(pkcs8_der, &mut pos)?;
    if seq.tag != 0x30 {
        return Err(AppError::key("Invalid PKCS#8 PrivateKeyInfo"));
    }
    let mut spos = 0;
    let _version = read_der_item(seq.value, &mut spos)?;
    let _alg = read_der_item(seq.value, &mut spos)?;
    let octets = read_der_item(seq.value, &mut spos)?;
    if octets.tag != 0x04 {
        return Err(AppError::key("Invalid PKCS#8 privateKey OCTET STRING"));
    }
    Ok(octets.value)
}

fn parse_pkcs1_rsa_private_key(der_bytes: &[u8]) -> Result<rsa::RsaPrivateKey, AppError> {
    use rsa::BigUint;
    let mut pos = 0;
    let seq = read_der_item(der_bytes, &mut pos)?;
    if seq.tag != 0x30 {
        return Err(AppError::key("Invalid PKCS#1 RSAPrivateKey"));
    }
    let mut spos = 0;
    let _ver = read_der_item(seq.value, &mut spos)?;
    let n = BigUint::from_bytes_be(read_der_item(seq.value, &mut spos)?.value);
    let e = BigUint::from_bytes_be(read_der_item(seq.value, &mut spos)?.value);
    let d = BigUint::from_bytes_be(read_der_item(seq.value, &mut spos)?.value);
    let p = BigUint::from_bytes_be(read_der_item(seq.value, &mut spos)?.value);
    let q = BigUint::from_bytes_be(read_der_item(seq.value, &mut spos)?.value);
    rsa::RsaPrivateKey::from_components(n, e, d, vec![p, q])
        .map_err(|e| AppError::key(format!("Invalid RSA key components: {e}")))
}

fn parse_spki_rsa_public_key(spki_der: &[u8]) -> Result<rsa::RsaPublicKey, AppError> {
    use rsa::BigUint;
    let mut pos = 0;
    let seq = read_der_item(spki_der, &mut pos)?;
    if seq.tag != 0x30 {
        return Err(AppError::client("Invalid SubjectPublicKeyInfo"));
    }
    let mut spos = 0;
    let _alg = read_der_item(seq.value, &mut spos)?;
    let bit_str = read_der_item(seq.value, &mut spos)?;
    if bit_str.tag != 0x03 || bit_str.value.is_empty() {
        return Err(AppError::client("Invalid SPKI BIT STRING"));
    }
    let pkcs1 = &bit_str.value[1..];
    let mut kpos = 0;
    let kseq = read_der_item(pkcs1, &mut kpos)?;
    let mut mpos = 0;
    let n = BigUint::from_bytes_be(read_der_item(kseq.value, &mut mpos)?.value);
    let e = BigUint::from_bytes_be(read_der_item(kseq.value, &mut mpos)?.value);
    rsa::RsaPublicKey::new(n, e)
        .map_err(|err| AppError::client(format!("Invalid RSA public key: {err}")))
}

/// Parses an RFC 3161 CMS `TimeStampToken` (`ContentInfo -> SignedData -> TSTInfo` + embedded TSA certs).
pub fn parse_tsp_token_fallback(
    token_der: &[u8],
    backend: &dyn XmlBackend,
) -> Result<ParsedTspToken, AppError> {
    let mut pos = 0;
    let content_info = read_der_item(token_der, &mut pos)?;
    if content_info.tag != 0x30 {
        return Err(AppError::client("Invalid TimeStampToken ContentInfo"));
    }
    let mut cpos = 0;
    let ct_oid_item = read_der_item(content_info.value, &mut cpos)?;
    let ct_oid = decode_oid(ct_oid_item.value)?;
    if ct_oid != "1.2.840.113549.1.7.2" {
        return Err(AppError::client(format!(
            "Unexpected TimeStampToken contentType OID: {ct_oid}"
        )));
    }
    let signed_data_exp = read_der_item(content_info.value, &mut cpos)?;
    let mut epos = 0;
    let signed_data = read_der_item(signed_data_exp.value, &mut epos)?;

    // SignedData ::= SEQUENCE { version, digestAlgorithms, encapContentInfo, certificates [0] OPTIONAL, crls [1] OPTIONAL, signerInfos }
    let mut spos = 0;
    let _version = read_der_item(signed_data.value, &mut spos)?;
    let _digest_algs = read_der_item(signed_data.value, &mut spos)?;
    let encap = read_der_item(signed_data.value, &mut spos)?;

    let mut tsa_certs = Vec::new();
    while spos < signed_data.value.len() {
        let item = read_der_item(signed_data.value, &mut spos)?;
        if item.tag == 0xA0 {
            let mut cert_pos = 0;
            while cert_pos < item.value.len() {
                if let Ok(cert_item) = read_der_item(item.value, &mut cert_pos)
                    && cert_item.tag == 0x30
                    && let Ok(parsed_cert) = backend.parse_x509_der(cert_item.full_tlv)
                {
                    tsa_certs.push(parsed_cert);
                }
            }
        }
    }

    // encapContentInfo ::= SEQUENCE { eContentType OID, eContent [0] EXPLICIT OCTET STRING }
    let mut e_pos = 0;
    let _ect_oid = read_der_item(encap.value, &mut e_pos)?;
    let econtent_exp = read_der_item(encap.value, &mut e_pos)?;
    let mut o_pos = 0;
    let econtent_octets = read_der_item(econtent_exp.value, &mut o_pos)?;
    if econtent_octets.tag != 0x04 {
        return Err(AppError::client("Expected OCTET STRING for TSTInfo"));
    }

    // TSTInfo ::= SEQUENCE { version, policy, messageImprint, serialNumber, genTime, ... }
    let mut tpos = 0;
    let tst_seq = read_der_item(econtent_octets.value, &mut tpos)?;
    let mut ipos = 0;
    let _tst_ver = read_der_item(tst_seq.value, &mut ipos)?;
    let policy_item = read_der_item(tst_seq.value, &mut ipos)?;
    let policy = decode_oid(policy_item.value)?;

    let imprint_seq = read_der_item(tst_seq.value, &mut ipos)?;
    let mut mpos = 0;
    let hash_alg_seq = read_der_item(imprint_seq.value, &mut mpos)?;
    let mut hapos = 0;
    let hash_oid_item = read_der_item(hash_alg_seq.value, &mut hapos)?;
    let imprint_alg_oid = decode_oid(hash_oid_item.value)?;
    let hashed_msg_item = read_der_item(imprint_seq.value, &mut mpos)?;
    let imprint_digest = hashed_msg_item.value.to_vec();

    let serial_item = read_der_item(tst_seq.value, &mut ipos)?;
    let serial_hex = hex::encode(serial_item.value);

    let gen_time_item = read_der_item(tst_seq.value, &mut ipos)?;
    let gen_time = parse_asn1_time(gen_time_item)?;

    let mut tsa_name = None;
    while ipos < tst_seq.value.len() {
        let opt = read_der_item(tst_seq.value, &mut ipos)?;
        if opt.tag == 0xA0 {
            // tsa [0] GeneralName -> directoryName [4] Name
            let mut gpos = 0;
            if let Ok(gn) = read_der_item(opt.value, &mut gpos)
                && gn.tag == 0xA4
            {
                let mut npos = 0;
                if let Ok(name_seq) = read_der_item(gn.value, &mut npos) {
                    tsa_name = parse_x500_name(name_seq.value).dn;
                }
            }
        }
    }

    Ok(ParsedTspToken {
        der: token_der.to_vec(),
        info: TspInfo {
            serial_number: serial_hex,
            gen_time,
            policy,
            tsa: tsa_name,
            tsp_hash_algorithm: get_hashing_algorithm_by_oid(&imprint_alg_oid).map(str::to_string),
            hash: hex::encode(&imprint_digest),
        },
        imprint_alg_oid,
        imprint_digest,
        tsa_certs,
    })
}

fn check_embedded_crl_der(
    crl_der: &[u8],
    signer_issuer_dn_der: &[u8],
    signer_serial_norm: &[u8],
    best_signature_time: DateTime<Utc>,
) -> Option<RevocationOutcome> {
    let mut pos = 0;
    let crl_seq = read_der_item(crl_der, &mut pos).ok()?;
    if crl_seq.tag != 0x30 {
        return None;
    }
    let mut cpos = 0;
    let tbs = read_der_item(crl_seq.value, &mut cpos).ok()?;
    let mut tpos = 0;
    let first = read_der_item(tbs.value, &mut tpos).ok()?;
    let _sig_alg = if first.tag == 0x02 {
        read_der_item(tbs.value, &mut tpos).ok()?
    } else {
        first
    };
    let issuer_item = read_der_item(tbs.value, &mut tpos).ok()?;
    if issuer_item.full_tlv != signer_issuer_dn_der {
        return None;
    }
    let _this_update = read_der_item(tbs.value, &mut tpos).ok()?;
    if tpos >= tbs.value.len() {
        return Some(RevocationOutcome::Good);
    }
    let mut next = read_der_item(tbs.value, &mut tpos).ok()?;
    if next.tag == 0x17 || next.tag == 0x18 {
        // nextUpdate
        if tpos >= tbs.value.len() {
            return Some(RevocationOutcome::Good);
        }
        next = read_der_item(tbs.value, &mut tpos).ok()?;
    }
    if next.tag == 0x30 {
        // revokedCertificates SEQUENCE OF SEQUENCE { userCertificate INTEGER, revocationDate Time, ... }
        let mut rpos = 0;
        while rpos < next.value.len() {
            let entry = read_der_item(next.value, &mut rpos).ok()?;
            let mut epos = 0;
            let serial_it = read_der_item(entry.value, &mut epos).ok()?;
            let rev_time_it = read_der_item(entry.value, &mut epos).ok()?;
            if strip_leading_zeroes(serial_it.value) == signer_serial_norm {
                let rev_dt = parse_asn1_time(rev_time_it).ok()?;
                return Some(if rev_dt > best_signature_time {
                    RevocationOutcome::RevokedAfterSigning
                } else {
                    RevocationOutcome::RevokedBeforeSigning
                });
            }
        }
    }
    Some(RevocationOutcome::Good)
}

fn check_embedded_ocsp_der(
    ocsp_der: &[u8],
    signer_serial_norm: &[u8],
    best_signature_time: DateTime<Utc>,
) -> Option<RevocationOutcome> {
    let mut pos = 0;
    let outer = read_der_item(ocsp_der, &mut pos).ok()?;
    if outer.tag != 0x30 {
        return None;
    }

    // Distinguish full OCSPResponse (starts with ENUMERATED 0x0A) vs bare BasicOCSPResponse (starts with SEQUENCE 0x30).
    let mut opos = 0;
    let first = read_der_item(outer.value, &mut opos).ok()?;
    let basic_bytes = if first.tag == 0x0A {
        if first.value != [0x00] {
            return None; // non-successful OCSPResponseStatus
        }
        let resp_bytes_exp = read_der_item(outer.value, &mut opos).ok()?;
        let mut rb_pos = 0;
        let resp_bytes_seq = read_der_item(resp_bytes_exp.value, &mut rb_pos).ok()?;
        let mut s_pos = 0;
        let _resp_type = read_der_item(resp_bytes_seq.value, &mut s_pos).ok()?;
        let resp_octets = read_der_item(resp_bytes_seq.value, &mut s_pos).ok()?;
        let mut b_pos = 0;
        read_der_item(resp_octets.value, &mut b_pos).ok()?.value
    } else {
        outer.value
    };

    // BasicOCSPResponse ::= SEQUENCE { tbsResponseData SEQUENCE { [0] version OPTIONAL, responderID, producedAt, responses SEQUENCE OF SingleResponse } }
    let mut bpos = 0;
    let tbs = read_der_item(basic_bytes, &mut bpos).ok()?;
    let mut tpos = 0;
    let mut cur = read_der_item(tbs.value, &mut tpos).ok()?;
    if cur.tag == 0xA0 {
        cur = read_der_item(tbs.value, &mut tpos).ok()?; // responderID
    }
    let _responder_id = cur;
    let _produced_at = read_der_item(tbs.value, &mut tpos).ok()?;
    let responses = read_der_item(tbs.value, &mut tpos).ok()?;
    if responses.tag != 0x30 {
        return None;
    }

    let mut rpos = 0;
    while rpos < responses.value.len() {
        let single = read_der_item(responses.value, &mut rpos).ok()?;
        let mut sp = 0;
        let cert_id = read_der_item(single.value, &mut sp).ok()?;
        let cert_status = read_der_item(single.value, &mut sp).ok()?;

        // CertID ::= SEQUENCE { hashAlgorithm, issuerNameHash, issuerKeyHash, serialNumber }
        let mut cp = 0;
        let _ha = read_der_item(cert_id.value, &mut cp).ok()?;
        let _inh = read_der_item(cert_id.value, &mut cp).ok()?;
        let _ikh = read_der_item(cert_id.value, &mut cp).ok()?;
        let sn = read_der_item(cert_id.value, &mut cp).ok()?;

        if strip_leading_zeroes(sn.value) != signer_serial_norm {
            continue;
        }
        return match cert_status.tag {
            0x80 => Some(RevocationOutcome::Good), // good [0] IMPLICIT NULL
            0xA1 => {
                // revoked [1] IMPLICIT RevokedInfo { revocationTime GeneralizedTime, ... }
                let mut vp = 0;
                let rev_time_raw = read_der_item(cert_status.value, &mut vp).ok()?;
                let rev_dt = parse_asn1_time(rev_time_raw).ok()?;
                Some(if rev_dt > best_signature_time {
                    RevocationOutcome::RevokedAfterSigning
                } else {
                    RevocationOutcome::RevokedBeforeSigning
                })
            }
            _ => Some(RevocationOutcome::Unknown),
        };
    }

    None
}
