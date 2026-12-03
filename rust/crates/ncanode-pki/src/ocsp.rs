//! RFC 6960 OCSP DER request builder, bare/full response parser, and HTTP client (`OcspService.java` counterpart).

use std::collections::BTreeMap;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use ncanode_kalkan::ParsedCert;
use ncanode_types::{AppError, CertificateRevocation, CertificateRevocationStatus};
use rand::RngCore as _;
use serde::{Deserialize, Serialize};
use sha1::{Digest as _, Sha1};
use sha2::Sha256;

use crate::asn1::{
    DerCursor, TAG_BIT_STRING, TAG_BOOLEAN, TAG_ENUMERATED, TAG_GENERALIZED_TIME, TAG_INTEGER,
    TAG_OCTET_STRING, TAG_OID, TAG_SEQUENCE, decode_oid, encode_alg_id_with_null, encode_der_uint,
    encode_octet_string, encode_oid_tlv, encode_sequence, encode_tlv,
    extract_spki_public_key_bit_bytes, normalize_serial_bytes, parse_asn1_time, read_single_tlv,
};
use crate::crl::CrlReason;
use crate::http::{MAX_HTTP_RESPONSE_BYTES, PkiHttpClient, url_map};

pub const OID_ID_PKIX_OCSP_BASIC: &str = "1.3.6.1.5.5.7.48.1.1";
pub const OID_ID_PKIX_OCSP_NONCE: &str = "1.3.6.1.5.5.7.48.1.2";
pub const OID_SHA1: &str = "1.3.14.3.2.26";
pub const OID_SHA256: &str = "2.16.840.1.101.3.4.2.1";

/// Hash algorithm used to build RFC 6960 `CertID` (`issuerNameHash` & `issuerKeyHash`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OcspHashAlg {
    Sha1,
    Sha256,
}

impl OcspHashAlg {
    pub fn oid(self) -> &'static str {
        match self {
            Self::Sha1 => OID_SHA1,
            Self::Sha256 => OID_SHA256,
        }
    }

    pub fn digest(self, bytes: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha1 => Sha1::digest(bytes).to_vec(),
            Self::Sha256 => Sha256::digest(bytes).to_vec(),
        }
    }
}

/// Parsed RFC 6960 `CertID`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OcspCertId {
    pub hash_alg_oid: String,
    pub issuer_name_hash: Vec<u8>,
    pub issuer_key_hash: Vec<u8>,
    /// Normalized (leading-zero-stripped) serial bytes (`0` -> `[]`).
    pub serial_bytes: Vec<u8>,
}

impl OcspCertId {
    pub fn matches_serial(&self, serial_bytes: &[u8]) -> bool {
        normalize_serial_bytes(&self.serial_bytes) == normalize_serial_bytes(serial_bytes)
    }
}

/// Per-certificate status inside an OCSP `SingleResponse`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OcspCertStatus {
    Good,
    Revoked {
        revocation_time: DateTime<Utc>,
        reason_code: i32,
        reason: Option<CrlReason>,
    },
    Unknown,
}

/// Parsed RFC 6960 `SingleResponse`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OcspSingleResponse {
    pub cert_id: OcspCertId,
    pub cert_status: OcspCertStatus,
    pub this_update: DateTime<Utc>,
    pub next_update: Option<DateTime<Utc>>,
}

/// Parsed RFC 6960 `BasicOCSPResponse`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedBasicOcspResponse {
    pub produced_at: DateTime<Utc>,
    pub responses: Vec<OcspSingleResponse>,
    pub nonce: Option<Vec<u8>>,
    pub certs_der: Vec<Vec<u8>>,
    pub tbs_response_der: Vec<u8>,
    pub signature_alg_oid: String,
    pub signature_bytes: Vec<u8>,
}

/// Parsed RFC 6960 `OCSPResponse` (or bare `BasicOCSPResponse` normalized with `response_status = 0`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedOcspResponse {
    pub response_status: u8,
    pub basic: Option<ParsedBasicOcspResponse>,
}

/// Result enum matching `kz.ncanode.dto.ocsp.OcspResult` (preserving exact spelling `UNKOWN`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum OcspResult {
    UNKOWN,
    ACTIVE,
    REVOKED,
}

impl OcspResult {
    pub const UNKNOWN: Self = Self::UNKOWN;
}

/// OCSP verification status matching `kz.ncanode.dto.ocsp.OcspStatus`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OcspStatus {
    pub result: OcspResult,
    pub revocation_time: Option<DateTime<Utc>>,
    pub revocation_reason: i32,
    pub message: Option<String>,
    pub url: Option<String>,
}

impl OcspStatus {
    pub fn is_active(&self) -> bool {
        self.result == OcspResult::ACTIVE
    }

    pub fn unknown_missing_issuer() -> Self {
        Self {
            result: OcspResult::UNKOWN,
            revocation_time: None,
            revocation_reason: 0,
            message: Some(
                "Cannot find root certificate in NCANode. Try add it using NCANODE_CA_URL variable."
                    .to_owned(),
            ),
            url: None,
        }
    }

    pub fn to_certificate_revocation_status(&self) -> CertificateRevocationStatus {
        CertificateRevocationStatus {
            revoked: self.result == OcspResult::REVOKED,
            by: CertificateRevocation::OCSP,
            revocation_time: self.revocation_time,
            reason: self.message.clone().unwrap_or_default(),
        }
    }
}

/// Builds DER `CertID` for `(serial_bytes, issuer)` using `hash_alg`.
pub fn build_ocsp_cert_id_der(
    serial_bytes: &[u8],
    issuer: &ParsedCert,
    hash_alg: OcspHashAlg,
) -> Result<Vec<u8>, AppError> {
    let alg_der = encode_alg_id_with_null(hash_alg.oid())?;
    let name_hash = hash_alg.digest(&issuer.subject_dn_der);
    let pubkey_bits = extract_spki_public_key_bit_bytes(&issuer.spki_der)?;
    let key_hash = hash_alg.digest(pubkey_bits);

    let name_hash_der = encode_octet_string(&name_hash);
    let key_hash_der = encode_octet_string(&key_hash);
    let serial_der = encode_der_uint(serial_bytes);

    Ok(encode_sequence(&[
        &alg_der,
        &name_hash_der,
        &key_hash_der,
        &serial_der,
    ]))
}

/// Builds a DER RFC 6960 `OCSPRequest` with SHA-1 `CertID` and optional `id-pkix-ocsp-nonce` extension.
pub fn build_ocsp_request(
    serial_bytes: &[u8],
    issuer: &ParsedCert,
    nonce: Option<&[u8]>,
) -> Result<Vec<u8>, AppError> {
    build_ocsp_request_with_alg(serial_bytes, issuer, nonce, OcspHashAlg::Sha1)
}

/// Builds a DER RFC 6960 `OCSPRequest` with configurable `OcspHashAlg` (`Sha1` or `Sha256`).
pub fn build_ocsp_request_with_alg(
    serial_bytes: &[u8],
    issuer: &ParsedCert,
    nonce: Option<&[u8]>,
    hash_alg: OcspHashAlg,
) -> Result<Vec<u8>, AppError> {
    let cert_id_der = build_ocsp_cert_id_der(serial_bytes, issuer, hash_alg)?;
    // Request ::= SEQUENCE { reqCert CertID }
    let single_req_der = encode_sequence(&[&cert_id_der]);
    // requestList ::= SEQUENCE OF Request
    let req_list_der = encode_sequence(&[&single_req_der]);

    let tbs_request_der = if let Some(nonce_bytes) = nonce {
        // Extension ::= SEQUENCE { extnID OID, extnValue OCTET STRING(OCTET STRING(nonce)) }
        let nonce_oid_der = encode_oid_tlv(OID_ID_PKIX_OCSP_NONCE)?;
        let inner_oct = encode_octet_string(nonce_bytes);
        let outer_oct = encode_octet_string(&inner_oct);
        let ext_der = encode_sequence(&[&nonce_oid_der, &outer_oct]);
        let exts_seq = encode_sequence(&[&ext_der]);
        // requestExtensions [2] EXPLICIT Extensions
        let req_exts_tagged = encode_tlv(0xA2, &exts_seq);
        encode_sequence(&[&req_list_der, &req_exts_tagged])
    } else {
        encode_sequence(&[&req_list_der])
    };

    // OCSPRequest ::= SEQUENCE { tbsRequest TBSRequest }
    Ok(encode_sequence(&[&tbs_request_der]))
}

/// Generates an 8-byte random OCSP nonce matching `OcspService.generateOcspNonce`.
pub fn generate_ocsp_nonce() -> [u8; 8] {
    let mut nonce = [0u8; 8];
    rand::thread_rng().fill_bytes(&mut nonce);
    nonce
}

/// Ensures `der` is wrapped as a full DER `OCSPResponse` (`ENUMERATED(0)` + `ResponseBytes`),
/// wrapping a bare `BasicOCSPResponse` if necessary (useful for CAdES/XAdES/PAdES LT embedding).
pub fn ensure_full_ocsp_response_der(der: &[u8]) -> Result<Vec<u8>, AppError> {
    let root = read_single_tlv(der, false)?;
    if root.tag != TAG_SEQUENCE {
        return Err(AppError::client("OCSP response is not a DER SEQUENCE"));
    }
    let mut cur = DerCursor::new(root.value);
    let first = cur.next_tlv()?;
    if first.tag == TAG_ENUMERATED {
        return Ok(root.full.to_vec());
    }
    if first.tag == TAG_SEQUENCE {
        // Bare BasicOCSPResponse -> wrap into full OCSPResponse
        let status_der = encode_tlv(TAG_ENUMERATED, &[0x00]);
        let oid_der = encode_oid_tlv(OID_ID_PKIX_OCSP_BASIC)?;
        let basic_oct = encode_octet_string(root.full);
        let resp_bytes_seq = encode_sequence(&[&oid_der, &basic_oct]);
        let resp_bytes_tagged = encode_tlv(0xA0, &resp_bytes_seq);
        return Ok(encode_sequence(&[&status_der, &resp_bytes_tagged]));
    }
    Err(AppError::client(
        "Unrecognized DER structure for OCSP response",
    ))
}

/// Parses either a full DER `OCSPResponse` OR a bare DER `BasicOCSPResponse`.
pub fn parse_ocsp_response(der: &[u8]) -> Result<ParsedOcspResponse, AppError> {
    let root = read_single_tlv(der, false)?;
    if root.tag != TAG_SEQUENCE {
        return Err(AppError::client("OCSP response must be a SEQUENCE"));
    }

    let mut top_cur = DerCursor::new(root.value);
    let first = top_cur.next_tlv()?;

    if first.tag == TAG_SEQUENCE {
        // Bare BasicOCSPResponse
        let basic = parse_basic_ocsp_sequence(root.value)?;
        return Ok(ParsedOcspResponse {
            response_status: 0,
            basic: Some(basic),
        });
    }

    if first.tag != TAG_ENUMERATED || first.value.is_empty() {
        return Err(AppError::client(
            "OCSPResponse first element must be responseStatus ENUMERATED",
        ));
    }

    let response_status = first.value[0];
    if response_status != 0 || top_cur.is_empty() {
        return Ok(ParsedOcspResponse {
            response_status,
            basic: None,
        });
    }

    // responseBytes [0] EXPLICIT ResponseBytes
    let resp_bytes_tagged = top_cur.next_expected(0xA0)?;
    let resp_bytes_seq = read_single_tlv(resp_bytes_tagged.value, false)?;
    if resp_bytes_seq.tag != TAG_SEQUENCE {
        return Err(AppError::client("OCSP ResponseBytes must be a SEQUENCE"));
    }
    let mut rb_cur = DerCursor::new(resp_bytes_seq.value);
    let resp_type_oid = decode_oid(rb_cur.next_expected(TAG_OID)?.value)?;
    if resp_type_oid != OID_ID_PKIX_OCSP_BASIC {
        return Err(AppError::client(format!(
            "Unsupported OCSP responseType OID '{resp_type_oid}'"
        )));
    }
    let resp_oct = rb_cur.next_expected(TAG_OCTET_STRING)?;
    let basic_seq = read_single_tlv(resp_oct.value, false)?;
    if basic_seq.tag != TAG_SEQUENCE {
        return Err(AppError::client("BasicOCSPResponse must be a SEQUENCE"));
    }
    let basic = parse_basic_ocsp_sequence(basic_seq.value)?;

    Ok(ParsedOcspResponse {
        response_status,
        basic: Some(basic),
    })
}

fn parse_basic_ocsp_sequence(seq_body: &[u8]) -> Result<ParsedBasicOcspResponse, AppError> {
    let mut cur = DerCursor::new(seq_body);
    let tbs_tlv = cur.next_expected(TAG_SEQUENCE)?;
    let sig_alg_tlv = cur.next_expected(TAG_SEQUENCE)?;
    let sig_bits = cur.next_expected(TAG_BIT_STRING)?;
    if sig_bits.value.is_empty() {
        return Err(AppError::client(
            "Empty signature BIT STRING in BasicOCSPResponse",
        ));
    }

    let mut alg_cur = DerCursor::new(sig_alg_tlv.value);
    let signature_alg_oid = decode_oid(alg_cur.next_expected(TAG_OID)?.value)?;
    let signature_bytes = sig_bits.value[1..].to_vec();

    let mut certs_der = Vec::new();
    if cur.peek_tag() == Some(0xA0) {
        let certs_tagged = cur.next_tlv()?;
        let certs_seq = read_single_tlv(certs_tagged.value, false)?;
        if certs_seq.tag == TAG_SEQUENCE {
            let mut c_cur = DerCursor::new(certs_seq.value);
            while !c_cur.is_empty() {
                let c_tlv = c_cur.next_expected(TAG_SEQUENCE)?;
                certs_der.push(c_tlv.full.to_vec());
            }
        }
    }

    // Parse ResponseData (tbsResponseData)
    let mut tbs_cur = DerCursor::new(tbs_tlv.value);
    // Optional version [0] EXPLICIT INTEGER
    if tbs_cur.peek_tag() == Some(0xA0) {
        let _ver = tbs_cur.next_tlv()?;
    }

    // responderID CHOICE { byName [1] EXPLICIT Name (0xA1), byKey [2] EXPLICIT KeyHash (0xA2) }
    let responder_tlv = tbs_cur.next_tlv()?;
    if responder_tlv.tag != 0xA1 && responder_tlv.tag != 0xA2 {
        return Err(AppError::client(format!(
            "Invalid BasicOCSPResponse responderID tag 0x{:02x}",
            responder_tlv.tag
        )));
    }

    // producedAt GeneralizedTime
    let produced_at = parse_asn1_time(tbs_cur.next_expected(TAG_GENERALIZED_TIME)?)?;

    // responses SEQUENCE OF SingleResponse
    let responses_seq = tbs_cur.next_expected(TAG_SEQUENCE)?;
    let mut responses = Vec::new();
    let mut sr_cur = DerCursor::new(responses_seq.value);
    while !sr_cur.is_empty() {
        let sr_tlv = sr_cur.next_expected(TAG_SEQUENCE)?;
        responses.push(parse_single_response(sr_tlv.value)?);
    }

    // Optional responseExtensions [1] EXPLICIT Extensions
    let mut nonce = None;
    if tbs_cur.peek_tag() == Some(0xA1) {
        let exts_tagged = tbs_cur.next_tlv()?;
        let exts_seq = read_single_tlv(exts_tagged.value, false)?;
        if exts_seq.tag == TAG_SEQUENCE {
            nonce = extract_ocsp_nonce(exts_seq.value)?;
        }
    }

    Ok(ParsedBasicOcspResponse {
        produced_at,
        responses,
        nonce,
        certs_der,
        tbs_response_der: tbs_tlv.full.to_vec(),
        signature_alg_oid,
        signature_bytes,
    })
}

fn parse_single_response(sr_body: &[u8]) -> Result<OcspSingleResponse, AppError> {
    let mut cur = DerCursor::new(sr_body);

    // certID CertID
    let cid_seq = cur.next_expected(TAG_SEQUENCE)?;
    let mut cid_cur = DerCursor::new(cid_seq.value);
    let hash_alg_seq = cid_cur.next_expected(TAG_SEQUENCE)?;
    let mut ha_cur = DerCursor::new(hash_alg_seq.value);
    let hash_alg_oid = decode_oid(ha_cur.next_expected(TAG_OID)?.value)?;
    let issuer_name_hash = cid_cur.next_expected(TAG_OCTET_STRING)?.value.to_vec();
    let issuer_key_hash = cid_cur.next_expected(TAG_OCTET_STRING)?.value.to_vec();
    let serial_tlv = cid_cur.next_expected(TAG_INTEGER)?;
    let serial_bytes = normalize_serial_bytes(serial_tlv.value).to_vec();

    let cert_id = OcspCertId {
        hash_alg_oid,
        issuer_name_hash,
        issuer_key_hash,
        serial_bytes,
    };

    // certStatus CHOICE:
    // good [0] IMPLICIT NULL (0x80)
    // revoked [1] IMPLICIT RevokedInfo (0xA1)
    // unknown [2] IMPLICIT UnknownInfo (0x82 / 0xA2)
    let status_tlv = cur.next_tlv()?;
    let cert_status = match status_tlv.tag {
        0x80 => OcspCertStatus::Good,
        0xA1 => {
            let mut rev_cur = DerCursor::new(status_tlv.value);
            let rev_time = parse_asn1_time(rev_cur.next_tlv()?)?;
            let mut reason_code = -1i32;
            let mut reason = None;
            if rev_cur.peek_tag() == Some(0xA0) {
                let reason_tagged = rev_cur.next_tlv()?;
                let enum_tlv = read_single_tlv(reason_tagged.value, false)?;
                if enum_tlv.tag == TAG_ENUMERATED && !enum_tlv.value.is_empty() {
                    let code = enum_tlv.value[0];
                    reason_code = i32::from(code);
                    reason = CrlReason::from_code(code);
                }
            }
            OcspCertStatus::Revoked {
                revocation_time: rev_time,
                reason_code,
                reason,
            }
        }
        0x82 | 0xA2 => OcspCertStatus::Unknown,
        other => {
            return Err(AppError::client(format!(
                "Invalid OCSP CertStatus tag 0x{other:02x}"
            )));
        }
    };

    let this_update = parse_asn1_time(cur.next_tlv()?)?;
    let mut next_update = None;
    if cur.peek_tag() == Some(0xA0) {
        let nu_tagged = cur.next_tlv()?;
        let nu_inner = read_single_tlv(nu_tagged.value, false)?;
        next_update = Some(parse_asn1_time(nu_inner)?);
    }

    Ok(OcspSingleResponse {
        cert_id,
        cert_status,
        this_update,
        next_update,
    })
}

fn extract_ocsp_nonce(exts_seq_body: &[u8]) -> Result<Option<Vec<u8>>, AppError> {
    let mut cur = DerCursor::new(exts_seq_body);
    while !cur.is_empty() {
        let ext_seq = cur.next_expected(TAG_SEQUENCE)?;
        let mut f = DerCursor::new(ext_seq.value);
        let oid = decode_oid(f.next_expected(TAG_OID)?.value)?;
        if f.peek_tag() == Some(TAG_BOOLEAN) {
            let _crit = f.next_tlv()?;
        }
        let val_oct = f.next_expected(TAG_OCTET_STRING)?;
        if oid == OID_ID_PKIX_OCSP_NONCE {
            // In RFC 6960 / Kalkan, extnValue OCTET STRING wraps a DER OCTET STRING(nonce).
            if let Ok(inner) = read_single_tlv(val_oct.value, true)
                && inner.tag == TAG_OCTET_STRING
            {
                return Ok(Some(inner.value.to_vec()));
            }
            return Ok(Some(val_oct.value.to_vec()));
        }
    }
    Ok(None)
}

/// Evaluates a raw DER OCSP response against `expected_nonce` matching `OcspService.processOcspResponse` 1:1.
pub fn evaluate_ocsp_response(
    der: &[u8],
    expected_nonce: Option<&[u8]>,
) -> Result<OcspStatus, AppError> {
    let parsed = parse_ocsp_response(der)?;
    if parsed.response_status != 0 {
        return Ok(OcspStatus {
            result: OcspResult::UNKOWN,
            revocation_time: None,
            revocation_reason: 0,
            message: Some("Unknown status".to_owned()),
            url: None,
        });
    }

    let Some(basic) = parsed.basic else {
        return Ok(OcspStatus {
            result: OcspResult::UNKOWN,
            revocation_time: None,
            revocation_reason: 0,
            message: Some("Unknown status".to_owned()),
            url: None,
        });
    };

    if let (Some(expected), Some(actual)) = (expected_nonce, basic.nonce.as_deref())
        && expected != actual
    {
        return Ok(OcspStatus {
            result: OcspResult::UNKOWN,
            revocation_time: None,
            revocation_reason: 0,
            message: Some("Nonce aren't equals".to_owned()),
            url: None,
        });
    }

    let Some(first) = basic.responses.first() else {
        return Ok(OcspStatus {
            result: OcspResult::UNKOWN,
            revocation_time: None,
            revocation_reason: 0,
            message: Some("Unknown status".to_owned()),
            url: None,
        });
    };

    Ok(match first.cert_status {
        OcspCertStatus::Good => OcspStatus {
            result: OcspResult::ACTIVE,
            revocation_time: None,
            revocation_reason: 0,
            message: Some("OK".to_owned()),
            url: None,
        },
        OcspCertStatus::Revoked {
            revocation_time,
            reason_code,
            ..
        } => OcspStatus {
            result: OcspResult::REVOKED,
            revocation_time: Some(revocation_time),
            revocation_reason: reason_code,
            message: Some("OK".to_owned()),
            url: None,
        },
        OcspCertStatus::Unknown => OcspStatus {
            result: OcspResult::UNKOWN,
            revocation_time: None,
            revocation_reason: 0,
            message: Some("Unknown status".to_owned()),
            url: None,
        },
    })
}

/// Configuration for `OcspService`.
#[derive(Debug, Clone)]
pub struct OcspServiceConfig {
    pub urls: BTreeMap<String, String>,
    pub cert_id_hash_alg: OcspHashAlg,
}

impl OcspServiceConfig {
    pub fn new(space_separated_urls: &str) -> Self {
        Self {
            urls: url_map(space_separated_urls),
            // Matches `CertificateID.HASH_SHA256` in `OcspService.java`
            cert_id_hash_alg: OcspHashAlg::Sha256,
        }
    }

    pub fn empty() -> Self {
        Self {
            urls: BTreeMap::new(),
            cert_id_hash_alg: OcspHashAlg::Sha256,
        }
    }
}

/// OCSP responder client (`OcspService.java` counterpart).
pub struct OcspService {
    config: OcspServiceConfig,
    http: Arc<dyn PkiHttpClient>,
}

impl OcspService {
    pub fn new(config: OcspServiceConfig, http: Arc<dyn PkiHttpClient>) -> Self {
        Self { config, http }
    }

    /// Queries all configured OCSP responders for `cert` (`OcspService.verify`).
    pub async fn verify(&self, cert: &ParsedCert, issuer: Option<&ParsedCert>) -> Vec<OcspStatus> {
        self.verify_with_nonce_fn(cert, issuer, || generate_ocsp_nonce().to_vec())
            .await
    }

    /// Queries configured OCSP responders using a caller-supplied nonce generator (for deterministic tests).
    pub async fn verify_with_nonce_fn<F>(
        &self,
        cert: &ParsedCert,
        issuer: Option<&ParsedCert>,
        nonce_fn: F,
    ) -> Vec<OcspStatus>
    where
        F: Fn() -> Vec<u8>,
    {
        let Some(issuer_cert) = issuer else {
            return vec![OcspStatus::unknown_missing_issuer()];
        };

        let mut statuses = Vec::with_capacity(self.config.urls.len());
        for url in self.config.urls.values() {
            let nonce = nonce_fn();
            let req_res = build_ocsp_request_with_alg(
                &cert.serial_bytes,
                issuer_cert,
                Some(&nonce),
                self.config.cert_id_hash_alg,
            );
            let req_bytes = match req_res {
                Ok(b) => b,
                Err(e) => {
                    statuses.push(OcspStatus {
                        result: OcspResult::UNKOWN,
                        revocation_time: None,
                        revocation_reason: 0,
                        message: Some(e.to_string()),
                        url: Some(url.clone()),
                    });
                    continue;
                }
            };

            match self
                .http
                .post_bytes(
                    url,
                    "application/ocsp-request",
                    &req_bytes,
                    MAX_HTTP_RESPONSE_BYTES,
                )
                .await
            {
                Ok((_status, body)) => match evaluate_ocsp_response(&body, Some(&nonce)) {
                    Ok(st) => statuses.push(st),
                    Err(e) => statuses.push(OcspStatus {
                        result: OcspResult::UNKOWN,
                        revocation_time: None,
                        revocation_reason: 0,
                        message: Some(e.to_string()),
                        url: Some(url.clone()),
                    }),
                },
                Err(e) => statuses.push(OcspStatus {
                    result: OcspResult::UNKOWN,
                    revocation_time: None,
                    revocation_reason: 0,
                    message: Some(e.to_string()),
                    url: Some(url.clone()),
                }),
            }
        }

        statuses
    }

    /// Fetches raw DER `OCSPResponse` blobs (`status == 0`) for LT embedding (`OcspService.getRawResponses`).
    pub async fn get_raw_responses(
        &self,
        cert: &ParsedCert,
        issuer: Option<&ParsedCert>,
    ) -> Vec<Vec<u8>> {
        let Some(issuer_cert) = issuer else {
            return Vec::new();
        };

        let mut responses = Vec::new();
        for url in self.config.urls.values() {
            let nonce = generate_ocsp_nonce();
            let Ok(req_bytes) = build_ocsp_request_with_alg(
                &cert.serial_bytes,
                issuer_cert,
                Some(&nonce),
                self.config.cert_id_hash_alg,
            ) else {
                continue;
            };

            match self
                .http
                .post_bytes(
                    url,
                    "application/ocsp-request",
                    &req_bytes,
                    MAX_HTTP_RESPONSE_BYTES,
                )
                .await
            {
                Ok((200, body)) => {
                    if let Ok(parsed) = parse_ocsp_response(&body)
                        && parsed.response_status == 0
                        && let Ok(full_der) = ensure_full_ocsp_response_der(&body)
                    {
                        responses.push(full_der);
                    }
                }
                Ok((status, _)) => {
                    tracing::warn!("OCSP fetch for AdES-LT got HTTP {status} from {url}");
                }
                Err(e) => {
                    tracing::warn!("OCSP fetch for AdES-LT failed ({url}): {e}");
                }
            }
        }

        responses
    }
}
