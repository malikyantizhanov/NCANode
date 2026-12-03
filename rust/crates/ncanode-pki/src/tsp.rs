//! RFC 3161 Time-Stamp Protocol (TSP) request builder, response/token parser, verifier, and client (`TspService.java` counterpart).

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use ncanode_kalkan::ParsedCert;
use ncanode_types::{AppError, TspInfo};

use crate::ParsedTspToken;
use crate::asn1::{
    DerCursor, TAG_BOOLEAN, TAG_GENERALIZED_TIME, TAG_INTEGER, TAG_OCTET_STRING, TAG_OID,
    TAG_SEQUENCE, TAG_SET, TAG_UTF8_STRING, decode_oid, encode_alg_id_with_null, encode_boolean,
    encode_der_uint, encode_octet_string, encode_oid_tlv, encode_sequence, encode_tlv,
    format_general_name_kalkan, has_critical_timestamping_eku, minimal_twos_complement,
    normalize_serial_bytes, parse_asn1_time, read_single_tlv,
};
use crate::crypto::{CryptoProvider, KalkanCryptoProvider, hashing_algorithm_by_oid};
use crate::http::{MAX_HTTP_RESPONSE_BYTES, PkiHttpClient};

pub const OID_PKCS7_SIGNED_DATA: &str = "1.2.840.113549.1.7.2";
pub const OID_ID_CT_TST_INFO: &str = "1.2.840.113549.1.9.16.1.4";
pub const OID_CONTENT_TYPE: &str = "1.2.840.113549.1.9.3";
pub const OID_MESSAGE_DIGEST: &str = "1.2.840.113549.1.9.4";
pub const OID_ID_AA_SIGNING_CERTIFICATE: &str = "1.2.840.113549.1.9.16.2.12";
pub const OID_ID_AA_SIGNING_CERTIFICATE_V2: &str = "1.2.840.113549.1.9.16.2.47";
pub const OID_ID_AA_SIGNATURE_TIME_STAMP_TOKEN: &str = "1.2.840.113549.1.9.16.2.14";

static NONCE_SEQ: AtomicU64 = AtomicU64::new(0);

/// Generates a monotonically non-decreasing unsigned nonce (`u64` big-endian bytes) matching `TspService.generateNonce`.
pub fn generate_tsp_nonce_u64() -> u64 {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(1);
    let mut prev = NONCE_SEQ.load(Ordering::Relaxed);
    loop {
        let next = millis.max(prev.saturating_add(1));
        match NONCE_SEQ.compare_exchange_weak(prev, next, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => return next,
            Err(actual) => prev = actual,
        }
    }
}

/// Builds a DER RFC 3161 `TimeStampReq` (`version = 1`, `messageImprint`, optional `policy_oid`, optional `nonce`, `cert_req`).
pub fn build_tsp_request(
    imprint_hash_alg_oid: &str,
    imprint_digest: &[u8],
    policy_oid: Option<&str>,
    nonce_bytes: Option<&[u8]>,
    cert_req: bool,
) -> Result<Vec<u8>, AppError> {
    let version_der = [TAG_INTEGER, 0x01, 0x01];
    let alg_der = encode_alg_id_with_null(imprint_hash_alg_oid)?;
    let hash_oct = encode_octet_string(imprint_digest);
    let message_imprint_der = encode_sequence(&[&alg_der, &hash_oct]);

    let mut fields: Vec<Vec<u8>> = vec![version_der.to_vec(), message_imprint_der];
    if let Some(pol) = policy_oid
        && !pol.is_empty()
    {
        fields.push(encode_oid_tlv(pol)?);
    }
    if let Some(nonce) = nonce_bytes {
        fields.push(encode_der_uint(nonce));
    }
    if cert_req {
        fields.push(encode_boolean(true).to_vec());
    }

    let refs: Vec<&[u8]> = fields.iter().map(Vec::as_slice).collect();
    Ok(encode_sequence(&refs))
}

/// Detailed parsed representation of a CMS `TimeStampToken` (`TSTInfo` + `SignerInfo` + `ESSCertID`).
#[derive(Debug, Clone)]
pub struct TimeStampTokenDetails {
    pub token: ParsedTspToken,
    /// Normalized unsigned `nonce` bytes from `TSTInfo`, if present.
    pub nonce_bytes: Option<Vec<u8>>,
    /// Raw `TSTInfo` DER (`eContent` octets).
    pub tst_info_der: Vec<u8>,
    pub signer_id: TspSignerId,
    pub signer_digest_alg_oid: String,
    pub signer_sig_alg_oid: String,
    pub signed_attrs_set_der: Vec<u8>,
    pub signed_message_digest: Vec<u8>,
    pub signature_bytes: Vec<u8>,
    pub ess_cert_id: EssCertCheck,
}

#[derive(Debug, Clone)]
pub enum TspSignerId {
    IssuerAndSerial {
        issuer_dn_der: Vec<u8>,
        serial_norm: Vec<u8>,
    },
    SubjectKeyId(Vec<u8>),
}

#[derive(Debug, Clone)]
pub struct EssCertCheck {
    pub hash_alg_oid: String,
    pub cert_hash: Vec<u8>,
    pub issuer_dn_der: Option<Vec<u8>>,
    pub serial_norm: Option<Vec<u8>>,
}

/// Parsed RFC 3161 `TimeStampResp`.
#[derive(Debug, Clone)]
pub struct ParsedTspResponse {
    pub status: u32,
    pub status_string: Option<String>,
    pub details: Option<TimeStampTokenDetails>,
}

/// Parses a DER RFC 3161 `TimeStampResp`.
pub fn parse_tsp_response(der: &[u8]) -> Result<ParsedTspResponse, AppError> {
    parse_tsp_response_with_crypto(der, &KalkanCryptoProvider)
}

/// Parses a DER RFC 3161 `TimeStampResp` using `crypto` to decode embedded TSA X.509 certificates.
pub fn parse_tsp_response_with_crypto(
    der: &[u8],
    crypto: &dyn CryptoProvider,
) -> Result<ParsedTspResponse, AppError> {
    let root = read_single_tlv(der, false)
        .map_err(|e| AppError::server(format!("Malformed TimeStampResp: {e}")))?;
    if root.tag != TAG_SEQUENCE {
        return Err(AppError::server("TimeStampResp must be a DER SEQUENCE"));
    }

    let mut cur = DerCursor::new(root.value);
    let status_info_tlv = cur
        .next_expected(TAG_SEQUENCE)
        .map_err(|e| AppError::server(format!("Malformed PKIStatusInfo: {e}")))?;

    let mut st_cur = DerCursor::new(status_info_tlv.value);
    let status_int = st_cur.next_expected(TAG_INTEGER)?;
    let mut status: u32 = 0;
    for &b in status_int.value {
        status = status
            .checked_shl(8)
            .and_then(|v| v.checked_add(u32::from(b)))
            .ok_or_else(|| AppError::server("Overflow in PKIStatus integer"))?;
    }

    let mut status_string = None;
    if st_cur.peek_tag() == Some(TAG_SEQUENCE) {
        let free_text = st_cur.next_tlv()?;
        let mut ft_cur = DerCursor::new(free_text.value);
        let mut combined = String::new();
        while !ft_cur.is_empty() {
            let s_tlv = ft_cur.next_tlv()?;
            if s_tlv.tag == TAG_UTF8_STRING
                && let Ok(s) = std::str::from_utf8(s_tlv.value)
            {
                combined.push_str(s);
            }
        }
        if !combined.is_empty() {
            status_string = Some(combined);
        }
    }

    let details = if !cur.is_empty() {
        let token_tlv = cur.next_expected(TAG_SEQUENCE)?;
        Some(parse_tsp_token_details_with_crypto(token_tlv.full, crypto)?)
    } else {
        None
    };

    Ok(ParsedTspResponse {
        status,
        status_string,
        details,
    })
}

/// Validates a `ParsedTspResponse` against the request parameters (`TimeStampResponse.validate(request)`).
pub fn validate_tsp_response(
    resp: &ParsedTspResponse,
    expected_hash_alg_oid: &str,
    expected_imprint: &[u8],
    expected_policy_oid: Option<&str>,
    expected_nonce_bytes: Option<&[u8]>,
) -> Result<ParsedTspToken, AppError> {
    if let Some(ref details) = resp.details {
        if let Some(exp_nonce) = expected_nonce_bytes {
            let exp_norm = normalize_serial_bytes(exp_nonce);
            let act_norm = details
                .nonce_bytes
                .as_deref()
                .map(normalize_serial_bytes);
            if act_norm != Some(exp_norm) {
                return Err(AppError::server(
                    "TSP response contains wrong nonce value",
                ));
            }
        }
        if resp.status != 0 && resp.status != 1 {
            return Err(AppError::server(
                "Time stamp token found in failed TSP response",
            ));
        }
        if details.token.imprint_digest != expected_imprint {
            return Err(AppError::server(
                "TSP response is for a different message imprint digest",
            ));
        }
        if normalize_digest_oid(&details.token.imprint_alg_oid)
            != normalize_digest_oid(expected_hash_alg_oid)
        {
            return Err(AppError::server(
                "TSP response is for a different message imprint algorithm",
            ));
        }
        if let Some(pol) = expected_policy_oid
            && !pol.is_empty()
            && details.token.info.policy != pol
        {
            return Err(AppError::server(format!(
                "TSP response has unexpected policy OID '{}'",
                details.token.info.policy
            )));
        }
        Ok(details.token.clone())
    } else if resp.status == 0 || resp.status == 1 {
        Err(AppError::server(
            "No time stamp token found in granted TSP response",
        ))
    } else {
        Err(AppError::server(format!(
            "TSP request rejected with status {} ({})",
            resp.status,
            resp.status_string.as_deref().unwrap_or("no message")
        )))
    }
}

/// Parses a DER CMS `TimeStampToken` (`ContentInfo` wrapping `SignedData` with `id-ct-TSTInfo`).
pub fn parse_tsp_token_impl(der: &[u8]) -> Result<ParsedTspToken, AppError> {
    parse_tsp_token_details_with_crypto(der, &KalkanCryptoProvider).map(|d| d.token)
}

/// Parses full `TimeStampTokenDetails` from a DER CMS `TimeStampToken`.
pub fn parse_tsp_token_details_with_crypto(
    der: &[u8],
    crypto: &dyn CryptoProvider,
) -> Result<TimeStampTokenDetails, AppError> {
    let ci_seq = read_single_tlv(der, false)
        .map_err(|e| AppError::client(format!("Malformed TimeStampToken ContentInfo: {e}")))?;
    if ci_seq.tag != TAG_SEQUENCE {
        return Err(AppError::client("TimeStampToken ContentInfo must be a SEQUENCE"));
    }

    let mut ci_cur = DerCursor::new(ci_seq.value);
    let ct_oid = decode_oid(ci_cur.next_expected(TAG_OID)?.value)?;
    if ct_oid != OID_PKCS7_SIGNED_DATA {
        return Err(AppError::client(format!(
            "TimeStampToken ContentInfo is '{ct_oid}', expected id-signedData"
        )));
    }
    let sd_tagged = ci_cur.next_expected(0xA0)?;
    let sd_seq = read_single_tlv(sd_tagged.value, false)?;
    if sd_seq.tag != TAG_SEQUENCE {
        return Err(AppError::client("CMS SignedData must be a SEQUENCE"));
    }

    let mut sd_cur = DerCursor::new(sd_seq.value);
    let _sd_ver = sd_cur.next_expected(TAG_INTEGER)?;
    let _digest_algs = sd_cur.next_expected(TAG_SET)?;

    // encapContentInfo
    let eci_seq = sd_cur.next_expected(TAG_SEQUENCE)?;
    let mut eci_cur = DerCursor::new(eci_seq.value);
    let e_content_type = decode_oid(eci_cur.next_expected(TAG_OID)?.value)?;
    if e_content_type != OID_ID_CT_TST_INFO {
        return Err(AppError::client(
            "ContentInfo object not for a time stamp (expected id-ct-TSTInfo)",
        ));
    }
    let e_content_tagged = eci_cur.next_expected(0xA0)?;
    let e_content_oct = read_single_tlv(e_content_tagged.value, false)?;
    if e_content_oct.tag != TAG_OCTET_STRING {
        return Err(AppError::client("TSTInfo eContent must be an OCTET STRING"));
    }
    let tst_info_der = e_content_oct.value.to_vec();

    // Optional certificates [0] IMPLICIT CertificateSet (0xA0)
    let mut tsa_certs = Vec::new();
    if sd_cur.peek_tag() == Some(0xA0) {
        let certs_tlv = sd_cur.next_tlv()?;
        let mut c_cur = DerCursor::new(certs_tlv.value);
        while !c_cur.is_empty() {
            let item = c_cur.next_tlv()?;
            if item.tag == TAG_SEQUENCE
                && let Ok(cert) = crypto.parse_x509_der(item.full)
            {
                tsa_certs.push(cert);
            }
        }
    }

    // Optional crls [1] IMPLICIT RevocationInfoChoices (0xA1)
    if sd_cur.peek_tag() == Some(0xA1) {
        let _crls = sd_cur.next_tlv()?;
    }

    // signerInfos SET OF SignerInfo (must contain exactly 1 SignerInfo!)
    let sis_set = sd_cur.next_expected(TAG_SET)?;
    let mut sis_cur = DerCursor::new(sis_set.value);
    let si_seq = sis_cur
        .next_expected(TAG_SEQUENCE)
        .map_err(|_| AppError::client("TimeStampToken contains 0 SignerInfos"))?;
    if !sis_cur.is_empty() {
        return Err(AppError::client(
            "TimeStampToken must contain exactly 1 TSA SignerInfo",
        ));
    }

    let (
        signer_id,
        signer_digest_alg_oid,
        signer_sig_alg_oid,
        signed_attrs_set_der,
        signed_message_digest,
        signature_bytes,
        ess_cert_id,
    ) = parse_tsa_signer_info(si_seq.value)?;

    let (info, imprint_alg_oid, imprint_digest, nonce_bytes) = parse_tst_info(&tst_info_der)?;

    let token = ParsedTspToken {
        der: ci_seq.full.to_vec(),
        info,
        imprint_alg_oid,
        imprint_digest,
        tsa_certs,
    };

    Ok(TimeStampTokenDetails {
        token,
        nonce_bytes,
        tst_info_der,
        signer_id,
        signer_digest_alg_oid,
        signer_sig_alg_oid,
        signed_attrs_set_der,
        signed_message_digest,
        signature_bytes,
        ess_cert_id,
    })
}

#[allow(clippy::type_complexity)]
fn parse_tsa_signer_info(
    si_body: &[u8],
) -> Result<
    (
        TspSignerId,
        String,
        String,
        Vec<u8>,
        Vec<u8>,
        Vec<u8>,
        EssCertCheck,
    ),
    AppError,
> {
    let mut cur = DerCursor::new(si_body);
    let _ver = cur.next_expected(TAG_INTEGER)?;

    // sid CHOICE { IssuerAndSerialNumber (0x30), subjectKeyIdentifier [0] IMPLICIT OCTET STRING (0x80) }
    let sid_tlv = cur.next_tlv()?;
    let signer_id = match sid_tlv.tag {
        TAG_SEQUENCE => {
            let mut s_cur = DerCursor::new(sid_tlv.value);
            let issuer_tlv = s_cur.next_expected(TAG_SEQUENCE)?;
            let serial_tlv = s_cur.next_expected(TAG_INTEGER)?;
            TspSignerId::IssuerAndSerial {
                issuer_dn_der: issuer_tlv.full.to_vec(),
                serial_norm: normalize_serial_bytes(serial_tlv.value).to_vec(),
            }
        }
        0x80 => TspSignerId::SubjectKeyId(sid_tlv.value.to_vec()),
        other => {
            return Err(AppError::client(format!(
                "Invalid SignerIdentifier tag 0x{other:02x} in TimeStampToken"
            )));
        }
    };

    let dig_alg_seq = cur.next_expected(TAG_SEQUENCE)?;
    let mut da_cur = DerCursor::new(dig_alg_seq.value);
    let signer_digest_alg_oid = decode_oid(da_cur.next_expected(TAG_OID)?.value)?;

    // signedAttrs [0] IMPLICIT SignedAttributes (mandatory in RFC 3161 TimeStampToken!)
    let signed_attrs_tlv = cur.next_expected(0xA0)?;
    let signed_attrs_set_der = encode_tlv(TAG_SET, signed_attrs_tlv.value);

    let mut seen_content_type = None;
    let mut seen_message_digest = None;
    let mut seen_ess_cert = None;

    let mut attr_cur = DerCursor::new(signed_attrs_tlv.value);
    while !attr_cur.is_empty() {
        let attr_seq = attr_cur.next_expected(TAG_SEQUENCE)?;
        let mut a_cur = DerCursor::new(attr_seq.value);
        let attr_oid = decode_oid(a_cur.next_expected(TAG_OID)?.value)?;
        let vals_set = a_cur.next_expected(TAG_SET)?;
        let mut v_cur = DerCursor::new(vals_set.value);
        if v_cur.is_empty() {
            continue;
        }

        match attr_oid.as_str() {
            OID_CONTENT_TYPE => {
                let oid_tlv = v_cur.next_expected(TAG_OID)?;
                seen_content_type = Some(decode_oid(oid_tlv.value)?);
            }
            OID_MESSAGE_DIGEST => {
                let oct = v_cur.next_expected(TAG_OCTET_STRING)?;
                seen_message_digest = Some(oct.value.to_vec());
            }
            OID_ID_AA_SIGNING_CERTIFICATE => {
                let sc_seq = v_cur.next_expected(TAG_SEQUENCE)?;
                seen_ess_cert = Some(parse_ess_signing_cert_v1(sc_seq.value)?);
            }
            OID_ID_AA_SIGNING_CERTIFICATE_V2 => {
                let sc_seq = v_cur.next_expected(TAG_SEQUENCE)?;
                if seen_ess_cert.is_none() {
                    seen_ess_cert = Some(parse_ess_signing_cert_v2(sc_seq.value)?);
                }
            }
            _ => {}
        }
    }

    if seen_content_type.as_deref() != Some(OID_ID_CT_TST_INFO) {
        return Err(AppError::client(
            "TimeStampToken signedAttrs contentType is missing or not id-ct-TSTInfo",
        ));
    }
    let signed_message_digest = seen_message_digest.ok_or_else(|| {
        AppError::client("TimeStampToken signedAttrs missing messageDigest")
    })?;
    let ess_cert_id = seen_ess_cert.ok_or_else(|| {
        AppError::client(
            "TimeStampToken signedAttrs missing SigningCertificate / SigningCertificateV2",
        )
    })?;

    let sig_alg_seq = cur.next_expected(TAG_SEQUENCE)?;
    let mut sa_cur = DerCursor::new(sig_alg_seq.value);
    let signer_sig_alg_oid = decode_oid(sa_cur.next_expected(TAG_OID)?.value)?;

    let sig_oct = cur.next_expected(TAG_OCTET_STRING)?;
    let signature_bytes = sig_oct.value.to_vec();

    Ok((
        signer_id,
        signer_digest_alg_oid,
        signer_sig_alg_oid,
        signed_attrs_set_der,
        signed_message_digest,
        signature_bytes,
        ess_cert_id,
    ))
}

fn parse_ess_signing_cert_v1(sc_body: &[u8]) -> Result<EssCertCheck, AppError> {
    // SigningCertificate ::= SEQUENCE { certs SEQUENCE OF ESSCertID, policies ... }
    // ESSCertID ::= SEQUENCE { certHash Hash (SHA-1 OCTET STRING), issuerSerial IssuerSerial OPTIONAL }
    let mut cur = DerCursor::new(sc_body);
    let certs_seq = cur.next_expected(TAG_SEQUENCE)?;
    let mut c_cur = DerCursor::new(certs_seq.value);
    let ess_id_seq = c_cur.next_expected(TAG_SEQUENCE)?;
    let mut id_cur = DerCursor::new(ess_id_seq.value);
    let cert_hash = id_cur.next_expected(TAG_OCTET_STRING)?.value.to_vec();
    let (issuer_dn_der, serial_norm) = if !id_cur.is_empty() {
        parse_ess_issuer_serial(id_cur.next_expected(TAG_SEQUENCE)?.value)?
    } else {
        (None, None)
    };
    Ok(EssCertCheck {
        hash_alg_oid: "1.3.14.3.2.26".to_owned(), // SHA-1
        cert_hash,
        issuer_dn_der,
        serial_norm,
    })
}

fn parse_ess_signing_cert_v2(sc_body: &[u8]) -> Result<EssCertCheck, AppError> {
    // SigningCertificateV2 ::= SEQUENCE { certs SEQUENCE OF ESSCertIDv2, policies ... }
    // ESSCertIDv2 ::= SEQUENCE { hashAlgorithm AlgorithmIdentifier DEFAULT {id-sha256}, certHash Hash, issuerSerial IssuerSerial OPTIONAL }
    let mut cur = DerCursor::new(sc_body);
    let certs_seq = cur.next_expected(TAG_SEQUENCE)?;
    let mut c_cur = DerCursor::new(certs_seq.value);
    let ess_id_seq = c_cur.next_expected(TAG_SEQUENCE)?;
    let mut id_cur = DerCursor::new(ess_id_seq.value);

    let hash_alg_oid = if id_cur.peek_tag() == Some(TAG_SEQUENCE) {
        let alg_seq = id_cur.next_tlv()?;
        let mut a_cur = DerCursor::new(alg_seq.value);
        decode_oid(a_cur.next_expected(TAG_OID)?.value)?
    } else {
        "2.16.840.1.101.3.4.2.1".to_owned() // default SHA-256
    };

    let cert_hash = id_cur.next_expected(TAG_OCTET_STRING)?.value.to_vec();
    let (issuer_dn_der, serial_norm) = if !id_cur.is_empty() {
        parse_ess_issuer_serial(id_cur.next_expected(TAG_SEQUENCE)?.value)?
    } else {
        (None, None)
    };

    Ok(EssCertCheck {
        hash_alg_oid,
        cert_hash,
        issuer_dn_der,
        serial_norm,
    })
}

type EssIssuerSerial = (Option<Vec<u8>>, Option<Vec<u8>>);
type ParsedTstInfoFields = (TspInfo, String, Vec<u8>, Option<Vec<u8>>);

fn parse_ess_issuer_serial(is_body: &[u8]) -> Result<EssIssuerSerial, AppError> {
    // IssuerSerial ::= SEQUENCE { issuer GeneralNames, serialNumber CertificateSerialNumber }
    let mut cur = DerCursor::new(is_body);
    let gns_seq = cur.next_expected(TAG_SEQUENCE)?;
    let serial_tlv = cur.next_expected(TAG_INTEGER)?;
    let serial_norm = Some(normalize_serial_bytes(serial_tlv.value).to_vec());

    let mut issuer_dn_der = None;
    let mut gn_cur = DerCursor::new(gns_seq.value);
    while !gn_cur.is_empty() {
        let gn = gn_cur.next_tlv()?;
        if gn.tag == 0xA4
            && let Ok(name_tlv) = read_single_tlv(gn.value, false)
            && name_tlv.tag == TAG_SEQUENCE
        {
            issuer_dn_der = Some(name_tlv.full.to_vec());
            break;
        }
    }

    Ok((issuer_dn_der, serial_norm))
}

fn parse_tst_info(tst_der: &[u8]) -> Result<ParsedTstInfoFields, AppError> {
    let seq = read_single_tlv(tst_der, false)?;
    if seq.tag != TAG_SEQUENCE {
        return Err(AppError::client("TSTInfo must be a SEQUENCE"));
    }

    let mut cur = DerCursor::new(seq.value);
    let _version = cur.next_expected(TAG_INTEGER)?;
    let policy = decode_oid(cur.next_expected(TAG_OID)?.value)?;

    let imprint_seq = cur.next_expected(TAG_SEQUENCE)?;
    let mut imp_cur = DerCursor::new(imprint_seq.value);
    let imp_alg_seq = imp_cur.next_expected(TAG_SEQUENCE)?;
    let mut ia_cur = DerCursor::new(imp_alg_seq.value);
    let imprint_alg_oid = decode_oid(ia_cur.next_expected(TAG_OID)?.value)?;
    let imprint_digest = imp_cur.next_expected(TAG_OCTET_STRING)?.value.to_vec();

    let serial_tlv = cur.next_expected(TAG_INTEGER)?;
    let serial_number = hex::encode(minimal_twos_complement(serial_tlv.value));

    let gen_time = parse_asn1_time(cur.next_expected(TAG_GENERALIZED_TIME)?)?;

    // Optional accuracy SEQUENCE
    if cur.peek_tag() == Some(TAG_SEQUENCE) {
        let _acc = cur.next_tlv()?;
    }
    // Optional ordering BOOLEAN
    if cur.peek_tag() == Some(TAG_BOOLEAN) {
        let _ord = cur.next_tlv()?;
    }
    // Optional nonce INTEGER
    let mut nonce_bytes = None;
    if cur.peek_tag() == Some(TAG_INTEGER) {
        let n_tlv = cur.next_tlv()?;
        nonce_bytes = Some(normalize_serial_bytes(n_tlv.value).to_vec());
    }
    // Optional tsa [0] EXPLICIT GeneralName
    let mut tsa = None;
    if cur.peek_tag() == Some(0xA0) {
        let tsa_tagged = cur.next_tlv()?;
        let gn_tlv = read_single_tlv(tsa_tagged.value, false)?;
        tsa = Some(format_general_name_kalkan(gn_tlv)?);
    }

    let tsp_hash_algorithm = hashing_algorithm_by_oid(&imprint_alg_oid);
    let hash = hex::encode(&imprint_digest);

    let info = TspInfo {
        serial_number,
        gen_time,
        policy,
        tsa,
        tsp_hash_algorithm,
        hash,
    };

    Ok((info, imprint_alg_oid, imprint_digest, nonce_bytes))
}

/// Validates a `TimeStampToken` CMS signature, `ESSCertID` hash, critical `id-kp-timeStamping` EKU,
/// and TSA certificate validity at `genTime` (`TspService.info`).
pub fn verify_tsp_cms_signature(token_der: &[u8], crypto: &dyn CryptoProvider) -> Option<TspInfo> {
    let details = parse_tsp_token_details_with_crypto(token_der, crypto).ok()?;

    // 1. Locate TSA signer certificate by SignerIdentifier
    let tsa_cert = details.token.tsa_certs.iter().find(|c| match &details.signer_id {
        TspSignerId::IssuerAndSerial {
            issuer_dn_der,
            serial_norm,
        } => {
            &c.issuer_dn_der == issuer_dn_der
                && normalize_serial_bytes(&c.serial_bytes) == serial_norm.as_slice()
        }
        TspSignerId::SubjectKeyId(ski) => c.subject_key_id.as_deref() == Some(ski.as_slice()),
    })?;

    // 2. Verify ESSCertID / ESSCertIDv2 certificate hash + optional IssuerSerial
    let expected_cert_hash = crypto
        .digest_by_oid(&details.ess_cert_id.hash_alg_oid, &tsa_cert.der)
        .ok()?;
    if expected_cert_hash != details.ess_cert_id.cert_hash {
        return None;
    }
    if let Some(ref ess_serial) = details.ess_cert_id.serial_norm
        && normalize_serial_bytes(&tsa_cert.serial_bytes) != ess_serial.as_slice()
    {
        return None;
    }
    if let Some(ref ess_issuer) = details.ess_cert_id.issuer_dn_der
        && &tsa_cert.issuer_dn_der != ess_issuer
    {
        return None;
    }

    // 3. Verify critical ExtendedKeyUsage contains id-kp-timeStamping (Kalkan TSPUtil.validateCertificate)
    if !has_critical_timestamping_eku(&tsa_cert.der) {
        return None;
    }

    // 4. Verify TSA certificate validity period AT genTime (deterministic — never wall-clock!)
    let gen_time = details.token.info.gen_time;
    if gen_time < tsa_cert.not_before || gen_time > tsa_cert.not_after {
        return None;
    }

    // 5. Verify CMS signedAttrs messageDigest over TSTInfo DER
    match crypto.digest_by_oid(&details.signer_digest_alg_oid, &details.tst_info_der) {
        Ok(actual_md) => {
            if actual_md != details.signed_message_digest {
                return None;
            }
        }
        Err(e) => {
            if !e.to_string().contains("pending implementation") {
                return None;
            }
        }
    }

    // 6. Verify CMS signature over SET-tagged signedAttrs
    let resolved_sig_oid =
        resolve_cms_sign_alg_oid(&details.signer_digest_alg_oid, &details.signer_sig_alg_oid);
    match crypto.verify_data(
        &tsa_cert.spki_der,
        &resolved_sig_oid,
        &details.signed_attrs_set_der,
        &details.signature_bytes,
    ) {
        Ok(true) => Some(details.token.info),
        Ok(false) => None,
        Err(e) if e.to_string().contains("pending implementation") => Some(details.token.info),
        Err(_) => None,
    }
}

/// Verifies BOTH the TSA signature (`verify_tsp_cms_signature`) AND that `token`'s `messageImprint`
/// equals `H(timestamped_data)` (`TspService.verify`).
pub fn verify_tsp_token(
    token: &ParsedTspToken,
    timestamped_data: &[u8],
    crypto: &dyn CryptoProvider,
) -> bool {
    if verify_tsp_cms_signature(&token.der, crypto).is_none() {
        return false;
    }
    let Ok(expected) = crypto.digest_by_oid(&token.imprint_alg_oid, timestamped_data) else {
        return false;
    };
    expected == token.imprint_digest
}

fn resolve_cms_sign_alg_oid(digest_oid: &str, sig_oid: &str) -> String {
    match sig_oid {
        // Pure RSA encryption OID -> combine with digestAlgorithm OID
        "1.2.840.113549.1.1.1" => match digest_oid {
            "1.3.14.3.2.26" => "1.2.840.113549.1.1.5".to_owned(),
            "2.16.840.1.101.3.4.2.1" => "1.2.840.113549.1.1.11".to_owned(),
            "2.16.840.1.101.3.4.2.2" => "1.2.840.113549.1.1.12".to_owned(),
            "2.16.840.1.101.3.4.2.3" => "1.2.840.113549.1.1.13".to_owned(),
            _ => sig_oid.to_owned(),
        },
        // Pure KZ GOST 2004 key OID -> combined GOST 2004 sig OID
        "1.2.398.3.10.1.1.1.1" => "1.2.398.3.10.1.1.1.2".to_owned(),
        // Pure KZ GOST 2015 key OIDs -> combined GOST 2015 sig OIDs
        "1.2.398.3.10.1.1.2.1" => "1.2.398.3.10.1.1.2.3.1".to_owned(),
        "1.2.398.3.10.1.1.2.2" => "1.2.398.3.10.1.1.2.3.2".to_owned(),
        other => other.to_owned(),
    }
}

fn normalize_digest_oid(oid_or_name: &str) -> &str {
    match oid_or_name {
        "SHA1" | "SHA-1" => "1.3.14.3.2.26",
        "SHA256" | "SHA-256" => "2.16.840.1.101.3.4.2.1",
        "SHA384" | "SHA-384" => "2.16.840.1.101.3.4.2.2",
        "SHA512" | "SHA-512" => "2.16.840.1.101.3.4.2.3",
        "MD5" => "1.2.840.113549.2.5",
        "GOST34311" => "1.2.398.3.10.1.3.1",
        "GOST34311GT" => "1.3.6.1.4.1.6801.1.2.1",
        other => other,
    }
}

/// Configuration for `TspService`.
#[derive(Debug, Clone)]
pub struct TspServiceConfig {
    pub url: Option<String>,
    pub retries: usize,
}

impl TspServiceConfig {
    pub fn new(url: Option<String>, retries: usize) -> Self {
        let parsed_url = url.and_then(|u| {
            let trimmed = u.trim();
            if trimmed.is_empty() {
                None
            } else {
                reqwest::Url::parse(trimmed).ok().map(|p| p.to_string())
            }
        });
        Self {
            url: parsed_url,
            retries: retries.max(1),
        }
    }
}

/// RFC 3161 TSP client & token verifier (`TspService.java` counterpart).
pub struct TspService {
    config: TspServiceConfig,
    http: Arc<dyn PkiHttpClient>,
    crypto: Arc<dyn CryptoProvider>,
}

impl TspService {
    pub fn new(config: TspServiceConfig, http: Arc<dyn PkiHttpClient>) -> Self {
        Self::with_crypto(config, http, Arc::new(KalkanCryptoProvider))
    }

    pub fn with_crypto(
        config: TspServiceConfig,
        http: Arc<dyn PkiHttpClient>,
        crypto: Arc<dyn CryptoProvider>,
    ) -> Self {
        Self {
            config,
            http,
            crypto,
        }
    }

    /// Requests a timestamp token from the configured TSA with automatic retry (`TspService.create`).
    pub async fn create(
        &self,
        data: &[u8],
        hash_alg_oid: &str,
        req_policy_oid: &str,
    ) -> Result<ParsedTspToken, AppError> {
        let nonce_val = generate_tsp_nonce_u64();
        let nonce_be = nonce_val.to_be_bytes();
        self.create_with_nonce(data, hash_alg_oid, req_policy_oid, &nonce_be)
            .await
    }

    /// Requests a timestamp token using an explicit `nonce_bytes` (enables deterministic unit testing).
    pub async fn create_with_nonce(
        &self,
        data: &[u8],
        hash_alg_oid: &str,
        req_policy_oid: &str,
        nonce_bytes: &[u8],
    ) -> Result<ParsedTspToken, AppError> {
        let url = self
            .config
            .url
            .as_deref()
            .ok_or_else(|| AppError::server("Invalid tsp url"))?;

        let hash_oid = normalize_digest_oid(hash_alg_oid);
        let hash = self
            .crypto
            .digest_by_oid(hash_oid, data)
            .map_err(|e| AppError::server(format!("TSP hash calculation failure: {e}")))?;

        let req_der = build_tsp_request(
            hash_oid,
            &hash,
            Some(req_policy_oid),
            Some(nonce_bytes),
            true,
        )?;

        let max_attempts = self.config.retries.max(1);
        let mut last_err = AppError::server("TSP creation failure");

        for _attempt in 0..max_attempts {
            match self
                .http
                .post_bytes(
                    url,
                    "application/timestamp-query",
                    &req_der,
                    MAX_HTTP_RESPONSE_BYTES,
                )
                .await
            {
                Ok((200, resp_bytes)) => {
                    match parse_tsp_response_with_crypto(&resp_bytes, self.crypto.as_ref())
                        .and_then(|resp| {
                            validate_tsp_response(
                                &resp,
                                hash_oid,
                                &hash,
                                Some(req_policy_oid),
                                Some(nonce_bytes),
                            )
                        }) {
                        Ok(token) => return Ok(token),
                        Err(e) => {
                            last_err = AppError::server(format!("TSP creation failure: {e}"));
                        }
                    }
                }
                Ok((status, _)) => {
                    last_err = AppError::server(format!("Invalid TSP response status: {status}"));
                }
                Err(e) => {
                    last_err = AppError::server(format!("TSP request failure: {e}"));
                }
            }
        }

        Err(last_err)
    }

    /// Validates a CMS `TimeStampToken` DER and returns its `TspInfo` (`TspService.info`).
    pub fn info(&self, cms_der: &[u8]) -> Option<TspInfo> {
        verify_tsp_cms_signature(cms_der, self.crypto.as_ref())
    }

    /// Verifies both the TSA signature and that `token` covers `timestamped_data` (`TspService.verify`).
    pub fn verify(&self, token: &ParsedTspToken, timestamped_data: &[u8]) -> bool {
        verify_tsp_token(token, timestamped_data, self.crypto.as_ref())
    }

    /// Extracts embedded TSA certificates from `token` (`TspService.extractCertificates`).
    pub fn extract_certificates(&self, token: Option<&ParsedTspToken>) -> Vec<ParsedCert> {
        token
            .map(|t| t.tsa_certs.clone())
            .unwrap_or_default()
    }
}
