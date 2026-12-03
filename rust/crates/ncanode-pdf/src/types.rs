use chrono::{DateTime, Utc};
use ncanode_types::{
    AdesLevel, AdesSubIndication, AdesValidationStatus, CertificateInfo, CertificateRevocation,
    SignerRequest, TsaPolicy, TspInfo,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};

fn default_status_ok() -> u16 {
    200
}

fn default_message_ok() -> String {
    "OK".to_string()
}

/// Request DTO for `POST /pdf/sign` matching `PdfSignRequest.java`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PdfSignRequest {
    pub pdf: String,
    pub signers: Vec<PdfSignerEntry>,
    #[serde(default)]
    pub with_tsp: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tsa_policy: Option<TsaPolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pades_level: Option<AdesLevel>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PdfSignerEntry {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contact_info: Option<String>,
    pub signer: SignerRequest,
}

/// Request DTO for `POST /pdf/extend` matching `PdfExtendRequest.java`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PdfExtendRequest {
    pub pdf: String,
    pub pades_level: AdesLevel,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tsa_policy: Option<TsaPolicy>,
}

/// Request DTO for `POST /pdf/verify` matching `PdfVerifyRequest.java`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PdfVerifyRequest {
    pub pdf: String,
    #[serde(default)]
    pub revocation_check: HashSet<CertificateRevocation>,
}

/// Response DTO for `POST /pdf/sign` and `POST /pdf/extend` matching `PdfSignResponse.java`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PdfSignResponse {
    #[serde(default = "default_status_ok")]
    pub status: u16,
    #[serde(default = "default_message_ok")]
    pub message: String,
    pub pdf: String,
}

impl PdfSignResponse {
    pub fn ok(pdf: String) -> Self {
        Self {
            status: 200,
            message: "OK".to_string(),
            pdf,
        }
    }
}

/// Per-signature verification result matching `PdfSignerInfo.java`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PdfSignerInfo {
    pub valid: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contact_info: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sign_date: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate: Option<CertificateInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_algorithm: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest_algorithm: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ades_level: Option<AdesLevel>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tsp: Option<TspInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub best_signature_time: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<AdesValidationStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sub_indication: Option<AdesSubIndication>,
}

/// Response DTO for `POST /pdf/verify` matching `PdfVerificationResponse.java`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PdfVerificationResponse {
    #[serde(default = "default_status_ok")]
    pub status: u16,
    #[serde(default = "default_message_ok")]
    pub message: String,
    pub valid: bool,
    pub signers: Vec<PdfSignerInfo>,
}

impl PdfVerificationResponse {
    pub fn ok(valid: bool, signers: Vec<PdfSignerInfo>) -> Self {
        Self {
            status: 200,
            message: "OK".to_string(),
            valid,
            signers,
        }
    }
}

/// Kind of PDF signature dictionary (`/Type /Sig` vs `/Type /DocTimeStamp`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PdfSigKind {
    Signature,
    DocTimeStamp,
}

/// Extracted `/Sig` or `/DocTimeStamp` dictionary from a PDF revision.
#[derive(Debug, Clone)]
pub struct ExtractedPdfSignature {
    pub object_id: (u32, u16),
    pub kind: PdfSigKind,
    pub filter: Option<String>,
    pub sub_filter: Option<String>,
    pub name: Option<String>,
    pub reason: Option<String>,
    pub location: Option<String>,
    pub contact_info: Option<String>,
    pub sign_date: Option<DateTime<Utc>>,
    pub byte_range: [usize; 4],
    /// Full decoded `/Contents` buffer (including trailing zero padding).
    /// Its uppercase SHA-1 hex is the `/DSS /VRI` key per ISO 32000-2 §12.8.4.4.2.
    pub raw_contents: Vec<u8>,
}

impl ExtractedPdfSignature {
    /// Computes the uppercase SHA-1 hex key used in `/DSS /VRI` (`PadesLtvBuilder.java`).
    pub fn vri_key(&self) -> String {
        use sha1::Digest as _;
        let hash = sha1::Sha1::digest(&self.raw_contents);
        hex::encode_upper(hash)
    }

    /// Concatenates the two signed `ByteRange` slices after validating bounds and `<...>` delimiters.
    pub fn extract_signed_bytes(
        &self,
        pdf_bytes: &[u8],
    ) -> Result<Vec<u8>, ncanode_types::AppError> {
        let [b0, l0, b1, l1] = self.byte_range;
        let end0 = b0
            .checked_add(l0)
            .ok_or_else(|| ncanode_types::AppError::client("PDF ByteRange overflow"))?;
        let end1 = b1
            .checked_add(l1)
            .ok_or_else(|| ncanode_types::AppError::client("PDF ByteRange overflow"))?;
        if b0 != 0 || end0 >= b1 || end1 > pdf_bytes.len() {
            return Err(ncanode_types::AppError::client(format!(
                "Invalid PDF ByteRange [{b0}, {l0}, {b1}, {l1}] for PDF of {} bytes",
                pdf_bytes.len()
            )));
        }
        if pdf_bytes.get(end0) != Some(&b'<') || pdf_bytes.get(b1 - 1) != Some(&b'>') {
            return Err(ncanode_types::AppError::client(
                "PDF ByteRange does not tightly enclose /Contents <...> hex string",
            ));
        }
        let mut out = Vec::with_capacity(l0 + l1);
        out.extend_from_slice(&pdf_bytes[b0..end0]);
        out.extend_from_slice(&pdf_bytes[b1..end1]);
        Ok(out)
    }
}

/// Validation material for a single `/VRI/<SHA1_HEX>` entry inside `/DSS`.
#[derive(Debug, Clone, Default)]
pub struct VriEntryData {
    pub certs_der: Vec<Vec<u8>>,
    pub crls_der: Vec<Vec<u8>>,
    pub ocsps_der: Vec<Vec<u8>>,
}

/// Extracted `/DSS` (Document Security Store) dictionary from a PDF document catalog.
#[derive(Debug, Clone, Default)]
pub struct ExtractedDss {
    pub present: bool,
    pub certs_der: Vec<Vec<u8>>,
    pub crls_der: Vec<Vec<u8>>,
    pub ocsps_der: Vec<Vec<u8>>,
    pub vri: BTreeMap<String, VriEntryData>,
}
