//! All REST Response DTOs matching `kz.ncanode.dto.response.*` (`StatusResponse`, `ErrorResponse`, etc.).

use crate::ades::{AdesLevel, AdesSubIndication, AdesValidationStatus};
use crate::dto::{CertificateInfo, CmsSignerInfo, JwsSignerInfo, PdfSignerInfo, TspInfo};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

pub const HTTP_STATUS_OK: u16 = 200;
pub const STATUS_MESSAGE_OK: &str = "OK";

pub const fn default_status_ok() -> u16 {
    HTTP_STATUS_OK
}

pub fn default_message_ok() -> String {
    STATUS_MESSAGE_OK.to_string()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StatusResponse {
    #[serde(default = "default_status_ok")]
    pub status: u16,
    #[serde(default = "default_message_ok")]
    pub message: String,
}

impl Default for StatusResponse {
    fn default() -> Self {
        Self::ok()
    }
}

impl StatusResponse {
    pub fn ok() -> Self {
        Self {
            status: HTTP_STATUS_OK,
            message: STATUS_MESSAGE_OK.to_string(),
        }
    }

    pub fn with_message(status: u16, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ErrorResponse {
    pub status: u16,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub details: Option<String>,
}

impl ErrorResponse {
    pub fn new(status: u16, message: impl Into<String>, details: Option<String>) -> Self {
        Self {
            status,
            message: message.into(),
            details,
        }
    }

    pub fn bad_request(message: impl Into<String>) -> Self {
        Self::new(400, message, None)
    }

    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(500, message, None)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CmsDataResponse {
    #[serde(default = "default_status_ok")]
    pub status: u16,
    #[serde(default = "default_message_ok")]
    pub message: String,
    pub data: String,
}

impl CmsDataResponse {
    pub fn ok(data: impl Into<String>) -> Self {
        Self {
            status: HTTP_STATUS_OK,
            message: STATUS_MESSAGE_OK.to_string(),
            data: data.into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CmsResponse {
    #[serde(default = "default_status_ok")]
    pub status: u16,
    #[serde(default = "default_message_ok")]
    pub message: String,
    pub cms: String,
}

impl CmsResponse {
    pub fn ok(cms: impl Into<String>) -> Self {
        Self {
            status: HTTP_STATUS_OK,
            message: STATUS_MESSAGE_OK.to_string(),
            cms: cms.into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CmsVerificationResponse {
    #[serde(default = "default_status_ok")]
    pub status: u16,
    #[serde(default = "default_message_ok")]
    pub message: String,
    pub valid: bool,
    #[serde(default)]
    pub signers: Vec<CmsSignerInfo>,
}

impl CmsVerificationResponse {
    pub fn ok(valid: bool, signers: Vec<CmsSignerInfo>) -> Self {
        Self {
            status: HTTP_STATUS_OK,
            message: STATUS_MESSAGE_OK.to_string(),
            valid,
            signers,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JwsSignResponse {
    #[serde(default = "default_status_ok")]
    pub status: u16,
    #[serde(default = "default_message_ok")]
    pub message: String,
    pub jws: serde_json::Value,
}

impl JwsSignResponse {
    pub fn ok(jws: serde_json::Value) -> Self {
        Self {
            status: HTTP_STATUS_OK,
            message: STATUS_MESSAGE_OK.to_string(),
            jws,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JwsVerifyResponse {
    #[serde(default = "default_status_ok")]
    pub status: u16,
    #[serde(default = "default_message_ok")]
    pub message: String,
    pub valid: bool,
    #[serde(default)]
    pub signers: Vec<JwsSignerInfo>,
    #[serde(default)]
    pub payload: Option<serde_json::Value>,
}

impl JwsVerifyResponse {
    pub fn ok(
        valid: bool,
        signers: Vec<JwsSignerInfo>,
        payload: Option<serde_json::Value>,
    ) -> Self {
        Self {
            status: HTTP_STATUS_OK,
            message: STATUS_MESSAGE_OK.to_string(),
            valid,
            signers,
            payload,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DecodedJwt {
    #[serde(default)]
    pub header: serde_json::Map<String, serde_json::Value>,
    #[serde(default)]
    pub payload: serde_json::Map<String, serde_json::Value>,
}

pub type Jwt = DecodedJwt;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JwtDecodeResponse {
    #[serde(default = "default_status_ok")]
    pub status: u16,
    #[serde(default = "default_message_ok")]
    pub message: String,
    pub valid: bool,
    pub jwt: DecodedJwt,
}

impl JwtDecodeResponse {
    pub fn ok(valid: bool, jwt: DecodedJwt) -> Self {
        Self {
            status: HTTP_STATUS_OK,
            message: STATUS_MESSAGE_OK.to_string(),
            valid,
            jwt,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JwtEncodeResponse {
    #[serde(default = "default_status_ok")]
    pub status: u16,
    #[serde(default = "default_message_ok")]
    pub message: String,
    pub jwt: String,
}

impl JwtEncodeResponse {
    pub fn ok(jwt: impl Into<String>) -> Self {
        Self {
            status: HTTP_STATUS_OK,
            message: STATUS_MESSAGE_OK.to_string(),
            jwt: jwt.into(),
        }
    }
}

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
    pub fn ok(pdf: impl Into<String>) -> Self {
        Self {
            status: HTTP_STATUS_OK,
            message: STATUS_MESSAGE_OK.to_string(),
            pdf: pdf.into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PdfVerificationResponse {
    #[serde(default = "default_status_ok")]
    pub status: u16,
    #[serde(default = "default_message_ok")]
    pub message: String,
    pub valid: bool,
    #[serde(default)]
    pub signers: Vec<PdfSignerInfo>,
}

impl PdfVerificationResponse {
    pub fn ok(valid: bool, signers: Vec<PdfSignerInfo>) -> Self {
        Self {
            status: HTTP_STATUS_OK,
            message: STATUS_MESSAGE_OK.to_string(),
            valid,
            signers,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Pkcs12AliasesResponse {
    #[serde(default = "default_status_ok")]
    pub status: u16,
    #[serde(default = "default_message_ok")]
    pub message: String,
    #[serde(default)]
    pub aliases: Vec<Vec<String>>,
}

impl Pkcs12AliasesResponse {
    pub fn ok(aliases: Vec<Vec<String>>) -> Self {
        Self {
            status: HTTP_STATUS_OK,
            message: STATUS_MESSAGE_OK.to_string(),
            aliases,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SbaSignResponse {
    #[serde(default = "default_status_ok")]
    pub status: u16,
    #[serde(default = "default_message_ok")]
    pub message: String,
    pub certificate: String,
    pub signature: String,
}

impl SbaSignResponse {
    pub fn ok(certificate: impl Into<String>, signature: impl Into<String>) -> Self {
        Self {
            status: HTTP_STATUS_OK,
            message: STATUS_MESSAGE_OK.to_string(),
            certificate: certificate.into(),
            signature: signature.into(),
        }
    }
}

/// Shared verification envelope for `/pkcs12/info`, `/x509/info`, `/x509/verify`, `/xml/verify`, `/wsse/verify`.
/// Note: `signers` uses `Option<CertificateInfo>` because `CertificateService.info` / `verify` inserts `null`
/// for invalid certificates (`"[0]: Invalid certificate given."`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerificationResponse {
    #[serde(default = "default_status_ok")]
    pub status: u16,
    #[serde(default = "default_message_ok")]
    pub message: String,
    pub valid: bool,
    #[serde(default)]
    pub signers: Vec<Option<CertificateInfo>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ades_level: Option<AdesLevel>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_timestamp: Option<TspInfo>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "crate::serde_date::option"
    )]
    pub best_signature_time: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ades_status: Option<AdesValidationStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ades_sub_indication: Option<AdesSubIndication>,
}

impl VerificationResponse {
    pub fn from_certs(valid: bool, signers: Vec<CertificateInfo>) -> Self {
        Self {
            status: HTTP_STATUS_OK,
            message: STATUS_MESSAGE_OK.to_string(),
            valid,
            signers: signers.into_iter().map(Some).collect(),
            ades_level: None,
            signature_timestamp: None,
            best_signature_time: None,
            ades_status: None,
            ades_sub_indication: None,
        }
    }

    pub fn with_optional_certs(
        valid: bool,
        signers: Vec<Option<CertificateInfo>>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            status: HTTP_STATUS_OK,
            message: message.into(),
            valid,
            signers,
            ades_level: None,
            signature_timestamp: None,
            best_signature_time: None,
            ades_status: None,
            ades_sub_indication: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct XmlSignResponse {
    #[serde(default = "default_status_ok")]
    pub status: u16,
    #[serde(default = "default_message_ok")]
    pub message: String,
    pub xml: String,
}

impl XmlSignResponse {
    pub fn ok(xml: impl Into<String>) -> Self {
        Self {
            status: HTTP_STATUS_OK,
            message: STATUS_MESSAGE_OK.to_string(),
            xml: xml.into(),
        }
    }
}
