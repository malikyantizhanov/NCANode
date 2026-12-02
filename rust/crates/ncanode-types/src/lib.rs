//! Shared domain types, REST DTOs, configuration, constants, and error envelopes for NCANode.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub mod messages {
    pub const KEY_INVALID_BASE64: &str =
        "Key reading error: Invalid Base64 format. Key must be in valid Base64 format.";
    pub const KEY_INVALID_FORMAT: &str = "Key reading error: Invalid format.";
    pub const KEY_INVALID_PASSWORD: &str = "Key reading error: Password incorrect.";
    pub const KEY_UNKNOWN_ERROR: &str = "Key reading error: Unknown error. Please see logs.";
    pub const KEY_ENGINE_ERROR: &str = "Key reading error: Engine error. Please see logs.";
    pub const KEY_ALIASES_NOT_FOUND: &str = "Key reading error: Key does not have aliases.";
    pub const KEY_CANT_EXTRACT_PRIVATE_KEY: &str = "Key reading error: Cannot extract private key.";
    pub const KEY_CANT_EXTRACT_CERTIFICATE: &str = "Key reading error: Cannot extract certificate.";

    pub fn key_alias_not_found(alias: &str) -> String {
        format!("Key reading error: Key does not have '{alias}' alias")
    }

    pub fn cert_invalid(index: usize) -> String {
        format!("[{index}]: Invalid certificate given.")
    }
}

#[derive(Debug, Error)]
pub enum AppError {
    #[error("{message}")]
    Client {
        message: String,
        details: Option<String>,
    },
    #[error("{message}")]
    Key {
        message: String,
        details: Option<String>,
    },
    #[error("{message}")]
    Server {
        message: String,
        details: Option<String>,
    },
}

impl AppError {
    pub fn client(message: impl Into<String>) -> Self {
        Self::Client {
            message: message.into(),
            details: None,
        }
    }

    pub fn key(message: impl Into<String>) -> Self {
        Self::Key {
            message: message.into(),
            details: None,
        }
    }

    pub fn server(message: impl Into<String>) -> Self {
        Self::Server {
            message: message.into(),
            details: None,
        }
    }

    pub fn status_code(&self) -> u16 {
        match self {
            Self::Client { .. } | Self::Key { .. } => 400,
            Self::Server { .. } => 500,
        }
    }

    pub fn details(&self) -> Option<&str> {
        match self {
            Self::Client { details, .. }
            | Self::Key { details, .. }
            | Self::Server { details, .. } => details.as_deref(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AdesLevel {
    B,
    T,
    LT,
    LTA,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AdesValidationStatus {
    VALID,
    INVALID,
    INDETERMINATE,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[allow(non_camel_case_types)]
pub enum AdesSubIndication {
    FORMAT_FAILURE,
    HASH_FAILURE,
    SIG_CRYPTO_FAILURE,
    CERT_HASH_MISMATCH,
    NO_SIGNING_CERTIFICATE_FOUND,
    TIMESTAMP_INVALID,
    OUT_OF_BOUNDS_NO_POE,
    CHAIN_INCOMPLETE,
    CERT_REVOKED,
    REVOKED_NO_POE,
    REVOCATION_DATA_MISSING,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CertificateRevocation {
    OCSP,
    CRL,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CertificateKeyUsage {
    UNKNOWN,
    AUTH,
    SIGN,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[allow(non_camel_case_types)]
pub enum CertificateKeyUser {
    INDIVIDUAL,
    ORGANIZATION,
    CEO,
    CAN_SIGN,
    CAN_SIGN_FINANCIAL,
    HR,
    EMPLOYEE,
    NCA_PRIVILEGES,
    NCA_ADMIN,
    NCA_MANAGER,
    NCA_OPERATOR,
    IDENTIFICATION,
    IDENTIFICATION_CON,
    IDENTIFICATION_REMOTE,
    IDENTIFICATION_REMOTE_DIGITAL_ID,
}

impl CertificateKeyUser {
    pub fn from_oid(oid: &str) -> Option<Self> {
        match oid {
            "1.2.398.3.3.4.1.1" => Some(Self::INDIVIDUAL),
            "1.2.398.3.3.4.1.2" => Some(Self::ORGANIZATION),
            "1.2.398.3.3.4.1.2.1" => Some(Self::CEO),
            "1.2.398.3.3.4.1.2.2" => Some(Self::CAN_SIGN),
            "1.2.398.3.3.4.1.2.3" => Some(Self::CAN_SIGN_FINANCIAL),
            "1.2.398.3.3.4.1.2.4" => Some(Self::HR),
            "1.2.398.3.3.4.1.2.5" => Some(Self::EMPLOYEE),
            "1.2.398.3.3.4.2" => Some(Self::NCA_PRIVILEGES),
            "1.2.398.3.3.4.2.1" => Some(Self::NCA_ADMIN),
            "1.2.398.3.3.4.2.2" => Some(Self::NCA_MANAGER),
            "1.2.398.3.3.4.2.3" => Some(Self::NCA_OPERATOR),
            "1.2.398.3.3.4.3" => Some(Self::IDENTIFICATION),
            "1.2.398.3.3.4.3.1" => Some(Self::IDENTIFICATION_CON),
            "1.2.398.3.3.4.3.2" => Some(Self::IDENTIFICATION_REMOTE),
            "1.2.398.3.3.4.3.2.1" => Some(Self::IDENTIFICATION_REMOTE_DIGITAL_ID),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CertificateGender {
    MALE,
    FEMALE,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CertificateSubject {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub common_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sur_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub organization: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gender: Option<CertificateGender>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub iin: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bin: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub locality: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dn: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CertificateRevocationStatus {
    pub revoked: bool,
    pub by: CertificateRevocation,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revocation_time: Option<DateTime<Utc>>,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CertificateInfo {
    pub valid: bool,
    pub revocations: Vec<CertificateRevocationStatus>,
    pub not_before: DateTime<Utc>,
    pub not_after: DateTime<Utc>,
    pub key_usage: CertificateKeyUsage,
    pub serial_number: String,
    pub sign_alg: String,
    pub key_user: Vec<CertificateKeyUser>,
    pub public_key: String,
    pub signature: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject: Option<CertificateSubject>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub issuer: Option<CertificateSubject>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TspInfo {
    pub serial_number: String,
    pub gen_time: DateTime<Utc>,
    pub policy: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tsa: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tsp_hash_algorithm: Option<String>,
    pub hash: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[allow(non_camel_case_types)]
pub enum TsaPolicy {
    #[default]
    TSA_GOST2015_POLICY,
    TSA_GOST_POLICY,
    TSA_GOST_GT_POLICY,
}

impl TsaPolicy {
    pub fn oid(self) -> &'static str {
        match self {
            Self::TSA_GOST2015_POLICY => "1.2.398.3.3.2.6.4",
            Self::TSA_GOST_POLICY => "1.2.398.3.3.2.6.1",
            Self::TSA_GOST_GT_POLICY => "1.2.398.3.3.2.6.2",
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignerRequest {
    pub key: String,
    pub password: String,
    pub key_alias: Option<String>,
    pub reference_uri: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ErrorResponse {
    pub status: u16,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<String>,
}
