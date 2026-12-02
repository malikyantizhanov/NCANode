//! Domain DTOs matching `kz.ncanode.dto.{certificate,cms,crl,http,jws,ocsp,pdf,tsp}.*`.

use crate::ades::{AdesLevel, AdesSubIndication, AdesValidationStatus};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CertificateRevocation {
    OCSP,
    CRL,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
pub enum CertificateKeyUsage {
    #[default]
    UNKNOWN,
    AUTH,
    SIGN,
}

impl CertificateKeyUsage {
    /// Mirrors `CertificateKeyUsage.fromKeyUsageBits(boolean[] keyUsageBits)`.
    pub fn from_key_usage_bits(bits: &[bool]) -> Self {
        let bit0 = bits.first().copied().unwrap_or(false);
        let bit1 = bits.get(1).copied().unwrap_or(false);
        let bit2 = bits.get(2).copied().unwrap_or(false);

        if bit0 && bit1 {
            Self::SIGN
        } else if bit0 && bit2 {
            Self::AUTH
        } else {
            Self::UNKNOWN
        }
    }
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

    pub const fn oid(self) -> &'static str {
        match self {
            Self::INDIVIDUAL => "1.2.398.3.3.4.1.1",
            Self::ORGANIZATION => "1.2.398.3.3.4.1.2",
            Self::CEO => "1.2.398.3.3.4.1.2.1",
            Self::CAN_SIGN => "1.2.398.3.3.4.1.2.2",
            Self::CAN_SIGN_FINANCIAL => "1.2.398.3.3.4.1.2.3",
            Self::HR => "1.2.398.3.3.4.1.2.4",
            Self::EMPLOYEE => "1.2.398.3.3.4.1.2.5",
            Self::NCA_PRIVILEGES => "1.2.398.3.3.4.2",
            Self::NCA_ADMIN => "1.2.398.3.3.4.2.1",
            Self::NCA_MANAGER => "1.2.398.3.3.4.2.2",
            Self::NCA_OPERATOR => "1.2.398.3.3.4.2.3",
            Self::IDENTIFICATION => "1.2.398.3.3.4.3",
            Self::IDENTIFICATION_CON => "1.2.398.3.3.4.3.1",
            Self::IDENTIFICATION_REMOTE => "1.2.398.3.3.4.3.2",
            Self::IDENTIFICATION_REMOTE_DIGITAL_ID => "1.2.398.3.3.4.3.2.1",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CertificateGender {
    NONE,
    MALE,
    FEMALE,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CertificateSubject {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub common_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sur_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub organization: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gender: Option<CertificateGender>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iin: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bin: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locality: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dn: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CertificateRevocationStatus {
    pub revoked: bool,
    pub by: CertificateRevocation,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "crate::serde_date::option"
    )]
    pub revocation_time: Option<DateTime<Utc>>,
    #[serde(default, deserialize_with = "crate::serde_date::null_to_default")]
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CertificateInfo {
    pub valid: bool,
    #[serde(default, deserialize_with = "crate::serde_date::null_to_default")]
    pub revocations: Vec<CertificateRevocationStatus>,
    #[serde(with = "crate::serde_date")]
    pub not_before: DateTime<Utc>,
    #[serde(with = "crate::serde_date")]
    pub not_after: DateTime<Utc>,
    pub key_usage: CertificateKeyUsage,
    pub serial_number: String,
    pub sign_alg: String,
    #[serde(default, deserialize_with = "crate::serde_date::null_to_default")]
    pub key_user: Vec<CertificateKeyUser>,
    pub public_key: String,
    pub signature: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<CertificateSubject>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuer: Option<CertificateSubject>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TspInfo {
    pub serial_number: String,
    #[serde(with = "crate::serde_date")]
    pub gen_time: DateTime<Utc>,
    pub policy: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tsa: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tsp_hash_algorithm: Option<String>,
    pub hash: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[allow(non_camel_case_types)]
pub enum TsaPolicy {
    #[default]
    TSA_GOST2015_POLICY,
    TSA_GOST_POLICY,
    #[serde(rename = "TSA_GOSTGT_POLICY", alias = "TSA_GOST_GT_POLICY")]
    TSA_GOST_GT_POLICY,
}

impl TsaPolicy {
    /// Alias matching the exact Java enum identifier `TsaPolicy.TSA_GOSTGT_POLICY`.
    pub const TSA_GOSTGT_POLICY: Self = Self::TSA_GOST_GT_POLICY;

    pub fn oid(self) -> &'static str {
        match self {
            Self::TSA_GOST2015_POLICY => "1.2.398.3.3.2.6.4",
            Self::TSA_GOST_POLICY => "1.2.398.3.3.2.6.1",
            Self::TSA_GOST_GT_POLICY => "1.2.398.3.3.2.6.2",
        }
    }

    pub fn policy_id(self) -> &'static str {
        self.oid()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CmsSignerInfo {
    #[serde(default, deserialize_with = "crate::serde_date::null_to_default")]
    pub certificates: Vec<CertificateInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tsp: Option<TspInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ades_level: Option<AdesLevel>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "crate::serde_date::option"
    )]
    pub best_signature_time: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<AdesValidationStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sub_indication: Option<AdesSubIndication>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CrlResult {
    REVOKED,
    ACTIVE,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CrlStatus {
    pub result: CrlResult,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "crate::serde_date::option"
    )]
    pub revocation_date: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl CrlStatus {
    pub fn to_certificate_revocation_status(&self) -> CertificateRevocationStatus {
        CertificateRevocationStatus {
            revoked: self.result == CrlResult::REVOKED,
            by: CertificateRevocation::CRL,
            revocation_time: self.revocation_date,
            reason: self.reason.clone().unwrap_or_default(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum OcspResult {
    #[serde(alias = "UNKNOWN")]
    UNKOWN,
    ACTIVE,
    REVOKED,
}

impl OcspResult {
    pub const UNKNOWN: Self = Self::UNKOWN;
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OcspStatus {
    pub result: OcspResult,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "crate::serde_date::option"
    )]
    pub revocation_time: Option<DateTime<Utc>>,
    #[serde(default)]
    pub revocation_reason: i32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
}

impl OcspStatus {
    pub fn is_active(&self) -> bool {
        self.result == OcspResult::ACTIVE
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

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpProxyConfig {
    #[serde(default, deserialize_with = "crate::serde_date::null_to_default")]
    pub url: String,
    #[serde(default, deserialize_with = "crate::serde_date::null_to_default")]
    pub username: String,
    #[serde(default, deserialize_with = "crate::serde_date::null_to_default")]
    pub password: String,
}

impl HttpProxyConfig {
    pub fn is_configured(&self) -> bool {
        !self.url.trim().is_empty()
    }

    pub fn has_credentials(&self) -> bool {
        !self.username.trim().is_empty()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JwsSignerInfo {
    pub valid: bool,
    #[serde(default)]
    pub header: serde_json::Map<String, serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate: Option<CertificateInfo>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PdfSignerInfo {
    pub valid: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contact_info: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "crate::serde_date::option"
    )]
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
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "crate::serde_date::option"
    )]
    pub best_signature_time: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<AdesValidationStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sub_indication: Option<AdesSubIndication>,
}
