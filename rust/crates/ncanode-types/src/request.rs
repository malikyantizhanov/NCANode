//! All REST Request DTOs matching `kz.ncanode.dto.request.*` and `openapi.yml`.

use crate::ades::AdesLevel;
use crate::dto::{CertificateRevocation, TsaPolicy};
use crate::error::AppError;
use crate::validation::{ValidateRequest, require_not_empty_slice, require_not_empty_str};
use serde::{Deserialize, Serialize};

/// Shared revocation helper trait mirroring Java's abstract `VerifyRequest`.
pub trait RevocationCheckRequest {
    fn revocation_check(&self) -> &[CertificateRevocation];

    fn check_ocsp(&self) -> bool {
        self.revocation_check()
            .contains(&CertificateRevocation::OCSP)
    }

    fn check_crl(&self) -> bool {
        self.revocation_check()
            .contains(&CertificateRevocation::CRL)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignerRequest {
    #[serde(default, deserialize_with = "crate::serde_date::null_to_default")]
    pub key: String,
    #[serde(default, deserialize_with = "crate::serde_date::null_to_default")]
    pub password: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_alias: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reference_uri: Option<String>,
}

impl ValidateRequest for SignerRequest {
    fn validate(&self) -> Result<(), AppError> {
        require_not_empty_str("key", &self.key)?;
        require_not_empty_str("password", &self.password)?;
        Ok(())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CmsCreateRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cms: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<String>,
    #[serde(default, deserialize_with = "crate::serde_date::null_to_default")]
    pub signers: Vec<SignerRequest>,
    #[serde(default, deserialize_with = "crate::serde_date::null_to_default")]
    pub with_tsp: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tsa_policy: Option<TsaPolicy>,
    #[serde(default, deserialize_with = "crate::serde_date::null_to_default")]
    pub detached: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cades_level: Option<AdesLevel>,
}

impl CmsCreateRequest {
    pub fn effective_tsa_policy(&self) -> TsaPolicy {
        self.tsa_policy.unwrap_or_default()
    }
}

impl ValidateRequest for CmsCreateRequest {
    fn validate(&self) -> Result<(), AppError> {
        require_not_empty_slice("signers", &self.signers)?;
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CmsExtendRequest {
    #[serde(default, deserialize_with = "crate::serde_date::null_to_default")]
    pub cms: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<String>,
    pub cades_level: AdesLevel,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tsa_policy: Option<TsaPolicy>,
}

impl CmsExtendRequest {
    pub fn effective_tsa_policy(&self) -> TsaPolicy {
        self.tsa_policy.unwrap_or_default()
    }
}

impl ValidateRequest for CmsExtendRequest {
    fn validate(&self) -> Result<(), AppError> {
        require_not_empty_str("cms", &self.cms)?;
        Ok(())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CmsVerifyRequest {
    #[serde(default, deserialize_with = "crate::serde_date::null_to_default")]
    pub cms: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<String>,
    #[serde(default, deserialize_with = "crate::serde_date::null_to_default")]
    pub revocation_check: Vec<CertificateRevocation>,
}

impl RevocationCheckRequest for CmsVerifyRequest {
    fn revocation_check(&self) -> &[CertificateRevocation] {
        &self.revocation_check
    }
}

impl ValidateRequest for CmsVerifyRequest {
    fn validate(&self) -> Result<(), AppError> {
        require_not_empty_str("cms", &self.cms)?;
        Ok(())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JwsSignerRequest {
    #[serde(default, deserialize_with = "crate::serde_date::null_to_default")]
    pub alg: String,
    #[serde(default, deserialize_with = "crate::serde_date::null_to_default")]
    pub key: String,
    #[serde(default, deserialize_with = "crate::serde_date::null_to_default")]
    pub password: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_alias: Option<String>,
}

impl ValidateRequest for JwsSignerRequest {
    fn validate(&self) -> Result<(), AppError> {
        require_not_empty_str("alg", &self.alg)?;
        require_not_empty_str("key", &self.key)?;
        require_not_empty_str("password", &self.password)?;
        Ok(())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JwsSignRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jws: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload: Option<serde_json::Value>,
    #[serde(default, deserialize_with = "crate::serde_date::null_to_default")]
    pub detached: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub typ: Option<String>,
    #[serde(default, deserialize_with = "crate::serde_date::null_to_default")]
    pub signers: Vec<JwsSignerRequest>,
}

impl ValidateRequest for JwsSignRequest {
    fn validate(&self) -> Result<(), AppError> {
        require_not_empty_slice("signers", &self.signers)?;
        for signer in &self.signers {
            signer.validate()?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JwsVerifyRequest {
    #[serde(default)]
    pub jws: serde_json::Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload: Option<serde_json::Value>,
    #[serde(default, deserialize_with = "crate::serde_date::null_to_default")]
    pub revocation_check: Vec<CertificateRevocation>,
}

impl RevocationCheckRequest for JwsVerifyRequest {
    fn revocation_check(&self) -> &[CertificateRevocation] {
        &self.revocation_check
    }
}

impl ValidateRequest for JwsVerifyRequest {
    fn validate(&self) -> Result<(), AppError> {
        if self.jws.is_null() {
            return Err(AppError::client(
                "Validation failed: 'jws' must not be null",
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JwtDecodeRequest {
    pub jwt: String,
    #[serde(default, deserialize_with = "crate::serde_date::null_to_default")]
    pub key: String,
}

impl ValidateRequest for JwtDecodeRequest {
    fn validate(&self) -> Result<(), AppError> {
        require_not_empty_str("key", &self.key)?;
        Ok(())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JwtHeader {
    #[serde(default, deserialize_with = "crate::serde_date::null_to_default")]
    pub alg: String,
    #[serde(default, deserialize_with = "crate::serde_date::null_to_default")]
    pub typ: String,
}

impl ValidateRequest for JwtHeader {
    fn validate(&self) -> Result<(), AppError> {
        require_not_empty_str("jwt.header.alg", &self.alg)?;
        require_not_empty_str("jwt.header.typ", &self.typ)?;
        Ok(())
    }
}

/// Mirrors `JwtEncodeRequest.JwtPayload` (`@JsonAnyGetter` / `@JsonAnySetter` flat claims map).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct JwtPayload {
    #[serde(flatten)]
    pub claims: serde_json::Map<String, serde_json::Value>,
}

impl JwtPayload {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_claim(&mut self, key: impl Into<String>, value: impl Into<serde_json::Value>) {
        self.claims.insert(key.into(), value.into());
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JwtRequest {
    pub header: JwtHeader,
    pub payload: JwtPayload,
}

impl ValidateRequest for JwtRequest {
    fn validate(&self) -> Result<(), AppError> {
        self.header.validate()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JwtEncodeRequest {
    pub jwt: JwtRequest,
    #[serde(default, deserialize_with = "crate::serde_date::null_to_default")]
    pub key: String,
    #[serde(default, deserialize_with = "crate::serde_date::null_to_default")]
    pub password: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_alias: Option<String>,
}

impl ValidateRequest for JwtEncodeRequest {
    fn validate(&self) -> Result<(), AppError> {
        self.jwt.validate()?;
        require_not_empty_str("key", &self.key)?;
        require_not_empty_str("password", &self.password)?;
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PdfExtendRequest {
    #[serde(default, deserialize_with = "crate::serde_date::null_to_default")]
    pub pdf: String,
    pub pades_level: AdesLevel,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tsa_policy: Option<TsaPolicy>,
}

impl PdfExtendRequest {
    pub fn effective_tsa_policy(&self) -> TsaPolicy {
        self.tsa_policy.unwrap_or_default()
    }
}

impl ValidateRequest for PdfExtendRequest {
    fn validate(&self) -> Result<(), AppError> {
        require_not_empty_str("pdf", &self.pdf)?;
        Ok(())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PdfSigner {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contact_info: Option<String>,
    pub signer: SignerRequest,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PdfSignRequest {
    #[serde(default, deserialize_with = "crate::serde_date::null_to_default")]
    pub pdf: String,
    #[serde(default, deserialize_with = "crate::serde_date::null_to_default")]
    pub signers: Vec<PdfSigner>,
    #[serde(default, deserialize_with = "crate::serde_date::null_to_default")]
    pub with_tsp: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tsa_policy: Option<TsaPolicy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pades_level: Option<AdesLevel>,
}

impl PdfSignRequest {
    pub fn effective_tsa_policy(&self) -> TsaPolicy {
        self.tsa_policy.unwrap_or_default()
    }
}

impl ValidateRequest for PdfSignRequest {
    fn validate(&self) -> Result<(), AppError> {
        require_not_empty_str("pdf", &self.pdf)?;
        require_not_empty_slice("signers", &self.signers)?;
        Ok(())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PdfVerifyRequest {
    #[serde(default, deserialize_with = "crate::serde_date::null_to_default")]
    pub pdf: String,
    #[serde(default, deserialize_with = "crate::serde_date::null_to_default")]
    pub revocation_check: Vec<CertificateRevocation>,
}

impl RevocationCheckRequest for PdfVerifyRequest {
    fn revocation_check(&self) -> &[CertificateRevocation] {
        &self.revocation_check
    }
}

impl ValidateRequest for PdfVerifyRequest {
    fn validate(&self) -> Result<(), AppError> {
        require_not_empty_str("pdf", &self.pdf)?;
        Ok(())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Pkcs12InfoRequest {
    #[serde(default, deserialize_with = "crate::serde_date::null_to_default")]
    pub keys: Vec<SignerRequest>,
    #[serde(default, deserialize_with = "crate::serde_date::null_to_default")]
    pub revocation_check: Vec<CertificateRevocation>,
}

impl RevocationCheckRequest for Pkcs12InfoRequest {
    fn revocation_check(&self) -> &[CertificateRevocation] {
        &self.revocation_check
    }
}

impl ValidateRequest for Pkcs12InfoRequest {
    fn validate(&self) -> Result<(), AppError> {
        require_not_empty_slice("keys", &self.keys)?;
        Ok(())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SbaSignRequest {
    #[serde(default, deserialize_with = "crate::serde_date::null_to_default")]
    pub data: String,
    pub signer: SignerRequest,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tsa_policy: Option<TsaPolicy>,
}

impl SbaSignRequest {
    pub fn effective_tsa_policy(&self) -> TsaPolicy {
        self.tsa_policy.unwrap_or_default()
    }
}

impl ValidateRequest for SbaSignRequest {
    fn validate(&self) -> Result<(), AppError> {
        require_not_empty_str("data", &self.data)?;
        Ok(())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SbaVerifyRequest {
    #[serde(default, deserialize_with = "crate::serde_date::null_to_default")]
    pub certificate: String,
    #[serde(default, deserialize_with = "crate::serde_date::null_to_default")]
    pub signature: String,
    #[serde(default, deserialize_with = "crate::serde_date::null_to_default")]
    pub data: String,
    #[serde(default, deserialize_with = "crate::serde_date::null_to_default")]
    pub revocation_check: Vec<CertificateRevocation>,
}

impl RevocationCheckRequest for SbaVerifyRequest {
    fn revocation_check(&self) -> &[CertificateRevocation] {
        &self.revocation_check
    }
}

impl ValidateRequest for SbaVerifyRequest {
    fn validate(&self) -> Result<(), AppError> {
        require_not_empty_str("certificate", &self.certificate)?;
        Ok(())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WsseSignRequest {
    #[serde(default, deserialize_with = "crate::serde_date::null_to_default")]
    pub xml: String,
    #[serde(default, deserialize_with = "crate::serde_date::null_to_default")]
    pub key: String,
    #[serde(default, deserialize_with = "crate::serde_date::null_to_default")]
    pub password: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_alias: Option<String>,
    #[serde(default, deserialize_with = "crate::serde_date::null_to_default")]
    pub trim_xml: bool,
}

impl ValidateRequest for WsseSignRequest {
    fn validate(&self) -> Result<(), AppError> {
        require_not_empty_str("xml", &self.xml)?;
        require_not_empty_str("key", &self.key)?;
        require_not_empty_str("password", &self.password)?;
        Ok(())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct X509InfoRequest {
    pub certs: Vec<String>,
    #[serde(default, deserialize_with = "crate::serde_date::null_to_default")]
    pub revocation_check: Vec<CertificateRevocation>,
}

impl RevocationCheckRequest for X509InfoRequest {
    fn revocation_check(&self) -> &[CertificateRevocation] {
        &self.revocation_check
    }
}

impl ValidateRequest for X509InfoRequest {
    fn validate(&self) -> Result<(), AppError> {
        Ok(())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct XmlSignRequest {
    #[serde(default, deserialize_with = "crate::serde_date::null_to_default")]
    pub xml: String,
    #[serde(default, deserialize_with = "crate::serde_date::null_to_default")]
    pub signers: Vec<SignerRequest>,
    #[serde(default, deserialize_with = "crate::serde_date::null_to_default")]
    pub clear_signatures: bool,
    #[serde(default, deserialize_with = "crate::serde_date::null_to_default")]
    pub trim_xml: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xades_level: Option<AdesLevel>,
    #[serde(default, deserialize_with = "crate::serde_date::null_to_default")]
    pub tsa_policy: TsaPolicy,
}

impl ValidateRequest for XmlSignRequest {
    fn validate(&self) -> Result<(), AppError> {
        require_not_empty_str("xml", &self.xml)?;
        require_not_empty_slice("signers", &self.signers)?;
        Ok(())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct XmlVerifyRequest {
    #[serde(default, deserialize_with = "crate::serde_date::null_to_default")]
    pub xml: String,
    #[serde(default, deserialize_with = "crate::serde_date::null_to_default")]
    pub revocation_check: Vec<CertificateRevocation>,
}

impl RevocationCheckRequest for XmlVerifyRequest {
    fn revocation_check(&self) -> &[CertificateRevocation] {
        &self.revocation_check
    }
}

impl ValidateRequest for XmlVerifyRequest {
    fn validate(&self) -> Result<(), AppError> {
        require_not_empty_str("xml", &self.xml)?;
        Ok(())
    }
}
