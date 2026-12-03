use chrono::{DateTime, Utc};
use ncanode_types::{CertificateInfo, CertificateRevocation};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::collections::HashSet;

fn default_status_ok() -> u16 {
    200
}

fn default_message_ok() -> String {
    "OK".to_string()
}

fn default_typ_jwt() -> String {
    "JWT".to_string()
}

/// Supported JOSE signature algorithms matching `JwtAlgorithmUtil.java`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum JoseAlg {
    GG2015,
    GG2004,
    ES256,
    ES384,
    ES512,
    RS256,
    RS384,
    RS512,
}

impl JoseAlg {
    pub fn from_header_str(alg: &str) -> Result<Self, ncanode_types::AppError> {
        match alg {
            "GG2015" => Ok(Self::GG2015),
            "GG2004" => Ok(Self::GG2004),
            "ES256" => Ok(Self::ES256),
            "ES384" => Ok(Self::ES384),
            "ES512" => Ok(Self::ES512),
            "RS256" => Ok(Self::RS256),
            "RS384" => Ok(Self::RS384),
            "RS512" => Ok(Self::RS512),
            _ => Err(ncanode_types::AppError::client(format!(
                "Unsupported algorithm: {alg}"
            ))),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::GG2015 => "GG2015",
            Self::GG2004 => "GG2004",
            Self::ES256 => "ES256",
            Self::ES384 => "ES384",
            Self::ES512 => "ES512",
            Self::RS256 => "RS256",
            Self::RS384 => "RS384",
            Self::RS512 => "RS512",
        }
    }
}

/// Request DTO for `POST /jwt/encode` matching `JwtEncodeRequest.java`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JwtEncodeRequest {
    pub jwt: JwtRequest,
    pub key: String,
    pub password: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_alias: Option<String>,
    /// Optional extension: embed the signer's X.509 certificate chain (`x5c`) in the JWT header.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub include_x5c: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JwtRequest {
    pub header: JwtHeader,
    pub payload: JwtPayload,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JwtHeader {
    pub alg: String,
    #[serde(default = "default_typ_jwt")]
    pub typ: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub x5c: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,
}

impl JwtHeader {
    pub fn new(alg: impl Into<String>, typ: impl Into<String>) -> Self {
        Self {
            alg: alg.into(),
            typ: typ.into(),
            x5c: None,
            kid: None,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct JwtPayload {
    #[serde(flatten)]
    pub claims: Map<String, Value>,
}

impl JwtPayload {
    pub fn new() -> Self {
        Self { claims: Map::new() }
    }

    pub fn with_claim(mut self, key: impl Into<String>, value: impl Into<Value>) -> Self {
        self.claims.insert(key.into(), value.into());
        self
    }

    pub fn set_claim(&mut self, key: impl Into<String>, value: impl Into<Value>) {
        self.claims.insert(key.into(), value.into());
    }
}

/// Response DTO for `POST /jwt/encode` matching `JwtEncodeResponse.java`.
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
    pub fn ok(jwt: String) -> Self {
        Self {
            status: 200,
            message: "OK".to_string(),
            jwt,
        }
    }
}

/// Request DTO for `POST /jwt/decode` matching `JwtDecodeRequest.java`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JwtDecodeRequest {
    pub jwt: String,
    /// Base64 or PEM X.509 certificate. When omitted/empty, `x5c[0]` from the JWT header is used.
    #[serde(default)]
    pub key: String,
}

/// Deterministic JWT claim & temporal verification parameters.
#[derive(Debug, Clone)]
pub struct JwtVerifyOptions {
    pub validation_time: DateTime<Utc>,
    pub leeway_seconds: i64,
    pub ignore_issued_at: bool,
    pub expected_issuers: Option<Vec<String>>,
    pub expected_subject: Option<String>,
    pub expected_audience: Option<Vec<String>>,
    pub require_all_audiences: bool,
    pub expected_claims: Map<String, Value>,
}

impl JwtVerifyOptions {
    pub fn at(validation_time: DateTime<Utc>) -> Self {
        Self {
            validation_time,
            leeway_seconds: 0,
            ignore_issued_at: false,
            expected_issuers: None,
            expected_subject: None,
            expected_audience: None,
            require_all_audiences: true,
            expected_claims: Map::new(),
        }
    }

    pub fn with_leeway(mut self, leeway_seconds: i64) -> Self {
        self.leeway_seconds = leeway_seconds.max(0);
        self
    }

    pub fn with_issuer(mut self, issuer: impl Into<String>) -> Self {
        self.expected_issuers
            .get_or_insert_with(Vec::new)
            .push(issuer.into());
        self
    }

    pub fn with_subject(mut self, subject: impl Into<String>) -> Self {
        self.expected_subject = Some(subject.into());
        self
    }

    pub fn with_audience(mut self, audience: impl Into<String>) -> Self {
        self.expected_audience
            .get_or_insert_with(Vec::new)
            .push(audience.into());
        self
    }

    pub fn with_claim(mut self, key: impl Into<String>, value: impl Into<Value>) -> Self {
        self.expected_claims.insert(key.into(), value.into());
        self
    }
}

/// Response DTO for `POST /jwt/decode` matching `JwtDecodeResponse.java`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JwtDecodeResponse {
    #[serde(default = "default_status_ok")]
    pub status: u16,
    #[serde(default = "default_message_ok")]
    pub message: String,
    pub valid: bool,
    pub jwt: DecodedJwtContent,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DecodedJwtContent {
    pub header: Map<String, Value>,
    pub payload: Map<String, Value>,
}

/// One JWS signer entry matching `JwsSignerRequest.java`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JwsSignerRequest {
    pub alg: String,
    pub key: String,
    pub password: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_alias: Option<String>,
}

/// Request DTO for `POST /jws/sign` and `POST /jws/sign/add` matching `JwsSignRequest.java`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JwsSignRequest {
    /// Existing JWS (General JSON, Flattened JSON, or Compact string) for `/jws/sign/add`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jws: Option<Value>,
    /// JSON payload to sign (required for `/jws/sign`; required for `/jws/sign/add` when detached).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload: Option<Value>,
    /// Omit `payload` from resulting JWS JSON object.
    #[serde(default)]
    pub detached: bool,
    /// Protected header `typ` value (defaults to `"JWT"` when `None`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub typ: Option<String>,
    pub signers: Vec<JwsSignerRequest>,
}

/// Response DTO for `POST /jws/sign` and `POST /jws/sign/add` matching `JwsSignResponse.java`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JwsSignResponse {
    #[serde(default = "default_status_ok")]
    pub status: u16,
    #[serde(default = "default_message_ok")]
    pub message: String,
    pub jws: Value,
}

impl JwsSignResponse {
    pub fn ok(jws: Value) -> Self {
        Self {
            status: 200,
            message: "OK".to_string(),
            jws,
        }
    }
}

/// Request DTO for `POST /jws/verify` matching `JwsVerifyRequest.java`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JwsVerifyRequest {
    pub jws: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload: Option<Value>,
    #[serde(default)]
    pub revocation_check: HashSet<CertificateRevocation>,
}

/// Per-signer verification info matching `JwsSignerInfo.java`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JwsSignerInfo {
    pub valid: bool,
    pub header: Map<String, Value>,
    pub certificate: CertificateInfo,
}

/// Response DTO for `POST /jws/verify` matching `JwsVerifyResponse.java`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JwsVerifyResponse {
    #[serde(default = "default_status_ok")]
    pub status: u16,
    #[serde(default = "default_message_ok")]
    pub message: String,
    pub valid: bool,
    pub signers: Vec<JwsSignerInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payload: Option<Value>,
}

impl JwsVerifyResponse {
    pub fn ok(valid: bool, signers: Vec<JwsSignerInfo>, payload: Option<Value>) -> Self {
        Self {
            status: 200,
            message: "OK".to_string(),
            valid,
            signers,
            payload,
        }
    }
}
