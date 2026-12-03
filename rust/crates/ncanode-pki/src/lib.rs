//! Compact streaming DER CRL index, CA cache, OCSP, TSP, CertificateService, and AdES verifier.

pub mod ades;
pub mod asn1;
pub mod ca;
pub mod cert;
pub mod crl;
pub mod crypto;
pub mod http;
pub mod ocsp;
pub mod tsp;

use ncanode_kalkan::ParsedCert;
use ncanode_types::{AdesLevel, AdesSubIndication, AdesValidationStatus, AppError, TspInfo};

pub use ades::{AdesVerifier, EmbeddedRevocation};
pub use ca::{CaService, CaServiceConfig};
pub use cert::{CertificateService, SbaSignResult, ValidatedCertificate, X509VerificationResult};
pub use crl::{
    CrlFileKey, CrlHeader, CrlIndex, CrlReason, CrlResult, CrlService, CrlServiceConfig, CrlStatus,
    CrlTierConfig, ParsedCrl, RevokedEntry,
};
pub use crypto::{
    CryptoProvider, KalkanCryptoProvider, hashing_algorithm_by_oid, tsp_hash_algorithm_by_sign_oid,
    xades_tsp_imprint_digest_by_sign_oid,
};
pub use http::{
    HttpClientConfig, MAX_CRL_DOWNLOAD_BYTES, MAX_HTTP_RESPONSE_BYTES, PkiHttpClient,
    ReqwestHttpClient, copy_stream_bounded, read_stream_bounded, sha1_hex_upper, url_map,
};
pub use ocsp::{
    OcspCertId, OcspCertStatus, OcspHashAlg, OcspResult, OcspService, OcspServiceConfig,
    OcspSingleResponse, OcspStatus, ParsedBasicOcspResponse, ParsedOcspResponse,
    build_ocsp_cert_id_der, build_ocsp_request, build_ocsp_request_with_alg,
    ensure_full_ocsp_response_der, evaluate_ocsp_response, generate_ocsp_nonce,
    parse_ocsp_response,
};
pub use tsp::{
    ParsedTspResponse, TimeStampTokenDetails, TspService, TspServiceConfig, build_tsp_request,
    generate_tsp_nonce_u64, parse_tsp_response, validate_tsp_response, verify_tsp_cms_signature,
    verify_tsp_token,
};

#[derive(Debug, Clone)]
pub struct AdesValidationData {
    pub certificates: Vec<ParsedCert>,
    pub crls_der: Vec<Vec<u8>>,
    pub ocsps_der: Vec<Vec<u8>>,
}

impl AdesValidationData {
    pub fn has_revocation(&self) -> bool {
        !self.crls_der.is_empty() || !self.ocsps_der.is_empty()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RevocationOutcome {
    Good,
    RevokedBeforeSigning,
    RevokedAfterSigning,
    Unknown,
    Missing,
    Skipped,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdesSignatureReport {
    pub status: AdesValidationStatus,
    pub sub_indication: Option<AdesSubIndication>,
    pub message: String,
}

impl AdesSignatureReport {
    pub fn is_valid(&self) -> bool {
        self.status == AdesValidationStatus::VALID
    }
}

pub fn detect_ades_level(
    has_verified_timestamp: bool,
    has_validation_data: bool,
    has_archive_timestamp: bool,
) -> AdesLevel {
    if has_archive_timestamp {
        AdesLevel::LTA
    } else if has_validation_data {
        AdesLevel::LT
    } else if has_verified_timestamp {
        AdesLevel::T
    } else {
        AdesLevel::B
    }
}

#[derive(Debug, Clone)]
pub struct ParsedTspToken {
    pub der: Vec<u8>,
    pub info: TspInfo,
    pub imprint_alg_oid: String,
    pub imprint_digest: Vec<u8>,
    pub tsa_certs: Vec<ParsedCert>,
}

pub fn parse_tsp_token(der: &[u8]) -> Result<ParsedTspToken, AppError> {
    tsp::parse_tsp_token_impl(der)
}
