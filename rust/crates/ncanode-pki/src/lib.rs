//! Compact streaming DER CRL index, CA cache, OCSP, TSP, CertificateService, and AdES verifier.

use chrono::{DateTime, Utc};
use ncanode_kalkan::ParsedCert;
use ncanode_types::{AdesLevel, AdesSubIndication, AdesValidationStatus, AppError, TspInfo};

#[derive(Debug, Clone)]
pub struct AdesValidationData {
    pub certificates: Vec<ParsedCert>,
    pub crls_der: Vec<Vec<u8>>,
    pub ocsps_der: Vec<Vec<u8>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RevocationOutcome {
    Good,
    RevokedBeforeSigning,
    RevokedAfterSigning,
    Unknown,
    Missing,
    Skipped,
}

#[derive(Debug, Clone)]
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

pub fn parse_tsp_token(_der: &[u8]) -> Result<ParsedTspToken, AppError> {
    Err(AppError::server("ncanode-pki::parse_tsp_token pending implementation"))
}
