//! ETSI AdES profile levels, validation status, sub-indications, and format-neutral LT material.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum AdesLevel {
    B,
    T,
    LT,
    LTA,
}

impl AdesLevel {
    pub const fn ordinal(self) -> u8 {
        match self {
            Self::B => 0,
            Self::T => 1,
            Self::LT => 2,
            Self::LTA => 3,
        }
    }

    pub const fn is_at_least(self, other: Self) -> bool {
        self.ordinal() >= other.ordinal()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AdesValidationStatus {
    VALID,
    INVALID,
    INDETERMINATE,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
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

/// Format-neutral DER material for AdES-LT (`kz.ncanode.dto.ades.AdesValidationData`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AdesValidationMaterial {
    pub certificates: Vec<Vec<u8>>,
    pub crls: Vec<Vec<u8>>,
    pub ocsps: Vec<Vec<u8>>,
}

impl AdesValidationMaterial {
    pub fn has_revocation(&self) -> bool {
        !self.crls.is_empty() || !self.ocsps.is_empty()
    }
}
