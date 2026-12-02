//! CMS SignedData and CAdES B / T / LT / LTA signing, extension, extraction, and verification.

use ncanode_types::AppError;

pub fn extract_cms_data(_cms_base64: &str) -> Result<Vec<u8>, AppError> {
    Err(AppError::server("ncanode-cms::extract_cms_data pending implementation"))
}
