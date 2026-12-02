//! Incremental PDF signing, ByteRange verification, and PAdES B / T / LT / LTA (`/DSS`, `/VRI`, `/DocTimeStamp`).

use ncanode_types::AppError;

pub fn verify_pdf_placeholder(_pdf_bytes: &[u8]) -> Result<(), AppError> {
    Err(AppError::server("ncanode-pdf::verify_pdf_placeholder pending implementation"))
}
