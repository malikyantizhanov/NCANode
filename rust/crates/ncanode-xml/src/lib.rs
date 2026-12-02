//! XML Canonicalization (C14N / Exc-C14N), XMLDSig, XAdES B / T / LT / LTA, and SOAP WSSE.

use ncanode_types::AppError;

pub fn canonicalize_exclusive(_xml: &str) -> Result<Vec<u8>, AppError> {
    Err(AppError::server("ncanode-xml::canonicalize_exclusive pending implementation"))
}
