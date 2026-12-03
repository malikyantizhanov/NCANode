//! Exact user-facing error message constants matching `kz.ncanode.constants.MessageConstants`
//! and domain exceptions (`WarmupException`, `NoSignaturesFoundException`).

pub const KEY_INVALID_BASE64: &str =
    "Key reading error: Invalid Base64 format. Key must be in valid Base64 format.";
pub const KEY_INVALID_FORMAT: &str = "Key reading error: Invalid format.";
pub const KEY_INVALID_PASSWORD: &str = "Key reading error: Password incorrect.";
pub const KEY_UNKNOWN_ERROR: &str = "Key reading error: Unknown error. Please see logs.";
pub const KEY_ENGINE_ERROR: &str = "Key reading error: Engine error. Please see logs.";
pub const KEY_ALIASES_NOT_FOUND: &str = "Key reading error: Key does not have aliases.";
pub const KEY_ALIAS_NOT_FOUND_FMT: &str = "Key reading error: Key does not have '%s' alias";
pub const KEY_CANT_EXTRACT_PRIVATE_KEY: &str = "Key reading error: Cannot extract private key.";
pub const KEY_CANT_EXTRACT_CERTIFICATE: &str = "Key reading error: Cannot extract certificate.";
pub const CERT_INVALID_FMT: &str = "[%d]: Invalid certificate given.";

pub const WARMUP_NOT_READY: &str =
    "Service is warming up: CA certificate and CRL caches are not ready yet. Try again shortly.";
pub const PDF_NO_SIGNATURES: &str = "PDF document contains no digital signatures";

pub fn key_alias_not_found(alias: &str) -> String {
    format!("Key reading error: Key does not have '{alias}' alias")
}

pub fn cert_invalid(index: usize) -> String {
    format!("[{index}]: Invalid certificate given.")
}
