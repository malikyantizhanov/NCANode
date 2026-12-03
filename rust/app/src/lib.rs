//! Pure-Rust NCANode HTTP server library (`axum` + `NcanodeConfig` + `ServiceBackend`).

pub mod bench;
pub mod error;
pub mod openapi;
pub mod router;
pub mod services;
pub mod state;

pub use error::{ApiError, ValidJson};
pub use openapi::{banner, render_home_html, render_openapi_json, render_openapi_yaml};
pub use router::build_router;
pub use services::{DefaultServiceBackend, ServiceBackend, ServiceFuture};
pub use state::AppState;

#[cfg(test)]
mod tests {
    use crate::error::find_oversized_json_string;
    use crate::services::{base64_decode_stripped, base64_encode};

    #[test]
    fn base64_roundtrip_and_whitespace_stripping() {
        for sample in [
            &b""[..],
            b"a",
            b"ab",
            b"abc",
            b"lol_kek",
            b"NCANode pure Rust 3.0.0",
        ] {
            let enc = base64_encode(sample);
            let with_ws = format!("  {enc}\n\t ");
            assert_eq!(base64_decode_stripped(&with_ws).unwrap(), sample);
        }
        assert!(base64_decode_stripped("!!!invalid!!!").is_err());
    }

    #[test]
    fn json_string_length_scanner_handles_escapes_and_utf8() {
        let payload = r#"{"a":"12345","b":"hello\nworld","c":"Қазақстан"}"#.as_bytes();
        // "hello\nworld" has 11 chars; "Қазақстан" has 9 Unicode scalar values
        assert_eq!(find_oversized_json_string(payload, 11), None);
        assert_eq!(find_oversized_json_string(payload, 10), Some(11));
    }
}
