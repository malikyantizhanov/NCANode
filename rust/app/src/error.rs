//! Centralized HTTP error formatting (`ExceptionHandlerControllerAdvice.java`),
//! `ValidJson<T>` request extractor (`@Valid @RequestBody`), and `NCANODE_MAX_JSON_STRING_LENGTH` enforcement.

use crate::state::AppState;
use axum::Json;
use axum::body::to_bytes;
use axum::extract::{FromRequest, Request};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use ncanode_types::{AppError, ErrorResponse, ValidateRequest, messages};
use serde::de::DeserializeOwned;
use std::sync::Arc;

#[derive(Debug)]
pub enum ApiError {
    App {
        error: AppError,
        detailed_errors: bool,
    },
    NotFound {
        message: String,
        details: Option<String>,
        detailed_errors: bool,
    },
    ServiceUnavailable {
        message: String,
    },
    BadRequest {
        message: String,
        details: Option<String>,
        detailed_errors: bool,
    },
}

impl ApiError {
    pub fn from_app(error: AppError, detailed_errors: bool) -> Self {
        // Mirror Java's `NoSignaturesFoundException` (HTTP 404) when returned by `ncanode-pdf`.
        if error.message() == messages::PDF_NO_SIGNATURES {
            return Self::NotFound {
                message: error.message().to_string(),
                details: error.details().map(str::to_string),
                detailed_errors,
            };
        }
        Self::App {
            error,
            detailed_errors,
        }
    }

    pub fn not_found(
        message: impl Into<String>,
        details: Option<String>,
        detailed_errors: bool,
    ) -> Self {
        Self::NotFound {
            message: message.into(),
            details,
            detailed_errors,
        }
    }

    pub fn warmup() -> Self {
        Self::ServiceUnavailable {
            message: messages::WARMUP_NOT_READY.to_string(),
        }
    }

    pub fn bad_request(
        message: impl Into<String>,
        details: Option<String>,
        detailed_errors: bool,
    ) -> Self {
        Self::BadRequest {
            message: message.into(),
            details,
            detailed_errors,
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, body) = match self {
            Self::App {
                error,
                detailed_errors,
            } => {
                let code = StatusCode::from_u16(error.status_code())
                    .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
                (code, error.to_error_response(detailed_errors))
            }
            Self::NotFound {
                message,
                details,
                detailed_errors,
            } => (
                StatusCode::NOT_FOUND,
                ErrorResponse::new(404, message, detailed_errors.then_some(details).flatten()),
            ),
            Self::ServiceUnavailable { message } => (
                StatusCode::SERVICE_UNAVAILABLE,
                ErrorResponse::new(503, message, None),
            ),
            Self::BadRequest {
                message,
                details,
                detailed_errors,
            } => (
                StatusCode::BAD_REQUEST,
                ErrorResponse::new(400, message, detailed_errors.then_some(details).flatten()),
            ),
        };
        (status, Json(body)).into_response()
    }
}

/// Validated JSON body extractor enforcing:
/// 1. `NCANODE_MAX_JSON_STRING_LENGTH` (`JacksonConfiguration` `StreamReadConstraints.maxStringLength`)
/// 2. Jackson-compatible JSON deserialization returning `ErrorResponse` (400) on malformed JSON
/// 3. `@Valid` (`ValidateRequest::validate`) returning `ErrorResponse` (400) on empty/null required fields
pub struct ValidJson<T>(pub T);

impl<T> FromRequest<Arc<AppState>> for ValidJson<T>
where
    T: DeserializeOwned + ValidateRequest,
{
    type Rejection = ApiError;

    async fn from_request(req: Request, state: &Arc<AppState>) -> Result<Self, Self::Rejection> {
        let detailed = state.config.system.detailed_errors;
        let max_str_len = state.config.system.max_json_string_length;
        let max_body_bytes = state.max_request_body_bytes();

        let bytes = to_bytes(req.into_body(), max_body_bytes)
            .await
            .map_err(|err| {
                ApiError::bad_request(
                    format!("Invalid request body: {err}"),
                    Some(err.to_string()),
                    detailed,
                )
            })?;

        // Zero-cost fast path: a JSON string inside `bytes` (including surrounding quotes) cannot
        // exceed `max_str_len` unless `bytes.len() > max_str_len + 1`.
        if bytes.len() > max_str_len.saturating_add(1)
            && let Some(actual_len) = find_oversized_json_string(&bytes, max_str_len)
        {
            let msg = format!(
                "String value length ({actual_len}) exceeds the maximum allowed ({max_str_len})"
            );
            return Err(ApiError::bad_request(msg.clone(), Some(msg), detailed));
        }

        let value: T = serde_json::from_slice(&bytes).map_err(|err| {
            ApiError::bad_request(
                format!("JSON parse error: {err}"),
                Some(err.to_string()),
                detailed,
            )
        })?;

        value
            .validate()
            .map_err(|err| ApiError::from_app(err, detailed))?;

        Ok(Self(value))
    }
}

/// Zero-allocation linear scan checking if any JSON string literal's decoded character length
/// exceeds `max_chars` (mirrors Jackson's `StreamReadConstraints.maxStringLength`).
pub fn find_oversized_json_string(bytes: &[u8], max_chars: usize) -> Option<usize> {
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'"' {
            i += 1;
            let mut char_count = 0usize;
            while i < bytes.len() {
                let b = bytes[i];
                if b == b'"' {
                    i += 1;
                    break;
                }
                if b == b'\\' {
                    i += 1;
                    if i >= bytes.len() {
                        break;
                    }
                    if bytes[i] == b'u' {
                        // `\uXXXX` represents 1 UTF-16 code unit
                        i = (i + 5).min(bytes.len());
                    } else {
                        i += 1;
                    }
                    char_count += 1;
                } else {
                    // Count UTF-8 leading bytes (not continuation bytes `0b10xx_xxxx`)
                    if (b & 0b1100_0000) != 0b1000_0000 {
                        char_count += 1;
                    }
                    i += 1;
                }
            }
            if char_count > max_chars {
                return Some(char_count);
            }
        } else {
            i += 1;
        }
    }
    None
}
