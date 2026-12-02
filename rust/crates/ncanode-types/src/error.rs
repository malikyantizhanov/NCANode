//! Domain error types matching `ApplicationException` (`ClientException`, `KeyException`, `ServerException`).

use crate::response::ErrorResponse;
use thiserror::Error;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum AppError {
    #[error("{message}")]
    Client {
        message: String,
        details: Option<String>,
    },
    #[error("{message}")]
    Key {
        message: String,
        details: Option<String>,
    },
    #[error("{message}")]
    Server {
        message: String,
        details: Option<String>,
    },
}

impl AppError {
    pub fn client(message: impl Into<String>) -> Self {
        Self::Client {
            message: message.into(),
            details: None,
        }
    }

    pub fn client_with_details(message: impl Into<String>, details: impl Into<String>) -> Self {
        Self::Client {
            message: message.into(),
            details: Some(details.into()),
        }
    }

    pub fn key(message: impl Into<String>) -> Self {
        Self::Key {
            message: message.into(),
            details: None,
        }
    }

    pub fn key_with_details(message: impl Into<String>, details: impl Into<String>) -> Self {
        Self::Key {
            message: message.into(),
            details: Some(details.into()),
        }
    }

    pub fn server(message: impl Into<String>) -> Self {
        Self::Server {
            message: message.into(),
            details: None,
        }
    }

    pub fn server_with_details(message: impl Into<String>, details: impl Into<String>) -> Self {
        Self::Server {
            message: message.into(),
            details: Some(details.into()),
        }
    }

    pub fn with_details(mut self, new_details: impl Into<String>) -> Self {
        let val = Some(new_details.into());
        match &mut self {
            Self::Client { details, .. }
            | Self::Key { details, .. }
            | Self::Server { details, .. } => *details = val,
        }
        self
    }

    pub fn status_code(&self) -> u16 {
        match self {
            Self::Client { .. } | Self::Key { .. } => 400,
            Self::Server { .. } => 500,
        }
    }

    pub fn message(&self) -> &str {
        match self {
            Self::Client { message, .. }
            | Self::Key { message, .. }
            | Self::Server { message, .. } => message.as_str(),
        }
    }

    pub fn details(&self) -> Option<&str> {
        match self {
            Self::Client { details, .. }
            | Self::Key { details, .. }
            | Self::Server { details, .. } => details.as_deref(),
        }
    }

    pub fn to_error_response(&self, detailed_errors: bool) -> ErrorResponse {
        ErrorResponse {
            status: self.status_code(),
            message: self.message().to_string(),
            details: if detailed_errors {
                self.details().map(str::to_string)
            } else {
                None
            },
        }
    }
}
