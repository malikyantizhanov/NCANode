//! Shared application state (`AppState`) holding `NcanodeConfig`, `ServiceBackend`,
//! and pre-rendered home HTML / OpenAPI documents.

use crate::openapi::{render_home_html, render_openapi_json, render_openapi_yaml};
use crate::services::{DefaultServiceBackend, ServiceBackend};
use ncanode_types::{AppError, NcanodeConfig};
use std::sync::Arc;

pub struct AppState {
    pub config: NcanodeConfig,
    pub services: Arc<dyn ServiceBackend>,
    pub version: String,
    pub home_html: Arc<String>,
    pub openapi_json: Arc<String>,
    pub openapi_yaml: Arc<String>,
}

impl AppState {
    pub fn new(config: NcanodeConfig, services: Arc<dyn ServiceBackend>) -> Self {
        Self::with_version(config, services, env!("CARGO_PKG_VERSION"))
    }

    pub fn with_version(
        config: NcanodeConfig,
        services: Arc<dyn ServiceBackend>,
        version: impl Into<String>,
    ) -> Self {
        let version = version.into();
        let home_html = Arc::new(render_home_html(&version));
        let openapi_val = render_openapi_json(&config.swagger_relative_path);
        let openapi_json = Arc::new(
            serde_json::to_string(&openapi_val)
                .unwrap_or_else(|_| "{\"openapi\":\"3.1.0\"}".to_string()),
        );
        let openapi_yaml = Arc::new(render_openapi_yaml(&config.swagger_relative_path));

        Self {
            config,
            services,
            version,
            home_html,
            openapi_json,
            openapi_yaml,
        }
    }

    pub fn with_default_services(config: NcanodeConfig) -> Result<Self, AppError> {
        let backend = DefaultServiceBackend::new(config.clone())?;
        Ok(Self::new(config, Arc::new(backend)))
    }

    /// Maximum HTTP request body bytes derived from `NCANODE_MAX_JSON_STRING_LENGTH`
    /// plus headroom for JSON framing and multi-field envelopes.
    pub fn max_request_body_bytes(&self) -> usize {
        self.config
            .system
            .max_json_string_length
            .saturating_add(4 * 1024 * 1024)
    }
}
