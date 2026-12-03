//! Full environment & `application.yml` configuration (`NCANODE_*`, `PORT`, `SWAGGER_RELATIVE_PATH`).

use crate::dto::HttpProxyConfig;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::time::Duration;

pub const DEFAULT_PORT: u16 = 14579;
pub const DEFAULT_CACHE_DIR: &str = "./cache";
pub const DEFAULT_MAX_JSON_STRING_LENGTH: usize = 31_457_280;

pub const DEFAULT_CRL_URLS: &str =
    "http://crl.pki.gov.kz/nca_rsa_2022.crl http://crl.pki.gov.kz/nca_gost_2022.crl";
pub const DEFAULT_CRL_DELTA_URLS: &str =
    "http://crl.pki.gov.kz/nca_d_rsa_2022.crl http://crl.pki.gov.kz/nca_d_gost_2022.crl";
pub const DEFAULT_CRL_TTL_MINUTES: u64 = 1440;
pub const DEFAULT_CRL_DELTA_TTL_MINUTES: u64 = 60;

pub const DEFAULT_CA_URLS: &str = "http://pki.gov.kz/cert/nca_rsa.crt http://pki.gov.kz/cert/nca_gost.crt http://pki.gov.kz/cert/root_gost_2022.cer http://root.gov.kz/cert/root_gost_2020.cer http://root.gov.kz/cert/root_rsa_2020.cer http://pki.gov.kz/cert/nca_gost_2022.cer";
pub const DEFAULT_CA_TTL_MINUTES: u64 = 1440;

pub const DEFAULT_CA_CRL_URLS: &str = "http://crl.root.gov.kz/gost.crl http://crl.root.gov.kz/rsa.crl http://crl.root.gov.kz/gost2020.crl http://crl.root.gov.kz/rsa2020.crl";
pub const DEFAULT_CA_CRL_TTL_MINUTES: u64 = 1440;

pub const DEFAULT_OCSP_URL: &str = "http://ocsp.pki.gov.kz/";
pub const DEFAULT_TSP_URL: &str = "http://tsp.pki.gov.kz/";
pub const DEFAULT_TSP_RETRIES: u32 = 3;

pub const DEFAULT_HTTP_CONNECTION_TTL_SECS: u64 = 10;
pub const DEFAULT_HTTP_CONNECT_TIMEOUT_SECS: u64 = 10;
pub const DEFAULT_HTTP_SOCKET_TIMEOUT_SECS: u64 = 30;
pub const DEFAULT_HTTP_CONN_REQUEST_TIMEOUT_SECS: u64 = 10;
pub const DEFAULT_HTTP_MAX_CONNECTIONS: usize = 50;
pub const DEFAULT_HTTP_MAX_CONNECTIONS_PER_ROUTE: usize = 20;

pub const DEFAULT_TRACING_EXCLUDED_PATHS: &[&str] = &[
    "/actuator/**",
    "/swagger-ui/**",
    "/v3/api-docs/**",
    "/favicon.ico",
];
pub const DEFAULT_TRACING_SERVICE_NAME: &str = "NCANode";
pub const DEFAULT_TRACING_SAMPLING: f64 = 1.0;
pub const DEFAULT_TRACING_ENDPOINT: &str = "http://localhost:4318/v1/traces";
pub const DEFAULT_TRACING_TIMEOUT: &str = "10s";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NcanodeConfig {
    pub port: u16,
    pub system: SystemConfig,
    pub crl: CrlConfig,
    pub ca: CaConfig,
    pub ocsp: OcspConfig,
    pub tsp: TspConfig,
    pub http_client: HttpClientConfig,
    pub tracing: TracingConfig,
    pub swagger_relative_path: String,
}

impl Default for NcanodeConfig {
    fn default() -> Self {
        Self::from_lookup(|_| None)
    }
}

impl NcanodeConfig {
    /// Reads all `NCANODE_*`, `PORT`, and `SWAGGER_RELATIVE_PATH` environment variables
    /// with exact defaults from `src/main/resources/application.yml`.
    pub fn from_env() -> Self {
        Self::from_lookup(|key| std::env::var(key).ok())
    }

    /// Deterministic lookup constructor (avoids `unsafe` `std::env::set_var` in Rust 2024 tests).
    pub fn from_lookup<F>(get: F) -> Self
    where
        F: Fn(&str) -> Option<String>,
    {
        let port = env_parse::<u16>(&get, "NCANODE_PORT")
            .or_else(|| env_parse::<u16>(&get, "PORT"))
            .unwrap_or(DEFAULT_PORT);

        let system = SystemConfig {
            detailed_errors: env_bool(&get, "NCANODE_DEBUG", false),
            cache_dir: env_string(&get, "NCANODE_CACHE_DIR", DEFAULT_CACHE_DIR),
            max_json_string_length: env_parse::<usize>(&get, "NCANODE_MAX_JSON_STRING_LENGTH")
                .unwrap_or(DEFAULT_MAX_JSON_STRING_LENGTH),
        };

        let crl = CrlConfig {
            enabled: env_bool(&get, "NCANODE_CRL_ENABLED", true),
            ttl: env_parse::<u64>(&get, "NCANODE_CRL_TTL").unwrap_or(DEFAULT_CRL_TTL_MINUTES),
            url: env_string(&get, "NCANODE_CRL_URL", DEFAULT_CRL_URLS),
            delta: CrlDeltaConfig {
                enabled: env_bool(&get, "NCANODE_CRL_DELTA_ENABLED", true),
                url: env_string(&get, "NCANODE_CRL_DELTA_URL", DEFAULT_CRL_DELTA_URLS),
                ttl: env_parse::<u64>(&get, "NCANODE_CRL_DELTA_TTL")
                    .unwrap_or(DEFAULT_CRL_DELTA_TTL_MINUTES),
            },
        };

        let ca = CaConfig {
            enabled: env_bool(&get, "NCANODE_CA_ENABLED", true),
            url: env_string(&get, "NCANODE_CA_URL", DEFAULT_CA_URLS),
            ttl: env_parse::<u64>(&get, "NCANODE_CA_TTL").unwrap_or(DEFAULT_CA_TTL_MINUTES),
            crl: CrlConfig {
                enabled: env_bool(&get, "NCANODE_CA_CRL_ENABLED", true),
                ttl: env_parse::<u64>(&get, "NCANODE_CA_CRL_TTL")
                    .unwrap_or(DEFAULT_CA_CRL_TTL_MINUTES),
                url: env_string(&get, "NCANODE_CA_CRL_URL", DEFAULT_CA_CRL_URLS),
                delta: CrlDeltaConfig {
                    enabled: env_bool(&get, "NCANODE_CA_CRL_DELTA_ENABLED", false),
                    url: env_string(&get, "NCANODE_CA_CRL_DELTA_URL", ""),
                    ttl: env_parse::<u64>(&get, "NCANODE_CA_CRL_DELTA_TTL").unwrap_or(0),
                },
            },
        };

        let ocsp = OcspConfig {
            url: env_string(&get, "NCANODE_OCSP_URL", DEFAULT_OCSP_URL),
        };

        let tsp = TspConfig {
            url: env_string(&get, "NCANODE_TSP_URL", DEFAULT_TSP_URL),
            retries: env_parse::<u32>(&get, "NCANODE_TSP_RETRIES")
                .unwrap_or(DEFAULT_TSP_RETRIES)
                .max(1),
        };

        let http_client = HttpClientConfig {
            connection_ttl: env_parse::<u64>(&get, "NCANODE_HTTP_CLIENT_CONNECTION_TTL")
                .unwrap_or(DEFAULT_HTTP_CONNECTION_TTL_SECS),
            connect_timeout: env_parse::<u64>(&get, "NCANODE_HTTP_CLIENT_CONNECT_TIMEOUT")
                .unwrap_or(DEFAULT_HTTP_CONNECT_TIMEOUT_SECS),
            socket_timeout: env_parse::<u64>(&get, "NCANODE_HTTP_CLIENT_SOCKET_TIMEOUT")
                .unwrap_or(DEFAULT_HTTP_SOCKET_TIMEOUT_SECS),
            connection_request_timeout: env_parse::<u64>(
                &get,
                "NCANODE_HTTP_CLIENT_CONNECTION_REQUEST_TIMEOUT",
            )
            .unwrap_or(DEFAULT_HTTP_CONN_REQUEST_TIMEOUT_SECS),
            max_connections: env_parse::<usize>(&get, "NCANODE_HTTP_CLIENT_MAX_CONNECTIONS")
                .unwrap_or(DEFAULT_HTTP_MAX_CONNECTIONS),
            max_connections_per_route: env_parse::<usize>(
                &get,
                "NCANODE_HTTP_CLIENT_MAX_CONNECTIONS_PER_ROUTE",
            )
            .unwrap_or(DEFAULT_HTTP_MAX_CONNECTIONS_PER_ROUTE),
            user_agent: env_string(&get, "NCANODE_HTTP_CLIENT_USER_AGENT", ""),
            proxy: HttpProxyConfig {
                url: env_string(&get, "NCANODE_PROXY_URL", ""),
                username: env_string(&get, "NCANODE_PROXY_USERNAME", ""),
                password: env_string(&get, "NCANODE_PROXY_PASSWORD", ""),
            },
        };

        let excluded_paths = match get("NCANODE_TRACING_EXCLUDED_PATHS") {
            Some(raw) => raw
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect(),
            None => DEFAULT_TRACING_EXCLUDED_PATHS
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
        };

        let tracing = TracingConfig {
            enabled: env_bool(&get, "NCANODE_TRACING_ENABLED", false),
            service_name: env_string(
                &get,
                "NCANODE_TRACING_SERVICE_NAME",
                DEFAULT_TRACING_SERVICE_NAME,
            ),
            sampling: env_parse::<f64>(&get, "NCANODE_TRACING_SAMPLING")
                .unwrap_or(DEFAULT_TRACING_SAMPLING)
                .clamp(0.0, 1.0),
            endpoint: env_string(&get, "NCANODE_TRACING_ENDPOINT", DEFAULT_TRACING_ENDPOINT),
            timeout: env_string(&get, "NCANODE_TRACING_TIMEOUT", DEFAULT_TRACING_TIMEOUT),
            excluded_paths,
        };

        let swagger_relative_path = env_string(&get, "SWAGGER_RELATIVE_PATH", "");

        Self {
            port,
            system,
            crl,
            ca,
            ocsp,
            tsp,
            http_client,
            tracing,
            swagger_relative_path,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemConfig {
    pub detailed_errors: bool,
    pub cache_dir: String,
    pub max_json_string_length: usize,
}

impl Default for SystemConfig {
    fn default() -> Self {
        Self {
            detailed_errors: false,
            cache_dir: DEFAULT_CACHE_DIR.to_string(),
            max_json_string_length: DEFAULT_MAX_JSON_STRING_LENGTH,
        }
    }
}

impl SystemConfig {
    pub fn cache_path(&self) -> PathBuf {
        PathBuf::from(&self.cache_dir)
    }

    pub fn cache_subdir(&self, subdir: &str) -> PathBuf {
        PathBuf::from(&self.cache_dir).join(subdir)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CrlDeltaConfig {
    pub enabled: bool,
    pub url: String,
    pub ttl: u64,
}

impl CrlDeltaConfig {
    pub fn urls(&self) -> Vec<String> {
        split_whitespace_urls(&self.url)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CrlConfig {
    pub enabled: bool,
    pub ttl: u64,
    pub url: String,
    pub delta: CrlDeltaConfig,
}

impl CrlConfig {
    pub fn urls(&self) -> Vec<String> {
        split_whitespace_urls(&self.url)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CaConfig {
    pub enabled: bool,
    pub url: String,
    pub ttl: u64,
    pub crl: CrlConfig,
}

impl CaConfig {
    pub fn urls(&self) -> Vec<String> {
        split_whitespace_urls(&self.url)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OcspConfig {
    pub url: String,
}

impl OcspConfig {
    pub fn urls(&self) -> Vec<String> {
        split_whitespace_urls(&self.url)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TspConfig {
    pub url: String,
    pub retries: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpClientConfig {
    pub connection_ttl: u64,
    pub connect_timeout: u64,
    pub socket_timeout: u64,
    pub connection_request_timeout: u64,
    pub max_connections: usize,
    pub max_connections_per_route: usize,
    pub user_agent: String,
    pub proxy: HttpProxyConfig,
}

impl HttpClientConfig {
    pub fn effective_user_agent(&self) -> String {
        if self.user_agent.trim().is_empty() {
            format!("NCANode/{}", env!("CARGO_PKG_VERSION"))
        } else {
            self.user_agent.clone()
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TracingConfig {
    pub enabled: bool,
    pub service_name: String,
    pub sampling: f64,
    pub endpoint: String,
    pub timeout: String,
    pub excluded_paths: Vec<String>,
}

impl TracingConfig {
    pub fn timeout_duration(&self) -> Duration {
        parse_duration_str(&self.timeout).unwrap_or(Duration::from_secs(10))
    }

    /// Mirrors `TracingConfiguration.excludedPathsObservationPredicate()` using Spring `AntPathMatcher` rules.
    pub fn is_path_excluded(&self, path: &str) -> bool {
        self.excluded_paths
            .iter()
            .any(|pattern| ant_path_matches(pattern, path))
    }
}

pub fn split_whitespace_urls(raw: &str) -> Vec<String> {
    raw.split_whitespace().map(str::to_string).collect()
}

/// Spring `AntPathMatcher`-compatible matcher for URL paths (`?`, `*`, `**`).
pub fn ant_path_matches(pattern: &str, path: &str) -> bool {
    let pat_segs: Vec<&str> = pattern.trim_matches('/').split('/').collect();
    let path_segs: Vec<&str> = path.trim_matches('/').split('/').collect();
    let pat_slice = if pattern.trim_matches('/').is_empty() {
        &[][..]
    } else {
        &pat_segs[..]
    };
    let path_slice = if path.trim_matches('/').is_empty() {
        &[][..]
    } else {
        &path_segs[..]
    };
    match_segments(pat_slice, path_slice)
}

fn match_segments(pat: &[&str], path: &[&str]) -> bool {
    if pat.is_empty() {
        return path.is_empty();
    }
    if pat[0] == "**" {
        if match_segments(&pat[1..], path) {
            return true;
        }
        if !path.is_empty() && match_segments(pat, &path[1..]) {
            return true;
        }
        return false;
    }
    if path.is_empty() {
        return pat.iter().all(|s| *s == "**");
    }
    match_segment_glob(pat[0].as_bytes(), path[0].as_bytes())
        && match_segments(&pat[1..], &path[1..])
}

fn match_segment_glob(pat: &[u8], text: &[u8]) -> bool {
    if pat.is_empty() {
        return text.is_empty();
    }
    match pat[0] {
        b'*' => {
            match_segment_glob(&pat[1..], text)
                || (!text.is_empty() && match_segment_glob(pat, &text[1..]))
        }
        b'?' => !text.is_empty() && match_segment_glob(&pat[1..], &text[1..]),
        ch => !text.is_empty() && ch == text[0] && match_segment_glob(&pat[1..], &text[1..]),
    }
}

pub fn parse_duration_str(raw: &str) -> Option<Duration> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if let Some(ms) = s.strip_suffix("ms") {
        return ms.trim().parse::<u64>().ok().map(Duration::from_millis);
    }
    if let Some(secs) = s.strip_suffix('s') {
        return secs.trim().parse::<u64>().ok().map(Duration::from_secs);
    }
    if let Some(mins) = s.strip_suffix('m') {
        return mins
            .trim()
            .parse::<u64>()
            .ok()
            .map(|m| Duration::from_secs(m.saturating_mul(60)));
    }
    s.parse::<u64>().ok().map(Duration::from_secs)
}

fn env_string<F>(get: &F, key: &str, default: &str) -> String
where
    F: Fn(&str) -> Option<String>,
{
    get(key).unwrap_or_else(|| default.to_string())
}

fn env_parse<T>(get: &impl Fn(&str) -> Option<String>, key: &str) -> Option<T>
where
    T: std::str::FromStr,
{
    get(key).and_then(|v| {
        let trimmed = v.trim();
        if trimmed.is_empty() {
            None
        } else {
            trimmed.parse::<T>().ok()
        }
    })
}

fn env_bool(get: &impl Fn(&str) -> Option<String>, key: &str, default: bool) -> bool {
    match get(key) {
        Some(v) => match v.trim().to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" | "on" => true,
            "false" | "0" | "no" | "off" => false,
            _ => default,
        },
        None => default,
    }
}
