//! Bounded HTTP response reading, atomic `.part` file downloads, and SHA-1 URL mapping (`Util.java` parity).

use std::collections::BTreeMap;
use std::future::Future;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use ncanode_types::AppError;
use sha1::{Digest as _, Sha1};

/// Maximum response body size for OCSP, TSP, and CA downloads (`8 MiB`, matching `Util.MAX_HTTP_RESPONSE_BYTES`).
pub const MAX_HTTP_RESPONSE_BYTES: usize = 8 << 20;

/// Maximum response body size for CRL downloads (`128 MiB`, matching `Util.MAX_CRL_DOWNLOAD_BYTES`).
pub const MAX_CRL_DOWNLOAD_BYTES: usize = 128 << 20;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Computes uppercase SHA-1 hex string of UTF-8 `data`, matching `Util.sha1(String)` in Java 1:1.
pub fn sha1_hex_upper(data: &str) -> String {
    let digest = Sha1::digest(data.as_bytes());
    hex::encode_upper(digest)
}

/// Splits whitespace-separated URLs and maps `sha1_hex_upper(url) -> url`, matching `Util.urlMap`.
pub fn url_map(urls_str: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for raw in urls_str.split_whitespace() {
        if let Ok(parsed) = reqwest::Url::parse(raw) {
            let normalized = parsed.to_string();
            map.insert(sha1_hex_upper(&normalized), normalized);
        } else {
            tracing::warn!("Cannot parse url '{raw}'");
        }
    }
    map
}

/// Reads an `std::io::Read` body into memory up to `max_bytes`, rejecting declared `Content-Length > max_bytes`
/// before reading a single byte (matching `Util.readEntityBounded`).
pub fn read_stream_bounded<R: Read>(
    declared_content_length: Option<u64>,
    mut reader: R,
    max_bytes: usize,
) -> Result<Vec<u8>, AppError> {
    if let Some(len) = declared_content_length
        && len > max_bytes as u64
    {
        return Err(AppError::server(format!(
            "Response too large: Content-Length {len} > limit {max_bytes}"
        )));
    }

    let cap = declared_content_length
        .map(|l| (l as usize).min(max_bytes))
        .unwrap_or(4096.min(max_bytes));
    let mut out = Vec::with_capacity(cap);
    let mut buf = [0u8; 16 * 1024];

    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|e| AppError::server(format!("HTTP stream read error: {e}")))?;
        if n == 0 {
            break;
        }
        if out.len() + n > max_bytes {
            return Err(AppError::server(format!(
                "Response too large: exceeded limit {max_bytes} bytes"
            )));
        }
        out.extend_from_slice(&buf[..n]);
    }

    Ok(out)
}

/// Streams an `std::io::Read` body to `writer` using a fixed 64 KiB stack buffer, aborting immediately if
/// `total > max_bytes` or declared `Content-Length > max_bytes` (matching `Util.copyEntityBounded`).
pub fn copy_stream_bounded<R: Read, W: Write>(
    declared_content_length: Option<u64>,
    mut reader: R,
    mut writer: W,
    max_bytes: usize,
) -> Result<u64, AppError> {
    if let Some(len) = declared_content_length
        && len > max_bytes as u64
    {
        return Err(AppError::server(format!(
            "Response too large: Content-Length {len} > limit {max_bytes}"
        )));
    }

    let mut buf = vec![0u8; 64 * 1024];
    let mut total: u64 = 0;

    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|e| AppError::server(format!("HTTP stream read error: {e}")))?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if total > max_bytes as u64 {
            return Err(AppError::server(format!(
                "Response too large: exceeded limit {max_bytes} bytes"
            )));
        }
        writer
            .write_all(&buf[..n])
            .map_err(|e| AppError::server(format!("Cache file write error: {e}")))?;
    }

    Ok(total)
}

/// Boxed async future alias for `PkiHttpClient` trait methods.
pub type HttpFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, AppError>> + Send + 'a>>;

/// Abstract HTTP transport for OCSP, TSP, CA, and CRL operations (enables deterministic offline tests).
pub trait PkiHttpClient: Send + Sync {
    /// Performs an HTTP GET and downloads the response atomically to `target_path` with `max_bytes` bound.
    fn get_to_file<'a>(
        &'a self,
        url: &'a str,
        target_path: &'a Path,
        max_bytes: usize,
    ) -> HttpFuture<'a, u64>;

    /// Performs an HTTP POST with raw DER body and `content_type`, reading the response up to `max_bytes`.
    fn post_bytes<'a>(
        &'a self,
        url: &'a str,
        content_type: &'a str,
        body: &'a [u8],
        max_bytes: usize,
    ) -> HttpFuture<'a, (u16, Vec<u8>)>;
}

/// Configuration options for `ReqwestHttpClient`.
#[derive(Debug, Clone)]
pub struct HttpClientConfig {
    pub connect_timeout: Duration,
    pub request_timeout: Duration,
    pub user_agent: Option<String>,
    pub proxy_url: Option<String>,
    pub proxy_username: Option<String>,
    pub proxy_password: Option<String>,
}

impl Default for HttpClientConfig {
    fn default() -> Self {
        Self {
            connect_timeout: Duration::from_secs(10),
            request_timeout: Duration::from_secs(30),
            user_agent: None,
            proxy_url: None,
            proxy_username: None,
            proxy_password: None,
        }
    }
}

/// Production `reqwest`-backed HTTP client with bounded streaming and atomic `.part` file replacement.
#[derive(Debug, Clone)]
pub struct ReqwestHttpClient {
    client: reqwest::Client,
}

impl ReqwestHttpClient {
    pub fn new(config: &HttpClientConfig) -> Result<Self, AppError> {
        let mut builder = reqwest::Client::builder()
            .connect_timeout(config.connect_timeout)
            .timeout(config.request_timeout);

        if let Some(ref ua) = config.user_agent
            && !ua.trim().is_empty()
        {
            builder = builder.user_agent(ua.clone());
        }

        if let Some(ref proxy_url) = config.proxy_url
            && !proxy_url.trim().is_empty()
        {
            let mut proxy = reqwest::Proxy::all(proxy_url)
                .map_err(|e| AppError::server(format!("Invalid HTTP proxy URL '{proxy_url}': {e}")))?;
            if let Some(ref user) = config.proxy_username
                && !user.is_empty()
            {
                let pass = config.proxy_password.as_deref().unwrap_or("");
                proxy = proxy.basic_auth(user, pass);
            }
            builder = builder.proxy(proxy);
        }

        let client = builder
            .build()
            .map_err(|e| AppError::server(format!("Failed to build HTTP client: {e}")))?;
        Ok(Self { client })
    }

    pub fn from_reqwest(client: reqwest::Client) -> Self {
        Self { client }
    }
}

/// Guard that cleans up an unfinished `.part` file if download/write fails or panics.
struct PartFileGuard {
    path: Option<PathBuf>,
}

impl PartFileGuard {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    fn disarm(&mut self) {
        self.path = None;
    }
}

impl Drop for PartFileGuard {
    fn drop(&mut self) {
        if let Some(ref p) = self.path {
            let _ = std::fs::remove_file(p);
        }
    }
}

/// Writes streamed bytes from `write_fn` into a temporary `.part` sibling file and atomically renames over `target_path`.
pub fn atomic_write_via_part<F>(target_path: &Path, write_fn: F) -> Result<u64, AppError>
where
    F: FnOnce(&mut std::fs::File) -> Result<u64, AppError>,
{
    let parent = target_path
        .parent()
        .ok_or_else(|| AppError::server("Target path has no parent directory"))?;
    std::fs::create_dir_all(parent)
        .map_err(|e| AppError::server(format!("Cannot create cache directory {parent:?}: {e}")))?;

    let base_name = target_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("download");
    let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let part_path = parent.join(format!("{base_name}.{pid}.{seq}.part"));

    let mut guard = PartFileGuard::new(part_path.clone());
    let mut file = std::fs::File::create(&part_path)
        .map_err(|e| AppError::server(format!("Cannot create temp file {part_path:?}: {e}")))?;

    let written = write_fn(&mut file)?;
    file.flush()
        .map_err(|e| AppError::server(format!("Cannot flush temp file {part_path:?}: {e}")))?;
    drop(file);

    std::fs::rename(&part_path, target_path).map_err(|e| {
        AppError::server(format!(
            "Cannot atomically move {part_path:?} to {target_path:?}: {e}"
        ))
    })?;
    guard.disarm();
    Ok(written)
}

impl PkiHttpClient for ReqwestHttpClient {
    fn get_to_file<'a>(
        &'a self,
        url: &'a str,
        target_path: &'a Path,
        max_bytes: usize,
    ) -> Pin<Box<dyn Future<Output = Result<u64, AppError>> + Send + 'a>> {
        Box::pin(async move {
            let mut resp = self
                .client
                .get(url)
                .send()
                .await
                .map_err(|e| AppError::server(format!("Cannot download file from {url}: {e}")))?;

            let status = resp.status().as_u16();
            if status != 200 {
                return Err(AppError::server(format!(
                    "Cannot download file from: {url}. Got HTTP status: {status}"
                )));
            }

            if let Some(len) = resp.content_length()
                && len > max_bytes as u64
            {
                return Err(AppError::server(format!(
                    "Response too large: Content-Length {len} > limit {max_bytes}"
                )));
            }

            let parent = target_path
                .parent()
                .ok_or_else(|| AppError::server("Target path has no parent directory"))?;
            tokio::fs::create_dir_all(parent).await.map_err(|e| {
                AppError::server(format!("Cannot create cache directory {parent:?}: {e}"))
            })?;

            let base_name = target_path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("download");
            let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
            let pid = std::process::id();
            let part_path = parent.join(format!("{base_name}.{pid}.{seq}.part"));
            let mut guard = PartFileGuard::new(part_path.clone());

            let mut file = tokio::fs::File::create(&part_path).await.map_err(|e| {
                AppError::server(format!("Cannot create temp file {part_path:?}: {e}"))
            })?;

            let mut total: u64 = 0;
            while let Some(chunk) = resp
                .chunk()
                .await
                .map_err(|e| AppError::server(format!("HTTP download stream error from {url}: {e}")))?
            {
                total += chunk.len() as u64;
                if total > max_bytes as u64 {
                    return Err(AppError::server(format!(
                        "Response too large: exceeded limit {max_bytes} bytes"
                    )));
                }
                tokio::io::AsyncWriteExt::write_all(&mut file, &chunk)
                    .await
                    .map_err(|e| AppError::server(format!("Temp file write error: {e}")))?;
            }

            tokio::io::AsyncWriteExt::flush(&mut file)
                .await
                .map_err(|e| AppError::server(format!("Temp file flush error: {e}")))?;
            drop(file);

            tokio::fs::rename(&part_path, target_path)
                .await
                .map_err(|e| {
                    AppError::server(format!(
                        "Cannot atomically replace {target_path:?} with {part_path:?}: {e}"
                    ))
                })?;
            guard.disarm();
            Ok(total)
        })
    }

    fn post_bytes<'a>(
        &'a self,
        url: &'a str,
        content_type: &'a str,
        body: &'a [u8],
        max_bytes: usize,
    ) -> Pin<Box<dyn Future<Output = Result<(u16, Vec<u8>), AppError>> + Send + 'a>> {
        Box::pin(async move {
            let mut resp = self
                .client
                .post(url)
                .header(reqwest::header::CONTENT_TYPE, content_type)
                .body(body.to_vec())
                .send()
                .await
                .map_err(|e| AppError::server(format!("HTTP POST to {url} failed: {e}")))?;

            let status = resp.status().as_u16();
            if let Some(len) = resp.content_length()
                && len > max_bytes as u64
            {
                return Err(AppError::server(format!(
                    "Response too large: Content-Length {len} > limit {max_bytes}"
                )));
            }

            let mut out = Vec::new();
            while let Some(chunk) = resp
                .chunk()
                .await
                .map_err(|e| AppError::server(format!("HTTP POST stream error from {url}: {e}")))?
            {
                if out.len() + chunk.len() > max_bytes {
                    return Err(AppError::server(format!(
                        "Response too large: exceeded limit {max_bytes} bytes"
                    )));
                }
                out.extend_from_slice(&chunk);
            }

            Ok((status, out))
        })
    }
}
