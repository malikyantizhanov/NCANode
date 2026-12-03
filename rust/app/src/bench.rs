//! Benchmark, ephemeral HTTP server runner, zero-dependency async HTTP/1.1 client,
//! and Java-vs-Rust REST parity harness for `ncanode-rs`.

use axum::Router;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchCase {
    pub name: String,
    pub method: String,
    pub path: String,
    pub body_json: Option<Value>,
}

impl BenchCase {
    pub fn get(name: impl Into<String>, path: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            method: "GET".to_string(),
            path: path.into(),
            body_json: None,
        }
    }

    pub fn post_json(name: impl Into<String>, path: impl Into<String>, body: Value) -> Self {
        Self {
            name: name.into(),
            method: "POST".to_string(),
            path: path.into(),
            body_json: Some(body),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchStats {
    pub name: String,
    pub iterations: usize,
    pub errors: usize,
    pub total_ms: f64,
    pub req_per_sec: f64,
    pub min_us: f64,
    pub p50_us: f64,
    pub p95_us: f64,
    pub p99_us: f64,
    pub max_us: f64,
}

impl BenchStats {
    pub fn from_samples(
        name: impl Into<String>,
        mut samples_us: Vec<f64>,
        errors: usize,
        wall: Duration,
    ) -> Self {
        let iterations = samples_us.len() + errors;
        samples_us.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
        let total_ms = wall.as_secs_f64() * 1000.0;
        let req_per_sec = if wall.as_secs_f64() > 0.0 {
            iterations as f64 / wall.as_secs_f64()
        } else {
            0.0
        };

        Self {
            name: name.into(),
            iterations,
            errors,
            total_ms,
            req_per_sec,
            min_us: percentile(&samples_us, 0.0),
            p50_us: percentile(&samples_us, 0.50),
            p95_us: percentile(&samples_us, 0.95),
            p99_us: percentile(&samples_us, 0.99),
            max_us: percentile(&samples_us, 1.0),
        }
    }
}

pub fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let clamped = p.clamp(0.0, 1.0);
    let idx = ((sorted.len() - 1) as f64 * clamped).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

#[derive(Debug, Clone)]
pub struct RawHttpResponse {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

impl RawHttpResponse {
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    pub fn json<T: serde::de::DeserializeOwned>(&self) -> Result<T, serde_json::Error> {
        serde_json::from_slice(&self.body)
    }
}

/// Spawns `router` on an ephemeral `127.0.0.1:0` loopback port for integration tests & local benchmarks.
pub struct EphemeralServer {
    pub addr: SocketAddr,
    pub base_url: String,
    handle: tokio::task::JoinHandle<()>,
}

impl EphemeralServer {
    pub async fn spawn(router: Router) -> Self {
        let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .expect("bind ephemeral 127.0.0.1:0 listener");
        let addr = listener.local_addr().expect("ephemeral local_addr");
        let base_url = format!("http://{addr}");
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });
        Self {
            addr,
            base_url,
            handle,
        }
    }

    pub async fn get(&self, path: &str) -> Result<RawHttpResponse, String> {
        send_raw_http(&format!("{}{path}", self.base_url), "GET", &[], &[]).await
    }

    pub async fn post_json(&self, path: &str, body: &Value) -> Result<RawHttpResponse, String> {
        let raw = serde_json::to_vec(body).map_err(|e| e.to_string())?;
        send_raw_http(
            &format!("{}{path}", self.base_url),
            "POST",
            &[("Content-Type", "application/json")],
            &raw,
        )
        .await
    }

    pub async fn post_raw(
        &self,
        path: &str,
        content_type: &str,
        body: &[u8],
    ) -> Result<RawHttpResponse, String> {
        send_raw_http(
            &format!("{}{path}", self.base_url),
            "POST",
            &[("Content-Type", content_type)],
            body,
        )
        .await
    }

    pub async fn request(
        &self,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> Result<RawHttpResponse, String> {
        send_raw_http(&format!("{}{path}", self.base_url), method, headers, body).await
    }
}

impl Drop for EphemeralServer {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

/// Zero-dependency HTTP/1.1 client over `tokio::net::TcpStream` supporting `Content-Length` and chunked responses.
pub async fn send_raw_http(
    url: &str,
    method: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
) -> Result<RawHttpResponse, String> {
    let stripped = url
        .strip_prefix("http://")
        .ok_or_else(|| format!("only http:// URLs are supported, got: {url}"))?;
    let (host_port, path) = match stripped.find('/') {
        Some(pos) => (&stripped[..pos], &stripped[pos..]),
        None => (stripped, "/"),
    };
    let connect_target = if host_port.contains(':') {
        host_port.to_string()
    } else {
        format!("{host_port}:80")
    };

    let mut stream = TcpStream::connect(&connect_target)
        .await
        .map_err(|e| format!("connect {connect_target}: {e}"))?;

    let mut req_head = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host_port}\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (k, v) in extra_headers {
        req_head.push_str(&format!("{k}: {v}\r\n"));
    }
    req_head.push_str("\r\n");

    stream
        .write_all(req_head.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    if !body.is_empty() {
        stream.write_all(body).await.map_err(|e| e.to_string())?;
    }
    stream.flush().await.map_err(|e| e.to_string())?;

    let mut raw = Vec::new();
    stream
        .read_to_end(&mut raw)
        .await
        .map_err(|e| e.to_string())?;

    parse_raw_http_response(&raw)
}

fn parse_raw_http_response(raw: &[u8]) -> Result<RawHttpResponse, String> {
    let split_pos = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "malformed HTTP response: missing header terminator".to_string())?;
    let head_str = std::str::from_utf8(&raw[..split_pos]).map_err(|e| e.to_string())?;
    let mut lines = head_str.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| "empty status line".to_string())?;
    let mut parts = status_line.split_whitespace();
    let _http_ver = parts.next();
    let status: u16 = parts
        .next()
        .ok_or_else(|| format!("missing status code in '{status_line}'"))?
        .parse()
        .map_err(|e| format!("invalid status code: {e}"))?;

    let mut headers = BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let body_slice = &raw[split_pos + 4..];
    let body = if headers
        .get("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
    {
        decode_chunked_body(body_slice)?
    } else if let Some(len) = headers
        .get("content-length")
        .and_then(|v| v.parse::<usize>().ok())
    {
        body_slice[..len.min(body_slice.len())].to_vec()
    } else {
        body_slice.to_vec()
    };

    Ok(RawHttpResponse {
        status,
        headers,
        body,
    })
}

fn decode_chunked_body(mut buf: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    while let Some(crlf) = buf.windows(2).position(|w| w == b"\r\n") {
        let size_hex = std::str::from_utf8(&buf[..crlf])
            .map_err(|e| e.to_string())?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let size = usize::from_str_radix(size_hex, 16)
            .map_err(|e| format!("invalid chunk size '{size_hex}': {e}"))?;
        buf = &buf[crlf + 2..];
        if size == 0 {
            break;
        }
        if buf.len() < size + 2 {
            return Err("truncated HTTP chunk".to_string());
        }
        out.extend_from_slice(&buf[..size]);
        buf = &buf[size + 2..];
    }
    Ok(out)
}

/// Benchmarks an ephemeral in-process `axum::Router` via loopback HTTP.
pub async fn bench_router(
    router: Router,
    case: &BenchCase,
    warmup: usize,
    iterations: usize,
    concurrency: usize,
) -> BenchStats {
    let server = EphemeralServer::spawn(router).await;
    bench_http_endpoint(&server.base_url, case, warmup, iterations, concurrency).await
}

/// Benchmarks any live HTTP server (`http://127.0.0.1:14579`) with configurable concurrency.
pub async fn bench_http_endpoint(
    base_url: &str,
    case: &BenchCase,
    warmup: usize,
    iterations: usize,
    concurrency: usize,
) -> BenchStats {
    let url = format!("{}{}", base_url.trim_end_matches('/'), case.path);
    let body_bytes = case
        .body_json
        .as_ref()
        .and_then(|v| serde_json::to_vec(v).ok())
        .unwrap_or_default();
    let has_json = case.body_json.is_some();

    for _ in 0..warmup {
        let hdrs: &[(&str, &str)] = if has_json {
            &[("Content-Type", "application/json")]
        } else {
            &[]
        };
        let _ = send_raw_http(&url, &case.method, hdrs, &body_bytes).await;
    }

    let workers = concurrency.max(1);
    let per_worker = iterations / workers;
    let remainder = iterations % workers;
    let wall_start = Instant::now();

    let mut handles = Vec::with_capacity(workers);
    for idx in 0..workers {
        let count = per_worker + usize::from(idx < remainder);
        if count == 0 {
            continue;
        }
        let method = case.method.clone();
        let u = url.clone();
        let payload = body_bytes.clone();
        handles.push(tokio::spawn(async move {
            let mut local_samples = Vec::with_capacity(count);
            let mut local_errors = 0usize;
            let hdrs: &[(&str, &str)] = if has_json {
                &[("Content-Type", "application/json")]
            } else {
                &[]
            };
            for _ in 0..count {
                let t0 = Instant::now();
                match send_raw_http(&u, &method, hdrs, &payload).await {
                    Ok(resp) if resp.status < 500 => {
                        local_samples.push(t0.elapsed().as_secs_f64() * 1_000_000.0);
                    }
                    _ => local_errors += 1,
                }
            }
            (local_samples, local_errors)
        }));
    }

    let mut all_samples = Vec::with_capacity(iterations);
    let mut total_errors = 0usize;
    for h in handles {
        if let Ok((s, e)) = h.await {
            all_samples.extend(s);
            total_errors += e;
        }
    }

    BenchStats::from_samples(&case.name, all_samples, total_errors, wall_start.elapsed())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParityReport {
    pub status_matches: bool,
    pub expected_status: u16,
    pub actual_status: u16,
    pub diffs: Vec<String>,
}

impl ParityReport {
    pub fn is_compatible(&self) -> bool {
        self.status_matches && self.diffs.is_empty()
    }
}

/// Compares a Java NCANode HTTP/JSON response against a Rust `ncanode-rs` response,
/// ignoring caller-specified dynamic field names (e.g. `"signature"`, `"cms"`, `"xml"`, `"pdf"`, `"jwt"`).
pub fn compare_json_parity(
    expected_status: u16,
    expected_json: &Value,
    actual_status: u16,
    actual_json: &Value,
    ignored_fields: &BTreeSet<String>,
) -> ParityReport {
    let mut diffs = Vec::new();
    diff_json_values("$", expected_json, actual_json, ignored_fields, &mut diffs);
    ParityReport {
        status_matches: expected_status == actual_status,
        expected_status,
        actual_status,
        diffs,
    }
}

fn diff_json_values(
    path: &str,
    expected: &Value,
    actual: &Value,
    ignored_fields: &BTreeSet<String>,
    diffs: &mut Vec<String>,
) {
    match (expected, actual) {
        (Value::Object(exp_map), Value::Object(act_map)) => {
            let keys: BTreeSet<&String> = exp_map.keys().chain(act_map.keys()).collect();
            for key in keys {
                if ignored_fields.contains(key.as_str()) {
                    if exp_map.contains_key(key) != act_map.contains_key(key) {
                        diffs.push(format!(
                            "{path}.{key}: presence mismatch (expected={}, actual={})",
                            exp_map.contains_key(key),
                            act_map.contains_key(key)
                        ));
                    }
                    continue;
                }
                let next_path = format!("{path}.{key}");
                match (exp_map.get(key), act_map.get(key)) {
                    (Some(ev), Some(av)) => {
                        diff_json_values(&next_path, ev, av, ignored_fields, diffs)
                    }
                    (Some(ev), None) => {
                        diffs.push(format!("{next_path}: missing in actual (expected {ev})"))
                    }
                    (None, Some(av)) => {
                        diffs.push(format!("{next_path}: unexpected in actual ({av})"))
                    }
                    (None, None) => {}
                }
            }
        }
        (Value::Array(exp_arr), Value::Array(act_arr)) => {
            if exp_arr.len() != act_arr.len() {
                diffs.push(format!(
                    "{path}: array length mismatch (expected {}, actual {})",
                    exp_arr.len(),
                    act_arr.len()
                ));
                return;
            }
            for (idx, (ev, av)) in exp_arr.iter().zip(act_arr.iter()).enumerate() {
                diff_json_values(&format!("{path}[{idx}]"), ev, av, ignored_fields, diffs);
            }
        }
        _ => {
            if expected != actual {
                diffs.push(format!("{path}: expected {expected}, actual {actual}"));
            }
        }
    }
}

/// Formats benchmark statistics as a Markdown table.
pub fn format_markdown_table(rows: &[BenchStats]) -> String {
    let mut out = String::from(
        "| Benchmark | Iters | Errors | Req/s | p50 (µs) | p95 (µs) | p99 (µs) | Max (µs) |\n\
         | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |\n",
    );
    for r in rows {
        out.push_str(&format!(
            "| `{}` | {} | {} | {:.1} | {:.1} | {:.1} | {:.1} | {:.1} |\n",
            r.name, r.iterations, r.errors, r.req_per_sec, r.p50_us, r.p95_us, r.p99_us, r.max_us
        ));
    }
    out
}
