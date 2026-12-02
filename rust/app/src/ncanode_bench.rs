//! CLI runner for `ncanode-rs` HTTP benchmarks and Java-vs-Rust REST parity checks.

use ncanode_rs::bench::{
    BenchCase, bench_http_endpoint, bench_router, compare_json_parity, format_markdown_table,
    send_raw_http,
};
use ncanode_rs::{AppState, build_router};
use ncanode_types::NcanodeConfig;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::sync::Arc;

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    let target_url = parse_flag(&args, "--target");
    let baseline_url = parse_flag(&args, "--baseline");
    let iterations: usize = parse_flag(&args, "--iterations")
        .and_then(|s| s.parse().ok())
        .unwrap_or(500);
    let concurrency: usize = parse_flag(&args, "--concurrency")
        .and_then(|s| s.parse().ok())
        .unwrap_or(8);

    let cases = vec![
        BenchCase::get("GET /", "/"),
        BenchCase::get("GET /actuator/health", "/actuator/health"),
        BenchCase::get("GET /v3/api-docs", "/v3/api-docs"),
        BenchCase::post_json("POST /x509/info (empty)", "/x509/info", json!({ "certs": [] })),
        BenchCase::post_json(
            "POST /x509/verify (invalid cert)",
            "/x509/verify",
            json!({ "certificate": "YXNkYXNk", "signature": "YXNk", "data": "x" }),
        ),
    ];

    let mut stats = Vec::new();

    if let Some(ref target) = target_url {
        for case in &cases {
            stats.push(bench_http_endpoint(target, case, 20, iterations, concurrency).await);
        }
        if let Some(ref baseline) = baseline_url {
            println!("## Parity Check (`{baseline}` vs `{target}`)\n");
            let ignored = BTreeSet::new();
            for case in
                cases
                    .iter()
                    .filter(|c| c.body_json.is_some() || c.path == "/actuator/health")
            {
                let exp_url = format!("{}{}", baseline.trim_end_matches('/'), case.path);
                let act_url = format!("{}{}", target.trim_end_matches('/'), case.path);
                let body = case
                    .body_json
                    .as_ref()
                    .and_then(|v| serde_json::to_vec(v).ok())
                    .unwrap_or_default();
                let hdrs: &[(&str, &str)] = if case.body_json.is_some() {
                    &[("Content-Type", "application/json")]
                } else {
                    &[]
                };
                if let (Ok(exp_resp), Ok(act_resp)) = (
                    send_raw_http(&exp_url, &case.method, hdrs, &body).await,
                    send_raw_http(&act_url, &case.method, hdrs, &body).await,
                ) && let (Ok(ej), Ok(aj)) =
                    (exp_resp.json::<Value>(), act_resp.json::<Value>())
                {
                    let report =
                        compare_json_parity(exp_resp.status, &ej, act_resp.status, &aj, &ignored);
                    println!(
                        "- `{}`: compatible={} (expected_status={}, actual_status={}, diffs={:?})",
                        case.name,
                        report.is_compatible(),
                        report.expected_status,
                        report.actual_status,
                        report.diffs
                    );
                }
            }
            println!();
        }
    } else {
        let config = NcanodeConfig::default();
        let state = Arc::new(AppState::with_default_services(config).expect("init AppState"));
        let router = build_router(state);
        for case in &cases {
            stats.push(bench_router(router.clone(), case, 20, iterations, concurrency).await);
        }
    }

    println!("## Benchmark Results\n");
    println!("{}", format_markdown_table(&stats));
}

fn parse_flag(args: &[String], flag: &str) -> Option<String> {
    args.windows(2)
        .find(|w| w[0] == flag)
        .map(|w| w[1].clone())
}
