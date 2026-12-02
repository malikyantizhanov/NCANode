//! Pure-Rust NCANode HTTP server (`axum`).

use axum::{Json, Router, routing::get};
use serde_json::json;
use std::net::SocketAddr;

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info".into()),
        )
        .init();

    let port: u16 = std::env::var("NCANODE_PORT")
        .or_else(|_| std::env::var("PORT"))
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(14579);

    let app = Router::new().route(
        "/actuator/health",
        get(|| async { Json(json!({"status": "UP"})) }),
    );

    let addr = SocketAddr::from(([0, 0, 0, 0], port));
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .expect("bind NCANode HTTP port");
    tracing::info!("ncanode-rs listening on http://{addr}");
    axum::serve(listener, app).await.expect("serve ncanode-rs");
}
