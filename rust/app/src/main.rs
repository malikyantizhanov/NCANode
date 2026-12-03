//! Pure-Rust NCANode HTTP server (`axum`).

use ncanode_rs::{AppState, DefaultServiceBackend, banner, build_router};
use ncanode_types::NcanodeConfig;
use std::net::SocketAddr;
use std::sync::Arc;

#[tokio::main]
async fn main() {
    println!("{}", banner());

    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();

    let config = NcanodeConfig::from_env();
    let port = config.port;
    let backend = Arc::new(
        DefaultServiceBackend::new(config.clone())
            .expect("initialize NCANode default service backend"),
    );
    backend.spawn_schedulers();

    let state = Arc::new(AppState::new(config, backend));
    let app = build_router(Arc::clone(&state));

    tracing::info!("NCANode version: {}", state.version);
    let addr = SocketAddr::from(([0, 0, 0, 0], port));
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .expect("bind NCANode HTTP port");
    tracing::info!("ncanode-rs listening on http://{addr}");
    axum::serve(listener, app).await.expect("serve ncanode-rs");
}
