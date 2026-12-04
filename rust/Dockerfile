# ncanode-rs: Rust-порт NCANode. Контекст сборки — корень репозитория:
# app/src/openapi.rs встраивает openapi.yml и src/main/resources/home.html.
# Rust 1.100+: на 1.93 не собирается ncanode-xml.
FROM rust:1.100-slim-trixie AS build
WORKDIR /src
COPY openapi.yml ./openapi.yml
COPY src/main/resources/home.html ./src/main/resources/home.html
COPY rust/ ./rust/
WORKDIR /src/rust
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    cargo build --release --locked --bin ncanode-rs

FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates wget \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /src/rust/target/release/ncanode-rs /usr/local/bin/ncanode-rs
WORKDIR /app
ENV NCANODE_PORT=14579 NCANODE_CACHE_DIR=/app/cache RUST_LOG=info
EXPOSE 14579
ENTRYPOINT ["/usr/local/bin/ncanode-rs"]
