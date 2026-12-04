# ncanode-rs: Rust-порт NCANode. Контекст сборки — каталог rust/.
# Rust 1.100+: на 1.93 не собирается ncanode-xml.
FROM rust:1.100-slim-trixie AS build
WORKDIR /src
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    cargo build --release --locked --bin ncanode-rs

FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates wget \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /src/target/release/ncanode-rs /usr/local/bin/ncanode-rs
WORKDIR /app
ENV NCANODE_PORT=14579 NCANODE_CACHE_DIR=/app/cache RUST_LOG=info
EXPOSE 14579
ENTRYPOINT ["/usr/local/bin/ncanode-rs"]
