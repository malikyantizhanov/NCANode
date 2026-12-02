# Architecture Decision Records: NCANode Pure-Rust Rewrite

## ADR-001: Pure-Rust Cross-Platform Kalkan Crypto (`ncanode-kalkan`)
- **Status**: accepted (2026-12-03)
- **Context**: Kalkan SDK 2.0 provides native C libraries only for Linux x86_64 and Windows, while NCANode must run natively on macOS arm64, Linux x86_64, and Linux arm64 without JVM or external proprietary `.so`/`.dylib`. `lib/knca_provider_jce_kalkan-0.7.5.jar` contains unobfuscated reference Java implementations of KZ GOST 34.310-2004, KZ GOST 34.311-95, KZ GOST R 34.10-2015 (256/512), Streebog (256/512), and KZ PKCS#12 keybags.
- **Decision**: Implement KZ PKI crypto, PKCS#12 parsing, and X.509 handling in pure Rust inside `crates/ncanode-kalkan`, verified byte-for-byte against `WithTestData.groovy`, `SDK 2.0`, and all `xades`/`cades`/`pades` fixtures.
- **Consequences**: Single static/self-contained binary on every OS/CPU architecture, ~20x lower memory footprint, zero JNI overhead.

## ADR-002: Streaming ASN.1 DER CRL Index (`ncanode-pki`)
- **Status**: accepted (2026-12-03)
- **Context**: Java `CertificateFactory.generateCRL` inflates a 20 MB production GOST CRL to ~218 MB of heap objects.
- **Decision**: Parse DER `CertificateList` (`tbsCertList.revokedCertificates`) directly from bytes in `ncanode-pki` into compact sorted `(serial_bytes, revocation_millis, reason)` slices per issuer DN, preserving indirect CRL `certificateIssuer` extension and duplicate-serial fallback semantics from `CrlWrapper.java`.
- **Consequences**: Eliminates the ~200 MB heap spike and sub-second pause during CRL load/refresh.

## ADR-003: Deterministic Time Injection Everywhere
- **Status**: accepted (2026-12-03)
- **Context**: Per `AGENTS.md`, tests must never validate certificate validity or revocations against wall-clock `now()` because test certificates and CRLs expire.
- **Decision**: All verification APIs in `ncanode-kalkan`, `ncanode-pki`, `ncanode-cms`, `ncanode-xml`, `ncanode-pdf`, and `ncanode-jose` accept explicit validation timestamps (`DateTime<Utc>` / unix millis), defaulting to current UTC time only at the outer HTTP controller boundary when no signature timestamp POE overrides it. Fixture tests use `2026-09-02T11:00:00Z` (or `SigningTime`).
- **Consequences**: Tests remain deterministic forever regardless of system date.

## ADR-004: 100% REST & Config Compatibility (`axum` + `NCANODE_*`)
- **Status**: accepted (2026-12-03)
- **Context**: Existing NCANode clients rely on `openapi.yml` routes, JSON field names, `StatusResponse`/`ErrorResponse` envelopes, `MessageConstants` strings, port `14579`, and `NCANODE_*` environment variables.
- **Decision**: Serve the exact routes and JSON schemas via `axum` in `rust/app`, reading all `NCANODE_*` (and `PORT`) environment variables with matching defaults.
- **Consequences**: Drop-in replacement for the Spring Boot server in Docker and bare-metal deployments.
