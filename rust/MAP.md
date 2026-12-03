# Whole-App Migration Map (`rust/MAP.md`)

- **Goal**: Standalone pure-Rust `ncanode-rs` HTTP server replacing Spring Boot NCANode with 100% REST/crypto compatibility, drastic memory reduction (`27.8x–55.1x` lower RSS), and `2.3x–4.4x` throughput speedup.
- **Decisions**: [DECISIONS.md](DECISIONS.md) (`ADR-001`..`ADR-004`)
- **Glossary**: [GLOSSARY.md](GLOSSARY.md)

## Units & Crates

| Crate | Java Counterparts | Owner (Swarm) | Status |
| :--- | :--- | :--- | :--- |
| `rust/find-all-urls-rs` | `Util.findAllUrls` (JNI unit) | coordinator | `done` (`gate` passed, 230/230) |
| `rust/crates/ncanode-types` | `dto/**`, `constants/*`, `exception/*`, `configuration/*` | `http-and-bench` | `done` (56 DTOs, `NcanodeConfig`, 10/10 tests) |
| `rust/crates/ncanode-kalkan` | `KalkanWrapper`, `KeyStoreWrapper`, `CertificateWrapper`, `KalkanUtil`, KZ GOST/RSA/PKCS#12 | `kalkan-crypto` | `done` (KZ GOST-2004/2015, RSA, ECDSA, PKCS#12, X.509, 10/10 tests) |
| `rust/crates/ncanode-pki` | `CrlWrapper`, `CrlService`, `CaService`, `OcspService`, `TspService`, `CertificateService`, `AdesVerificationService` | `pki-and-crl` | `done` (streaming DER CRL index, CA/OCSP/TSP, AdES grading, 10/10 tests) |
| `rust/crates/ncanode-cms` | `CmsService`, `CadesSignatureWrapper` | `cms-cades` | `done` (CMS & CAdES B/T/LT/LTA, 10/10 tests) |
| `rust/crates/ncanode-xml` | `XmlService`, `XMLSignatureWrapper`, `XadesSignatureWrapper`, `WsseService`, `DocumentWrapper` | `xml-xades-wsse` | `done` (C14N, XMLDSig, XAdES B/T/LT/LTA, WSSE, 11/11 tests) |
| `rust/crates/ncanode-jose` | `JwtService`, `JwsService`, `JwtAlgorithmUtil` | `pdf-and-jose` | `done` (`GG2015`/`GG2004`/ECDSA/RSA JWT & JWS, 7/7 tests) |
| `rust/crates/ncanode-pdf` | `PdfService`, `PadesLtvBuilder` | `pdf-and-jose` | `done` (incremental PDF & PAdES B/T/LT/LTA, 4/4 tests) |
| `rust/app` | `NCANode`, `controller/**`, `TracingConfiguration` | `http-and-bench` + coordinator | `done` (Axum server, `DefaultServiceBackend`, E2E + Java interop, 12/12 tests) |
