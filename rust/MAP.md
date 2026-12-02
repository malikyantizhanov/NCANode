# Whole-App Migration Map (`rust/MAP.md`)

- **Goal**: Standalone pure-Rust `ncanode-rs` HTTP server replacing Spring Boot NCANode with 100% REST/crypto compatibility, drastic memory reduction, and multi-fold throughput speedup.
- **Decisions**: [DECISIONS.md](DECISIONS.md) (`ADR-001`..`ADR-004`)
- **Glossary**: [GLOSSARY.md](GLOSSARY.md)

## Units & Crates

| Crate | Java Counterparts | Owner (Swarm) | Status |
| :--- | :--- | :--- | :--- |
| `rust/find-all-urls-rs` | `Util.findAllUrls` (JNI unit) | coordinator | `done` (`gate` passed, 230/230) |
| `rust/crates/ncanode-types` | `dto/**`, `constants/*`, `exception/*`, `configuration/*` | `http-and-bench` | `claimed` |
| `rust/crates/ncanode-kalkan` | `KalkanWrapper`, `KeyStoreWrapper`, `CertificateWrapper`, `KalkanUtil`, KZ GOST/RSA/PKCS#12 | `kalkan-crypto` | `claimed` |
| `rust/crates/ncanode-pki` | `CrlWrapper`, `CrlService`, `CaService`, `OcspService`, `TspService`, `CertificateService`, `AdesVerificationService` | `pki-and-crl` | `claimed` |
| `rust/crates/ncanode-cms` | `CmsService`, `CadesSignatureWrapper` | `cms-cades` | `claimed` |
| `rust/crates/ncanode-xml` | `XmlService`, `XMLSignatureWrapper`, `XadesSignatureWrapper`, `WsseService`, `DocumentWrapper` | `xml-xades-wsse` | `claimed` |
| `rust/crates/ncanode-jose` | `JwtService`, `JwsService`, `JwtAlgorithmUtil` | `pdf-and-jose` | `claimed` |
| `rust/crates/ncanode-pdf` | `PdfService`, `PadesLtvBuilder` | `pdf-and-jose` | `claimed` |
| `rust/app` | `NCANode`, `controller/**`, `TracingConfiguration` | `http-and-bench` + coordinator | `claimed` |
