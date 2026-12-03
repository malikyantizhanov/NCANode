# Glossary: Java NCANode → Pure-Rust NCANode

| Java Class / Concept | Meaning | Rust Crate & Module / Type |
| :--- | :--- | :--- |
| `SignerRequest` | Base64 PKCS#12 key + password + optional alias & referenceUri | `ncanode_types::request::SignerRequest` |
| `StatusResponse` / `ErrorResponse` | Base HTTP JSON envelope (`status`, `message`, optional `details`) | `ncanode_types::response::{StatusResponse, ErrorResponse}` |
| `ApplicationError` (`ClientException` / `ServerException` / `KeyException`) | HTTP 400 vs 500 domain errors with `MessageConstants` text | `ncanode_types::error::AppError` |
| `AdesLevel` (`B`, `T`, `LT`, `LTA`) | ETSI signature profile level | `ncanode_types::ades::AdesLevel` |
| `AdesValidationStatus` / `AdesSubIndication` | ETSI EN 319 102-1 verification status & sub-indication | `ncanode_types::ades::{AdesValidationStatus, AdesSubIndication}` |
| `KalkanWrapper` / `KeyStoreWrapper` | PKCS#12 reader returning private key, X.509 cert, and aliases | `ncanode_kalkan::pkcs12::{Pkcs12Entry, read_pkcs12, list_aliases}` |
| `CertificateWrapper` | Parsed X.509 certificate + DN (`IIN`/`BIN`), key usage, EKU, CDP | `ncanode_kalkan::x509::ParsedCert` |
| `CrlWrapper` / `CrlService` | Compact binary-search CRL index + disk cache & downloader | `ncanode_pki::crl::{CrlIndex, CrlService}` |
| `CaService` | Root & intermediate CA cache & chain builder | `ncanode_pki::ca::CaService` |
| `OcspService` | RFC 6960 OCSP client & DER response parser | `ncanode_pki::ocsp::OcspService` |
| `TspService` | RFC 3161 TSP client, token parser, and imprint/signature verifier | `ncanode_pki::tsp::TspService` |
| `AdesVerificationService` | Shared AdES POE time, embedded CRL/OCSP check, and ETSI grading | `ncanode_pki::ades::AdesVerifier` |
| `CmsService` / `CadesSignatureWrapper` | CMS SignedData + CAdES B/T/LT/LTA | `ncanode_cms` |
| `XmlService` / `XadesSignatureWrapper` / `WsseService` | XML C14N + XMLDSig + XAdES B/T/LT/LTA + SOAP WSSE | `ncanode_xml` |
| `JwtService` / `JwsService` | JWT & JWS (`GG2015`, `GG2004`, `ES*`, `RS*`) | `ncanode_jose` |
| `PdfService` / `PadesLtvBuilder` | PDF ByteRange + PAdES B/T/LT/LTA (`/DSS`, `/VRI`, `/DocTimeStamp`) | `ncanode_pdf` |
