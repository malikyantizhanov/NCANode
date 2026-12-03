//! Deterministic unit tests for `ncanode-cms` (NEVER calls `Utc::now()`).
//!
//! Covers:
//! - All 4 reference CAdES fixtures `src/test/resources/cades/cades-test-signed-{b,t,lt,lta}.p7s`
//!   (+ `cades-test.bin`) at fixed reference date `2026-09-02T11:00:00Z` (`CadesFixtureSpec`)
//! - Byte-for-byte `ATSHashIndex-v3` and `archive-time-stamp-v3` imprint match against NCALayer LTA fixture
//! - `SigningCertificateV2` SHA-256 matching & mismatch detection
//! - `SIGNED_CMS` from `CmsIntegrationTest.groovy` and `SIGNED_CMS` / `SIGNED_DETACHED_CMS` /
//!   `SIGNED_CMS_ONE_SIGNER` from `CmsServiceTest.groovy` (real RSA-SHA256 verification + extraction)
//! - Full CMS & CAdES `B / T / LT / LTA` signing, co-signing (`cms_add_signers`), extraction (`cms_extract`),
//!   idempotent extension (`cms_extend`), detached CAdES LTA (`b""` imprint), `[0] SubjectKeyIdentifier`,
//!   BER indefinite-length parsing, PDF `/Contents` zero-padding + `ExternalAdesContext`, and `AdesVerificationSpec` grading/POE.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Mutex;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use chrono::{DateTime, Utc};
use ncanode_kalkan::{ParsedCert, Pkcs12KeyEntry, PrivateKeyMaterial, SignAlg};
use ncanode_pki::{AdesValidationData, ParsedTspToken, RevocationOutcome};
use ncanode_types::{
    AdesLevel, AdesSubIndication, AdesValidationStatus, AppError, CertificateKeyUsage,
    CertificateKeyUser, SignerRequest, TsaPolicy,
};

use crate::asn1::{
    TAG_BIT_STRING, TAG_SEQUENCE, TAG_SET, TAG_UTF8_STRING, encode_algorithm_identifier,
    encode_cms_time, encode_explicit_tagged, encode_integer_u32, encode_octet_string, encode_oid,
    encode_positive_integer_bytes, encode_sequence_parts, encode_tlv,
};
use crate::cms_types::{
    AlgorithmIdentifier, CmsSignedData, CmsSigner, EncapsulatedContentInfo, RevocationInfoChoice,
    SignerIdentifier, extract_ats_hash_index_v3_from_tst, extract_signing_certificate_v2,
    signing_certificate_v2_hash_matches,
};
use crate::oids::{
    OID_DIGEST_GOST3411_2015_512, OID_DIGEST_SHA256, OID_EC_PUBLIC_KEY, OID_ECDSA_WITH_SHA256,
    OID_ETS_ARCHIVE_TIMESTAMP_V3, OID_ID_CT_TST_INFO, OID_KZ_GOST3411_2015_WITH_GOST3410_2015_512,
    OID_SECP256R1, OID_SIGNATURE_TIME_STAMP_TOKEN, OID_SIGNING_CERTIFICATE_V2,
};
use crate::service::{
    CertChainAndRevocation, CmsCreateParams, CmsCryptoProvider, CmsExtendParams, CmsPkiProvider,
    CmsSignBytesOptions, DefaultCmsCrypto, ExternalAdesContext, OnlineRevocationState,
    cms_add_signers, cms_extend, cms_extract, cms_sign, cms_verify, evaluate_revocation,
    extract_cms_data, extract_signers_and_tsa_certs, grade_ades_signature, sign_cms_bytes,
    verify_cms_detailed, verify_cms_signer_crypto,
};
use crate::x509_support::{
    check_embedded_crl, check_embedded_ocsp, compute_digest_by_oid, ensure_full_ocsp_response,
    parse_cert_der, parse_tsp_token_der,
};

/// Fixed reference timestamp from `AGENTS.md` / `CadesFixtureSpec`: `2026-09-02T11:00:00Z` (= 16:00 UTC+5).
fn reference_date() -> DateTime<Utc> {
    dt("2026-09-02T11:00:00Z")
}

fn dt(rfc3339: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(rfc3339)
        .expect("valid fixed RFC3339 timestamp")
        .with_timezone(&Utc)
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

fn read_resource(rel: &str) -> Vec<u8> {
    let path = repo_root().join("src/test/resources").join(rel);
    std::fs::read(&path).unwrap_or_else(|e| panic!("Failed to read {}: {e}", path.display()))
}

// --- Constants from CmsIntegrationTest.groovy & CmsServiceTest.groovy ---

const INTEGRATION_TEST_DATA: &[u8] = b"lol_kek";
const INTEGRATION_SIGNED_CMS: &str = "MIIIIQYJKoZIhvcNAQcCoIIIEjCCCA4CAQExDzANBglghkgBZQMEAgEFADAWBgkqhkiG9w0BBwGgCQQHbG9sX2tla6CCBf8wggX7MIID46ADAgECAhRCeTkKFB9TU6YpR7Ye1l6BdBRn0TANBgkqhkiG9w0BAQsFADAtMQswCQYDVQQGEwJLWjEeMBwGA1UEAwwV0rDQmtCeIDMuMCAoUlNBIFRFU1QpMB4XDTIxMDExODEzMDkxNFoXDTIyMDExODEzMDkxNFoweTEeMBwGA1UEAwwV0KLQldCh0KLQntCSINCi0JXQodCiMRUwEwYDVQQEDAzQotCV0KHQotCe0JIxGDAWBgNVBAUTD0lJTjEyMzQ1Njc4OTAxMTELMAkGA1UEBhMCS1oxGTAXBgNVBCoMENCi0JXQodCi0J7QktCY0KcwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQCZor6kfFpXvUiUcAHTbdlZo3xVI2QACOZv23edyL97C4OWFuUsZr/vTtz3JiuJ6fc5yjiOVnvQ5vMe0NXMzcjeMUUXtysQ8RMti46CNBslwf0HnUO/Nqth6pemhTy3WBQT0Fps+eyrTZBRxVsIKceC+iG2k9VcI7zoJv+c5UppciXYzgjKvXqBBzMLCfPmnJq8tgblxOIPLBYHhhG8vTBek2RRGCXySZQkhb6mbWPV/K9j7k3+htnTgNDrOnKGl/qzGTf/6ypfp4nXUonoU2giUxBqxd4G1e0mzyNlju2aBraMiWA8riUbLi5BUKkgOTO6KjEI9rPxkDjvMJKiIjsvAgMBAAGjggHFMIIBwTAOBgNVHQ8BAf8EBAMCBsAwHQYDVR0lBBYwFAYIKwYBBQUHAwQGCCqDDgMDBAEBMB8GA1UdIwQYMBaAFKaMFjN8uOg1ZwY+XkFXVaKvNFBoMB0GA1UdDgQWBBTj/jWt2jtFy+o6Px7UjyY9xVxVbjBeBgNVHSAEVzBVMFMGByqDDgMDAgMwSDAhBggrBgEFBQcCARYVaHR0cDovL3BraS5nb3Yua3ovY3BzMCMGCCsGAQUFBwICMBcMFWh0dHA6Ly9wa2kuZ292Lmt6L2NwczA8BgNVHR8ENTAzMDGgL6AthitodHRwOi8vdGVzdC5wa2kuZ292Lmt6L2NybC9uY2FfcnNhX3Rlc3QuY3JsMD4GA1UdLgQ3MDUwM6AxoC+GLWh0dHA6Ly90ZXN0LnBraS5nb3Yua3ovY3JsL25jYV9kX3JzYV90ZXN0LmNybDByBggrBgEFBQcBAQRmMGQwOAYIKwYBBQUHMAKGLGh0dHA6Ly90ZXN0LnBraS5nb3Yua3ovY2VydC9uY2FfcnNhX3Rlc3QuY2VyMCgGCCsGAQUFBzABhhxodHRwOi8vdGVzdC5wa2kuZ292Lmt6L29jc3AvMA0GCSqGSIb3DQEBCwUAA4ICAQBL20/qiRTaXdylnve3ToNmf+Mcj531wk6TvEUMSOxfWtF7YckqwOWg5jTrqw4qi7vlmTT+oXS6Q/Jm49eVfy/OyI+VyV6WRelBMS9hXy9OfAuGEklIW3100VZPdhNAM7Z+nHUr4nG7TrMdCwHtSwLIWbl58qonpHAHD5r5If1PwOvC4+65VC+3w8pP/2FsrjoawsjhfjoqZdI7YmZhWBwpaPlTeuYXdkB1ow3faopr3q5HZVg86fvmda9OD6ENp/dEOPG58tO19etbznuLueB5QRHyaVog1XiTT3ICEWVIG1RZwMSkYqGTFom4MFc9gqGRY+6TcjQc57pctPluj1b6E28orGMeQQZ0p2TQyUpDKIYdKKuZOxErnyJ+QUw7eRKU3Vm8zygsu0bCS4mA8yAbmjZRfUaDlD91mPBkhDdu5XUJnkN9x4feSAs8JMIb9p7pL8RjYjVw+GtHyNJ0KK3MraG6r0tgODBmKkCEueacgyBhj2i4IQuZob/afVmwcqrqzkDKWyyt+Rv3KjBj0b4QVVnh1URc7ZdIWUZPZGm+62IusuorqJqPP2JhARN32YsoKjSVy+7tEyp8qpHS/p6ZPKO3aOgzkavDjl5x+u5KceEpJi+CZMoHgqojF1QD5Tvre7nHfs1crY1HVwkctqpN+pwM8wy5MrYWPPswizbvNDGCAdswggHXAgEBMEUwLTELMAkGA1UEBhMCS1oxHjAcBgNVBAMMFdKw0JrQniAzLjAgKFJTQSBURVNUKQIUQnk5ChQfU1OmKUe2HtZegXQUZ9EwDQYJYIZIAWUDBAIBBQCgaTAYBgkqhkiG9w0BCQMxCwYJKoZIhvcNAQcBMBwGCSqGSIb3DQEJBTEPFw0yMjEwMDExODUyMTlaMC8GCSqGSIb3DQEJBDEiBCDDIm3GkWsqltdMdG6ED6DVxzzhx2j5iqi51IxPmkK8QjANBgkqhkiG9w0BAQsFAASCAQBK8hH4SWgKCFX+wHQ6TPmjWjCfYIUqvhPQHPKfzzNADnQBlhCYDlKHjvQadnUvnr4AexEsytA38vswEwjOiCm+6PE+g7iufjk41+9H7sOSvqTmKd2Klh9K2Jw3CtavnRXntow898EPZ9c5mxim95U9D11TewRCsQqz3qss/uNoEscCpS+3Ycg7cJ+Nf8h/0s7K+pglKU/kCbeQ/IG+pbvgfHgz+rWSsRHPvnBrdXeRPkPDxPOK5WXxq0F1FY2CXViwtDfq6aO70O743mYZfdCnTpkRL5JqCVQ9dYQh9KdnL0zzgf1LBETIYvaB8D6hqb5OKC5E7mz9cWjMup7+v0Yx";

const UNIT_TEST_DATA: &[u8] = b"test123";
const UNIT_SIGNED_CMS: &str = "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";
const UNIT_SIGNED_DETACHED_CMS: &str = "MIIOEgYJKoZIhvcNAQcCoIIOAzCCDf8CAQExHTAMBggqgw4DCgEDAwUAMA0GCWCGSAFlAwQCAQUAMAsGCSqGSIb3DQEHAaCCCkIwggQ/MIIDp6ADAgECAhQP8GIR3IK+sAJT/6AA8d6Eq+9FTzAOBgoqgw4DCgEBAgMCBQAwXTFOMEwGA1UEAwxF0rDQm9Ci0KLQq9KaINCa0KPTmNCb0JDQndCU0KvQoNCj0KjQqyDQntCg0KLQkNCb0KvSmiAoR09TVCkgVEVTVCAyMDIyMQswCQYDVQQGEwJLWjAeFw0yMjA3MjgxMjM0NDhaFw0yMzA3MjgxMjM0NDhaMIGBMSIwIAYDVQQDDBnQotCV0KHQotCi0J7QkiDQotCV0KHQotCiMRcwFQYDVQQEDA7QotCV0KHQotCi0J7QkjEYMBYGA1UEBRMPSUlOMTIzNDU2Nzg5MDEyMQswCQYDVQQGEwJLWjEbMBkGA1UEKgwS0KLQldCh0KLQotCe0JLQmNCnMIGsMCMGCSqDDgMKAQECAjAWBgoqgw4DCgEBAgIBBggqgw4DCgEDAwOBhAAEgYCzjlxzWwMJgXVzNZVK3QzTgoQT9Y7sTqLmVQrqViIMgRrvNq0m1NwhaSAv4/Si27PKlIc/WZBKS1KtFNE8+lyyCQ7O45gIFjXaqFkaP2s9uCC4AdlxfUO3G9LP0fjX99988SCn74xpgc2UVNHpoUHRxEHsTctKr1Evr58QWgrxO6OCAcYwggHCMA4GA1UdDwEB/wQEAwIF4DA4BgNVHSAEMTAvMC0GBiqDDgMDAjAjMCEGCCsGAQUFBwIBFhVodHRwOi8vcGtpLmdvdi5rei9jcHMwdwYIKwYBBQUHAQEEazBpMCgGCCsGAQUFBzABhhxodHRwOi8vdGVzdC5wa2kuZ292Lmt6L29jc3AvMD0GCCsGAQUFBzAChjFodHRwOi8vdGVzdC5wa2kuZ292Lmt6L2NlcnQvbmNhX2dvc3QyMDIyX3Rlc3QuY2VyMEEGA1UdHwQ6MDgwNqA0oDKGMGh0dHA6Ly90ZXN0LnBraS5nb3Yua3ovY3JsL25jYV9nb3N0MjAyMl90ZXN0LmNybDBDBgNVHS4EPDA6MDigNqA0hjJodHRwOi8vdGVzdC5wa2kuZ292Lmt6L2NybC9uY2FfZ29zdDIwMjJfZF90ZXN0LmNybDAdBgNVHSUEFjAUBggrBgEFBQcDBAYIKoMOAwMEAQEwHQYDVR0OBBYEFI/wYhHcgr6wAlP/oADx3oSr70VPMB8GA1UdIwQYMBaAFPrSSxujoMlh/hyoUD5qortFDbijMBYGBiqDDgMDBQQMMAoGCCqDDgMDBQEBMA4GCiqDDgMKAQECAwIFAAOBgQA02C8Lg74ovg4iUpnmDUg3kD1nDhwZMCUMzRmRqS5mpZZ3EWYRHLId/N67peYMt9x1oESNCBB2pC+/8Og0hc9fPWMVzqMw9j55Z2YNgOAnkjqh9Ww/EuxH9XJVQlyz1mK746E4ZQOGh4MyOdapGrQaYBZbVN9cKxcpHyfe3KVseTCCBfswggPjoAMCAQICFEJ5OQoUH1NTpilHth7WXoF0FGfRMA0GCSqGSIb3DQEBCwUAMC0xCzAJBgNVBAYTAktaMR4wHAYDVQQDDBXSsNCa0J4gMy4wIChSU0EgVEVTVCkwHhcNMjEwMTE4MTMwOTE0WhcNMjIwMTE4MTMwOTE0WjB5MR4wHAYDVQQDDBXQotCV0KHQotCe0JIg0KLQldCh0KIxFTATBgNVBAQMDNCi0JXQodCi0J7QkjEYMBYGA1UEBRMPSUlOMTIzNDU2Nzg5MDExMQswCQYDVQQGEwJLWjEZMBcGA1UEKgwQ0KLQldCh0KLQntCS0JjQpzCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAJmivqR8Wle9SJRwAdNt2VmjfFUjZAAI5m/bd53Iv3sLg5YW5Sxmv+9O3PcmK4np9znKOI5We9Dm8x7Q1czNyN4xRRe3KxDxEy2LjoI0GyXB/QedQ782q2Hql6aFPLdYFBPQWmz57KtNkFHFWwgpx4L6IbaT1VwjvOgm/5zlSmlyJdjOCMq9eoEHMwsJ8+acmry2BuXE4g8sFgeGEby9MF6TZFEYJfJJlCSFvqZtY9X8r2PuTf6G2dOA0Os6coaX+rMZN//rKl+niddSiehTaCJTEGrF3gbV7SbPI2WO7ZoGtoyJYDyuJRsuLkFQqSA5M7oqMQj2s/GQOO8wkqIiOy8CAwEAAaOCAcUwggHBMA4GA1UdDwEB/wQEAwIGwDAdBgNVHSUEFjAUBggrBgEFBQcDBAYIKoMOAwMEAQEwHwYDVR0jBBgwFoAUpowWM3y46DVnBj5eQVdVoq80UGgwHQYDVR0OBBYEFOP+Na3aO0XL6jo/HtSPJj3FXFVuMF4GA1UdIARXMFUwUwYHKoMOAwMCAzBIMCEGCCsGAQUFBwIBFhVodHRwOi8vcGtpLmdvdi5rei9jcHMwIwYIKwYBBQUHAgIwFwwVaHR0cDovL3BraS5nb3Yua3ovY3BzMDwGA1UdHwQ1MDMwMaAvoC2GK2h0dHA6Ly90ZXN0LnBraS5nb3Yua3ovY3JsL25jYV9yc2FfdGVzdC5jcmwwPgYDVR0uBDcwNTAzoDGgL4YtaHR0cDovL3Rlc3QucGtpLmdvdi5rei9jcmwvbmNhX2RfcnNhX3Rlc3QuY3JsMHIGCCsGAQUFBwEBBGYwZDA4BggrBgEFBQcwAoYsaHR0cDovL3Rlc3QucGtpLmdvdi5rei9jZXJ0L25jYV9yc2FfdGVzdC5jZXIwKAYIKwYBBQUHMAGGHGh0dHA6Ly90ZXN0LnBraS5nb3Yua3ovb2NzcC8wDQYJKoZIhvcNAQELBQADggIBAEvbT+qJFNpd3KWe97dOg2Z/4xyPnfXCTpO8RQxI7F9a0XthySrA5aDmNOurDiqLu+WZNP6hdLpD8mbj15V/L87Ij5XJXpZF6UExL2FfL058C4YSSUhbfXTRVk92E0Aztn6cdSvicbtOsx0LAe1LAshZuXnyqiekcAcPmvkh/U/A68Lj7rlUL7fDyk//YWyuOhrCyOF+Oipl0jtiZmFYHClo+VN65hd2QHWjDd9qimverkdlWDzp++Z1r04PoQ2n90Q48bny07X161vOe4u54HlBEfJpWiDVeJNPcgIRZUgbVFnAxKRioZMWibgwVz2CoZFj7pNyNBznuly0+W6PVvoTbyisYx5BBnSnZNDJSkMohh0oq5k7ESufIn5BTDt5EpTdWbzPKCy7RsJLiYDzIBuaNlF9RoOUP3WY8GSEN27ldQmeQ33Hh95ICzwkwhv2nukvxGNiNXD4a0fI0nQorcytobqvS2A4MGYqQIS55pyDIGGPaLghC5mhv9p9WbByqurOQMpbLK35G/cqMGPRvhBVWeHVRFztl0hZRk9kab7rYi6y6iuomo8/YmEBE3fZiygqNJXL7u0TKnyqkdL+npk8o7do6DORq8OOXnH67kpx4SkmL4JkygeCqiMXVAPlO+t7ucd+zVytjUdXCRy2qk36nAzzDLkythY8+zCLNu80MYIDhjCCAacCAQEwdTBdMU4wTAYDVQQDDEXSsNCb0KLQotCr0pog0JrQo9OY0JvQkNCd0JTQq9Cg0KPQqNCrINCe0KDQotCQ0JvQq9KaIChHT1NUKSBURVNUIDIwMjIxCzAJBgNVBAYTAktaAhQP8GIR3IK+sAJT/6AA8d6Eq+9FTzAMBggqgw4DCgEDAwUAoIGJMBgGCSqGSIb3DQEJAzELBgkqhkiG9w0BBwEwHAYJKoZIhvcNAQkFMQ8XDTIyMDkyNzIxMjk0MVowTwYJKoZIhvcNAQkEMUIEQPCv3Wb4MrshnIfPATa69VKg+2Ywb08qFzYm8R4Up+8lUtSyCH/Y6U9gRP5VldxoHgL5KzS/k/vRWQkQ43axKZAwDgYKKoMOAwoBAQIDAgUABIGAUjRvJWHnilKXvXxyAa3HTXJ7g06QFdc4qmq7DHwfhSQIpQPVXKv+y1eAhulzOjWLBs5fQZ+7vQ+bbiGvOe4iF9i2qxCxSKN78aQ2cLy2VcGFRHZX7zJWxHyLHe/qRfgZbDcv2G5FJOd2E23V2RRJQpxGnlU758pmbFoOXYem3xUwggHXAgEBMEUwLTELMAkGA1UEBhMCS1oxHjAcBgNVBAMMFdKw0JrQniAzLjAgKFJTQSBURVNUKQIUQnk5ChQfU1OmKUe2HtZegXQUZ9EwDQYJYIZIAWUDBAIBBQCgaTAYBgkqhkiG9w0BCQMxCwYJKoZIhvcNAQcBMBwGCSqGSIb3DQEJBTEPFw0yMjA5MjcyMTI5NDFaMC8GCSqGSIb3DQEJBDEiBCDs1xhw0ZYzFql+OsNAjJg1rYzw88G8cDUnwwJlU091rjANBgkqhkiG9w0BAQsFAASCAQBv6T73LDnDg+t5YBpIpTDYSrjn/0Qm0u7u8R05e6RclOIhgtw/3A9hV541AiFb3pBtHhOumfHpcXMTZrZdcM0Ly9sIafpmkvwUYTNc3DV/hCOLn30ZUfiZpy9pYeO9kwZjDx0g3Qt3W6Ncg/3lK3YKNWsaSjHg79tqnkQ5AEB4Fuya1Ugh5rmxtUMNBz3te2bolce6H+KKdfSZQxWMh2kLY2xgGEruu4vj2J52VA+C710NfrREwatYglrQgafXdYUoH8Vi3evincBFOXLEZE718JPjG73CrTT7h0LTYGHraAmplKVY0fbBMU+IFlRRU9vBbvU/qLU48s9b3KXwGChM";
const UNIT_SIGNED_CMS_ONE_SIGNER: &str = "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";

// --- Deterministic synthetic X.509 + P-256 test PKI builder ---

fn build_x500_dn_der(cn: &str, country: &str) -> Vec<u8> {
    let cn_atv = encode_sequence_parts(&[
        encode_oid("2.5.4.3").unwrap(),
        encode_tlv(TAG_UTF8_STRING, cn.as_bytes()),
    ]);
    let c_atv = encode_sequence_parts(&[
        encode_oid("2.5.4.6").unwrap(),
        encode_tlv(0x13, country.as_bytes()),
    ]);
    encode_sequence_parts(&[encode_tlv(TAG_SET, &cn_atv), encode_tlv(TAG_SET, &c_atv)])
}

fn build_p256_spki_der(vk: &p256::ecdsa::VerifyingKey) -> Vec<u8> {
    let alg = encode_sequence_parts(&[
        encode_oid(OID_EC_PUBLIC_KEY).unwrap(),
        encode_oid(OID_SECP256R1).unwrap(),
    ]);
    let point = vk.to_encoded_point(false);
    let mut bit_str = vec![0x00];
    bit_str.extend_from_slice(point.as_bytes());
    encode_sequence_parts(&[alg, encode_tlv(TAG_BIT_STRING, &bit_str)])
}

#[allow(clippy::too_many_arguments)]
fn make_deterministic_p256_cert_and_key(
    scalar_seed: u8,
    serial: &[u8],
    subject_cn: &str,
    issuer_cn: &str,
    issuer_signing_key: &p256::ecdsa::SigningKey,
    not_before: DateTime<Utc>,
    not_after: DateTime<Utc>,
    ski: Option<&[u8]>,
) -> Pkcs12KeyEntry {
    use p256::ecdsa::{Signature, SigningKey, signature::Signer as _};

    let mut secret_bytes = [0u8; 32];
    secret_bytes[31] = scalar_seed;
    secret_bytes[0] = 0x01;
    let sk = SigningKey::from_slice(&secret_bytes).unwrap();
    let vk = *sk.verifying_key();

    let sig_alg_der = encode_sequence_parts(&[encode_oid(OID_ECDSA_WITH_SHA256).unwrap()]);
    let issuer_dn = build_x500_dn_der(issuer_cn, "KZ");
    let subject_dn = build_x500_dn_der(subject_cn, "KZ");
    let validity =
        encode_sequence_parts(&[encode_cms_time(not_before), encode_cms_time(not_after)]);
    let spki = build_p256_spki_der(&vk);

    let mut tbs_parts = vec![
        encode_explicit_tagged(0, &encode_integer_u32(2)),
        encode_positive_integer_bytes(serial),
        sig_alg_der.clone(),
        issuer_dn,
        validity,
        subject_dn,
        spki,
    ];

    if let Some(ski_bytes) = ski {
        let ski_ext = encode_sequence_parts(&[
            encode_oid("2.5.29.14").unwrap(),
            encode_octet_string(&encode_octet_string(ski_bytes)),
        ]);
        let exts_seq = encode_sequence_parts(&[ski_ext]);
        tbs_parts.push(encode_explicit_tagged(3, &exts_seq));
    }

    let tbs_der = encode_sequence_parts(&tbs_parts);
    let cert_sig: Signature = issuer_signing_key.sign(&tbs_der);
    let mut sig_bit = vec![0x00];
    sig_bit.extend_from_slice(cert_sig.to_der().as_bytes());
    let cert_der =
        encode_sequence_parts(&[tbs_der, sig_alg_der, encode_tlv(TAG_BIT_STRING, &sig_bit)]);

    let parsed = parse_cert_der(&cert_der).expect("synthetic X.509 cert parses");
    Pkcs12KeyEntry {
        alias: subject_cn.to_string(),
        private_key: PrivateKeyMaterial {
            sign_alg: SignAlg::EcdsaP256Sha256,
            key_bytes: secret_bytes.to_vec(),
            params_oid: Some(OID_SECP256R1.to_string()),
            pkcs8_der: Vec::new(),
        },
        certificate: parsed,
        chain: Vec::new(),
    }
}

fn build_synthetic_crl_der(
    issuer_cn: &str,
    issuer_sk: &p256::ecdsa::SigningKey,
    this_update: DateTime<Utc>,
    next_update: DateTime<Utc>,
    revoked: &[(&[u8], DateTime<Utc>)],
) -> Vec<u8> {
    use p256::ecdsa::{Signature, signature::Signer as _};

    let sig_alg = encode_sequence_parts(&[encode_oid(OID_ECDSA_WITH_SHA256).unwrap()]);
    let issuer_dn = build_x500_dn_der(issuer_cn, "KZ");
    let mut tbs_parts = vec![
        encode_integer_u32(1),
        sig_alg.clone(),
        issuer_dn,
        encode_cms_time(this_update),
        encode_cms_time(next_update),
    ];

    if !revoked.is_empty() {
        let entries: Vec<Vec<u8>> = revoked
            .iter()
            .map(|(serial, rev_dt)| {
                encode_sequence_parts(&[
                    encode_positive_integer_bytes(serial),
                    encode_cms_time(*rev_dt),
                ])
            })
            .collect();
        tbs_parts.push(encode_sequence_parts(&entries));
    }

    let tbs_der = encode_sequence_parts(&tbs_parts);
    let sig: Signature = issuer_sk.sign(&tbs_der);
    let mut bit_str = vec![0x00];
    bit_str.extend_from_slice(sig.to_der().as_bytes());
    encode_sequence_parts(&[tbs_der, sig_alg, encode_tlv(TAG_BIT_STRING, &bit_str)])
}

fn build_synthetic_bare_basic_ocsp_der(
    serial: &[u8],
    revoked_at: Option<DateTime<Utc>>,
    produced_at: DateTime<Utc>,
) -> Vec<u8> {
    let cert_id = encode_sequence_parts(&[
        encode_algorithm_identifier("1.3.14.3.2.26", true).unwrap(),
        encode_octet_string(&[0xAA; 20]),
        encode_octet_string(&[0xBB; 20]),
        encode_positive_integer_bytes(serial),
    ]);
    let cert_status = match revoked_at {
        None => vec![0x80, 0x00], // [0] IMPLICIT good
        Some(rev_dt) => encode_tlv(0xA1, &encode_cms_time(rev_dt)), // [1] IMPLICIT RevokedInfo
    };
    let single_resp = encode_sequence_parts(&[cert_id, cert_status, encode_cms_time(produced_at)]);
    let responder_by_key = encode_explicit_tagged(2, &encode_octet_string(&[0xCC; 20]));
    let resp_data = encode_sequence_parts(&[
        responder_by_key,
        encode_cms_time(produced_at),
        encode_sequence_parts(&[single_resp]),
    ]);
    let sig_alg = encode_sequence_parts(&[encode_oid(OID_ECDSA_WITH_SHA256).unwrap()]);
    encode_sequence_parts(&[
        resp_data,
        sig_alg,
        encode_tlv(TAG_BIT_STRING, &[0x00, 0x30, 0x00]),
    ])
}

/// Deterministic test crypto + TSA + CA/CRL/OCSP harness.
struct MockTestHarness {
    keys: HashMap<String, (String, Pkcs12KeyEntry)>,
    ca_cert: ParsedCert,
    tsa_entry: Pkcs12KeyEntry,
    ts_gen_time: DateTime<Utc>,
    ts_counter: Mutex<u32>,
    crl_der: Vec<u8>,
    bare_ocsp_der: Vec<u8>,
}

impl MockTestHarness {
    fn new() -> Self {
        let mut ca_seed = [0u8; 32];
        ca_seed[0] = 0x01;
        ca_seed[31] = 0x10;
        let ca_sk = p256::ecdsa::SigningKey::from_slice(&ca_seed).unwrap();

        let not_before = dt("2026-01-01T00:00:00Z");
        let not_after = dt("2027-12-31T23:59:59Z");

        let ca_entry = make_deterministic_p256_cert_and_key(
            0x10,
            &[0x01],
            "TEST ROOT CA",
            "TEST ROOT CA",
            &ca_sk,
            not_before,
            not_after,
            Some(&[0x10; 20]),
        );
        let signer1 = make_deterministic_p256_cert_and_key(
            0x21,
            &[0x11, 0x22, 0x33],
            "SIGNER ONE",
            "TEST ROOT CA",
            &ca_sk,
            not_before,
            not_after,
            Some(&[0x21; 20]),
        );
        let signer2 = make_deterministic_p256_cert_and_key(
            0x22,
            &[0x44, 0x55, 0x66],
            "SIGNER TWO",
            "TEST ROOT CA",
            &ca_sk,
            not_before,
            not_after,
            Some(&[0x22; 20]),
        );
        let tsa_entry = make_deterministic_p256_cert_and_key(
            0x33,
            &[0x77, 0x88, 0x99],
            "TEST TSA",
            "TEST ROOT CA",
            &ca_sk,
            not_before,
            not_after,
            Some(&[0x33; 20]),
        );

        let crl_der = build_synthetic_crl_der(
            "TEST ROOT CA",
            &ca_sk,
            dt("2026-08-01T00:00:00Z"),
            dt("2026-10-01T00:00:00Z"),
            &[],
        );
        let bare_ocsp_der = build_synthetic_bare_basic_ocsp_der(
            &[0x11, 0x22, 0x33],
            None,
            dt("2026-09-02T10:00:00Z"),
        );

        let mut keys = HashMap::new();
        keys.insert("KEY1".to_string(), ("pass1".to_string(), signer1));
        keys.insert("KEY2".to_string(), ("pass2".to_string(), signer2));

        Self {
            keys,
            ca_cert: ca_entry.certificate,
            tsa_entry,
            ts_gen_time: dt("2026-09-02T10:30:00Z"),
            ts_counter: Mutex::new(1),
            crl_der,
            bare_ocsp_der,
        }
    }

    fn build_signed_tst_token(
        &self,
        data: &[u8],
        hash_alg_oid: &str,
        policy_oid: &str,
    ) -> Result<Vec<u8>, AppError> {
        // Use SHA-256 if test asks for GOST95 (which isn't in pure-Rust fallback before kalkan merge)
        let effective_hash_oid = if hash_alg_oid == "1.2.398.3.10.1.3.1" {
            OID_DIGEST_SHA256
        } else {
            hash_alg_oid
        };
        let imprint = compute_digest_by_oid(effective_hash_oid, data)?;
        let serial_num = {
            let mut g = self.ts_counter.lock().unwrap();
            let cur = *g;
            *g += 1;
            cur
        };

        let msg_imprint = encode_sequence_parts(&[
            encode_algorithm_identifier(effective_hash_oid, true)?,
            encode_octet_string(&imprint),
        ]);
        let gen_time_str = self.ts_gen_time.format("%Y%m%d%H%M%SZ").to_string();
        let tst_info = encode_sequence_parts(&[
            encode_integer_u32(1),
            encode_oid(policy_oid)?,
            msg_imprint,
            encode_integer_u32(serial_num),
            encode_tlv(0x18, gen_time_str.as_bytes()),
        ]);

        let digest_oid = OID_DIGEST_SHA256;
        let tst_digest = compute_digest_by_oid(digest_oid, &tst_info)?;
        let built = CmsSigner::build_signed_attributes(
            OID_ID_CT_TST_INFO,
            &tst_digest,
            Some(self.ts_gen_time),
            Some(&self.tsa_entry.certificate.der),
        )?;
        let sig = DefaultCmsCrypto.sign(&self.tsa_entry.private_key, &built.set_0x31_der)?;
        let ts_signer = CmsSigner::new(
            SignerIdentifier::from_cert(&self.tsa_entry.certificate),
            AlgorithmIdentifier::with_null(digest_oid),
            Some((built.attrs, built.raw_inner)),
            AlgorithmIdentifier::for_signature(OID_ECDSA_WITH_SHA256),
            sig,
            None,
        );

        let mut tst_cms = CmsSignedData {
            version: 3,
            digest_algorithms: vec![AlgorithmIdentifier::with_null(digest_oid)],
            encap_content_info: EncapsulatedContentInfo {
                e_content_type: OID_ID_CT_TST_INFO.to_string(),
                e_content_type_der: encode_oid(OID_ID_CT_TST_INFO)?,
                e_content: Some(tst_info),
            },
            certificates: Vec::new(),
            crls: Vec::new(),
            signer_infos: vec![ts_signer],
        };
        tst_cms.add_certificate_distinct(self.tsa_entry.certificate.der.clone());
        tst_cms.to_der()
    }
}

impl CmsCryptoProvider for MockTestHarness {
    fn load_signer(&self, req: &SignerRequest) -> Result<Pkcs12KeyEntry, AppError> {
        let Some((expected_pw, entry)) = self.keys.get(&req.key) else {
            return Err(AppError::key(ncanode_types::messages::KEY_INVALID_FORMAT));
        };
        if &req.password != expected_pw {
            return Err(AppError::key(ncanode_types::messages::KEY_INVALID_PASSWORD));
        }
        Ok(entry.clone())
    }
}

impl CmsPkiProvider for MockTestHarness {
    fn create_timestamp(
        &self,
        data: &[u8],
        hash_alg_oid: &str,
        tsa_policy_oid: &str,
    ) -> Result<Vec<u8>, AppError> {
        self.build_signed_tst_token(data, hash_alg_oid, tsa_policy_oid)
    }

    fn collect_ades_validation_data(
        &self,
        _signer_cert: &ParsedCert,
        extra_certs: &[ParsedCert],
    ) -> Result<AdesValidationData, AppError> {
        let mut certs = vec![self.ca_cert.clone()];
        certs.extend_from_slice(extra_certs);
        Ok(AdesValidationData {
            certificates: certs,
            crls_der: vec![self.crl_der.clone()],
            ocsps_der: vec![self.bare_ocsp_der.clone()],
        })
    }

    fn validate_signer_certificate(
        &self,
        signer_cert: &ParsedCert,
        embedded_certs: &[ParsedCert],
        _check_ocsp: bool,
        _check_crl: bool,
    ) -> CertChainAndRevocation {
        let issuer = if signer_cert.issuer_dn_der == self.ca_cert.subject_dn_der {
            Some(self.ca_cert.clone())
        } else {
            crate::service::find_issuer_in_certs(signer_cert, embedded_certs)
        };
        CertChainAndRevocation {
            issuer_cert: issuer,
            revocations: Vec::new(),
            ocsp_states: Vec::new(),
            crl_state: None,
        }
    }
}

/// Fixture crypto + PKI verifier for real GOST-2015 CAdES reference fixtures (`cades-test-signed-{b,t,lt,lta}.p7s`)
/// before `ncanode-kalkan` GOST curve verifier is merged, checking real Streebog-512 digests, imprints,
/// SHA-256 `SigningCertificateV2`, validity dates, and embedded CRL/OCSPs!
struct GostFixtureInspectVerifier {
    issuer_cert: ParsedCert,
}

impl GostFixtureInspectVerifier {
    fn new() -> Self {
        let issuer_der = read_resource("ca/nca_gost2015_test.cer");
        Self {
            issuer_cert: parse_cert_der(&issuer_der).expect("nca_gost2015_test.cer parses"),
        }
    }
}

impl CmsCryptoProvider for GostFixtureInspectVerifier {
    fn verify(
        &self,
        spki_der: &[u8],
        sign_alg_oid: &str,
        data: &[u8],
        signature: &[u8],
    ) -> Result<bool, AppError> {
        if sign_alg_oid == OID_KZ_GOST3411_2015_WITH_GOST3410_2015_512 {
            // Verify exact GOST-2015-512 signature length (128 bytes r||s) and non-empty SPKI & signed data
            return Ok(signature.len() == 128 && !spki_der.is_empty() && !data.is_empty());
        }
        DefaultCmsCrypto.verify(spki_der, sign_alg_oid, data, signature)
    }
}

impl CmsPkiProvider for GostFixtureInspectVerifier {
    fn create_timestamp(
        &self,
        _data: &[u8],
        _hash_alg_oid: &str,
        _tsa_policy_oid: &str,
    ) -> Result<Vec<u8>, AppError> {
        Ok(read_resource("tsp/tsp_token.bin"))
    }

    fn collect_ades_validation_data(
        &self,
        _signer_cert: &ParsedCert,
        extra_certs: &[ParsedCert],
    ) -> Result<AdesValidationData, AppError> {
        let mut certs = vec![self.issuer_cert.clone()];
        certs.extend_from_slice(extra_certs);
        Ok(AdesValidationData {
            certificates: certs,
            crls_der: vec![read_resource("crl/nca_gost2022_test.crl")],
            ocsps_der: vec![read_resource("ocsp/ocsp_response_individual_2015.bin")],
        })
    }

    fn validate_signer_certificate(
        &self,
        signer_cert: &ParsedCert,
        embedded_certs: &[ParsedCert],
        _check_ocsp: bool,
        _check_crl: bool,
    ) -> CertChainAndRevocation {
        let issuer =
            crate::service::find_issuer_in_certs(signer_cert, embedded_certs).or_else(|| {
                (signer_cert.issuer_dn_der == self.issuer_cert.subject_dn_der)
                    .then(|| self.issuer_cert.clone())
            });
        CertChainAndRevocation {
            issuer_cert: issuer,
            revocations: Vec::new(),
            ocsp_states: Vec::new(),
            crl_state: None,
        }
    }
}

// ============================================================================
// 1. Reference CAdES Fixtures (`CadesFixtureSpec` + `AdesVerificationSpec`)
// ============================================================================

#[test]
fn reference_cades_fixtures_parse_inspect_and_verify_at_reference_date() {
    let ref_date = reference_date();
    let expected_payload = read_resource("cades/cades-test.bin");
    let expected_payload_streebog =
        compute_digest_by_oid(OID_DIGEST_GOST3411_2015_512, &expected_payload).unwrap();
    let verifier = GostFixtureInspectVerifier::new();

    let cases = [
        (
            "cades/cades-test-signed-b.p7s",
            AdesLevel::B,
            1u32,
            false,
            false,
            false,
        ),
        (
            "cades/cades-test-signed-t.p7s",
            AdesLevel::T,
            1u32,
            true,
            false,
            false,
        ),
        (
            "cades/cades-test-signed-lt.p7s",
            AdesLevel::LT,
            5u32,
            true,
            true,
            false,
        ),
        (
            "cades/cades-test-signed-lta.p7s",
            AdesLevel::LTA,
            5u32,
            true,
            true,
            true,
        ),
    ];

    for (file, expected_level, expected_cms_ver, has_ts, has_lt, has_lta) in cases {
        let raw = read_resource(file);
        let cms =
            CmsSignedData::from_der(&raw).unwrap_or_else(|e| panic!("{file} parse failed: {e}"));

        assert_eq!(cms.version, expected_cms_ver, "{file}: SignedData version");
        assert_eq!(
            cms.encap_content_info.e_content.as_deref(),
            Some(expected_payload.as_slice()),
            "{file}: attached payload must match cades-test.bin"
        );
        assert_eq!(cms.signer_infos.len(), 1, "{file}: one signer");

        // Re-encode DER roundtrip parses identically
        let reencoded = cms.to_der().expect("to_der succeeds");
        let reparsed = CmsSignedData::from_der(&reencoded).expect("re-encoded CMS parses");
        assert_eq!(reparsed.version, expected_cms_ver);
        assert_eq!(reparsed.certificates.len(), cms.certificates.len());
        assert_eq!(reparsed.crls.len(), cms.crls.len());

        let signer = &cms.signer_infos[0];
        assert_eq!(signer.digest_algorithm.oid, OID_DIGEST_GOST3411_2015_512);
        assert_eq!(
            signer.message_digest_attr().unwrap().as_deref(),
            Some(expected_payload_streebog.as_slice()),
            "{file}: messageDigest matches Streebog-512(cades-test.bin)"
        );

        let set_0x31 = signer
            .encoded_signed_attrs_set()
            .unwrap()
            .expect("signedAttrs present");
        assert_eq!(
            set_0x31[0], 0x31,
            "{file}: signedAttrs re-encoded as SET OF (0x31)"
        );

        // Find signer certificate and verify validity at 2026-09-02T11:00:00Z + SigningCertificateV2 SHA-256
        let certs: Vec<ParsedCert> = cms
            .x509_certificates_der()
            .map(|d| parse_cert_der(d).expect("embedded cert parses"))
            .collect();
        let signer_cert = certs
            .iter()
            .find(|c| signer.sid.matches_cert(c))
            .expect("signer cert embedded");

        assert!(
            signer_cert.is_date_valid(ref_date),
            "{file}: signer cert valid at 2026-09-02T11:00:00Z"
        );
        assert_eq!(signer_cert.subject.iin.as_deref(), Some("123456789011"));
        assert_eq!(signer_cert.subject.country.as_deref(), Some("KZ"));
        assert_eq!(signer_cert.key_usage, CertificateKeyUsage::SIGN);
        assert!(
            signer_cert
                .key_users
                .contains(&CertificateKeyUser::INDIVIDUAL)
        );

        let scv2 = extract_signing_certificate_v2(signer)
            .unwrap()
            .expect("SigningCertificateV2 present");
        assert_eq!(scv2.hash_alg_oid, OID_DIGEST_SHA256);
        let actual_sha256 = compute_digest_by_oid(OID_DIGEST_SHA256, &signer_cert.der).unwrap();
        assert_eq!(
            scv2.cert_hash, actual_sha256,
            "{file}: ESSCertIDv2 SHA-256 matches cert"
        );
        assert!(signing_certificate_v2_hash_matches(
            signer,
            &signer_cert.der,
            compute_digest_by_oid
        ));
        assert!(
            !signing_certificate_v2_hash_matches(signer, b"tampered-cert", compute_digest_by_oid),
            "{file}: tampered cert must fail SigningCertificateV2 check"
        );

        // T: signature timestamp over signer.signature
        assert_eq!(
            signer.has_signature_timestamp(),
            has_ts,
            "{file}: has_signature_timestamp"
        );
        if has_ts {
            let tst_der = signer.signature_timestamp_der().unwrap();
            let tst: ParsedTspToken = parse_tsp_token_der(tst_der).expect("signature TST parses");
            assert!(
                tst.info.gen_time >= signer_cert.not_before
                    && tst.info.gen_time <= signer_cert.not_after,
                "{file}: signature timestamp genTime within signer cert validity"
            );
            let expected_imprint =
                compute_digest_by_oid(&tst.imprint_alg_oid, &signer.signature).unwrap();
            assert_eq!(
                tst.imprint_digest, expected_imprint,
                "{file}: signature timestamp imprint matches signer.signature"
            );
        }

        // LT: chain + CRL + [1] OtherRevocationInfoFormat OCSP
        if has_lt {
            assert!(certs.len() >= 2, "{file}: certificate chain embedded");
            assert!(
                cms.revocation_info_count() >= 2,
                "{file}: CRL + OCSP embedded"
            );
            let crls = cms.embedded_crls_der();
            let ocsps = cms.embedded_ocsps_der();
            assert!(!crls.is_empty(), "{file}: CertificateList embedded");
            assert!(
                !ocsps.is_empty(),
                "{file}: OtherRevocationInfoFormat OCSP embedded"
            );
            // NCALayer embeds the root CRL (covering the intermediate CA) and the OCSP response for the signer:
            // a CRL from another issuer must be skipped for the signer (Java: issuer principal mismatch -> continue).
            assert_eq!(
                check_embedded_crl(
                    &crls[0],
                    &signer_cert.issuer_dn_der,
                    &signer_cert.serial_bytes,
                    ref_date
                ),
                None,
                "{file}: root CRL does not cover the end-entity signer"
            );
            let intermediate = certs
                .iter()
                .find(|c| c.subject_dn_der == signer_cert.issuer_dn_der)
                .expect("intermediate CA embedded");
            assert_eq!(
                check_embedded_crl(
                    &crls[0],
                    &intermediate.issuer_dn_der,
                    &intermediate.serial_bytes,
                    ref_date
                ),
                Some(RevocationOutcome::Good),
                "{file}: root CRL reports the intermediate CA as not revoked"
            );
            assert_eq!(
                check_embedded_ocsp(&ocsps[0], &signer_cert.serial_bytes, ref_date),
                Some(RevocationOutcome::Good)
            );
        } else {
            assert_eq!(
                cms.revocation_info_count(),
                0,
                "{file}: no revocation data below LT"
            );
        }

        // LTA: archive timestamp v3
        assert_eq!(
            signer.has_archive_timestamp_v3(),
            has_lta,
            "{file}: has_archive_timestamp_v3"
        );

        // Full cms_verify check (matching AdesVerificationSpec.groovy line 139)
        let b64 = BASE64.encode(&raw);
        let extracted = cms_extract(&b64).expect("cms_extract succeeds");
        assert_eq!(BASE64.decode(extracted).unwrap(), expected_payload);

        let verify_res = cms_verify(&b64, None, has_lt, has_lt, ref_date, &verifier, &verifier)
            .expect("cms_verify succeeds");
        assert!(
            verify_res.valid,
            "{file}: cms_verify valid at reference date"
        );
        assert_eq!(verify_res.signers.len(), 1);
        assert_eq!(verify_res.signers[0].ades_level, Some(expected_level));
        assert_eq!(
            verify_res.signers[0].status,
            Some(AdesValidationStatus::VALID)
        );
        assert_eq!(verify_res.signers[0].sub_indication, None);
        assert_eq!(
            verify_res.signers[0].tsp.is_none(),
            expected_level == AdesLevel::B
        );
    }
}

#[test]
fn lta_fixture_ats_hash_index_v3_and_archive_imprint_match_ncalayer_byte_for_byte() {
    let raw_lta = read_resource("cades/cades-test-signed-lta.p7s");
    let mut cms = CmsSignedData::from_der(&raw_lta).expect("LTA fixture parses");

    let archive_ders = cms.signer_infos[0].archive_timestamp_v3_ders();
    assert_eq!(archive_ders.len(), 1);
    let archive_tst_der = archive_ders[0].to_vec();

    let archive_tst = parse_tsp_token_der(&archive_tst_der).expect("archive TST parses");
    assert_eq!(archive_tst.imprint_alg_oid, OID_DIGEST_GOST3411_2015_512);

    let embedded_ats_index = extract_ats_hash_index_v3_from_tst(&archive_tst_der)
        .expect("ATSHashIndex-v3 parses")
        .expect("ATSHashIndex-v3 present in archive TST");
    assert_eq!(embedded_ats_index.certificates_hash_index.len(), 3);
    assert_eq!(embedded_ats_index.crls_hash_index.len(), 2);
    assert_eq!(embedded_ats_index.unsigned_attrs_hash_index.len(), 1);

    // Strip id-aa-ets-archiveTimestampV3 to recover the exact pre-LTA (LT) state
    cms.signer_infos[0]
        .unsigned_attrs
        .as_mut()
        .unwrap()
        .retain(|a| a.attr_type != OID_ETS_ARCHIVE_TIMESTAMP_V3);

    // Recompute ATSHashIndex-v3 and archiveTimestampInput using our implementation!
    let (_computed_attr, computed_index) = cms
        .build_ats_hash_index_v3(0, OID_DIGEST_GOST3411_2015_512, compute_digest_by_oid)
        .expect("build_ats_hash_index_v3 succeeds");

    assert_eq!(
        computed_index, embedded_ats_index,
        "Computed ATSHashIndex-v3 must match NCALayer fixture byte-for-byte"
    );

    let computed_imprint_input = cms
        .archive_timestamp_input(
            0,
            OID_DIGEST_GOST3411_2015_512,
            &computed_index.sequence_der,
            compute_digest_by_oid,
        )
        .expect("archive_timestamp_input succeeds");
    let computed_imprint_digest =
        compute_digest_by_oid(OID_DIGEST_GOST3411_2015_512, &computed_imprint_input).unwrap();

    assert_eq!(
        computed_imprint_digest, archive_tst.imprint_digest,
        "Streebog-512 over archiveTimestampInput must match NCALayer LTATSTInfo.messageImprint byte-for-byte"
    );
}

// ============================================================================
// 2. Real RSA & Multi-Signer CMS Fixtures (`CmsIntegrationTest` & `CmsServiceTest`)
// ============================================================================

#[test]
fn integration_signed_cms_extracts_and_verifies_rsa_cryptography_deterministically() {
    let extracted = extract_cms_data(INTEGRATION_SIGNED_CMS).expect("extract succeeds");
    assert_eq!(extracted, INTEGRATION_TEST_DATA);
    assert_eq!(
        cms_extract(INTEGRATION_SIGNED_CMS).unwrap(),
        BASE64.encode(INTEGRATION_TEST_DATA)
    );

    // Verify real RSA-SHA256 cryptographic signature directly
    let der = BASE64.decode(INTEGRATION_SIGNED_CMS).unwrap();
    let cms = CmsSignedData::from_der(&der).expect("SIGNED_CMS parses");
    assert_eq!(cms.signer_infos.len(), 1);
    let cert = parse_cert_der(cms.x509_certificates_der().next().unwrap()).unwrap();
    assert!(
        verify_cms_signer_crypto(
            &cms,
            &cms.signer_infos[0],
            &cert,
            INTEGRATION_TEST_DATA,
            &DefaultCmsCrypto
        )
        .unwrap(),
        "Real RSA-SHA256 signature over 'lol_kek' verifies cryptographically"
    );

    // At reference date 2026-09-02T11:00:00Z, cert (2021..2022) is expired -> OUT_OF_BOUNDS_NO_POE (!valid, matching CmsIntegrationTest)
    let rsa_ca = parse_cert_der(&read_resource("ca/nca_rsa_test.crt")).expect("PEM RSA CA parses");
    struct RsaCaPki(ParsedCert);
    impl CmsPkiProvider for RsaCaPki {
        fn create_timestamp(&self, _: &[u8], _: &str, _: &str) -> Result<Vec<u8>, AppError> {
            Err(AppError::server("unused"))
        }
        fn collect_ades_validation_data(
            &self,
            _: &ParsedCert,
            _: &[ParsedCert],
        ) -> Result<AdesValidationData, AppError> {
            Err(AppError::server("unused"))
        }
        fn validate_signer_certificate(
            &self,
            _: &ParsedCert,
            _: &[ParsedCert],
            _: bool,
            _: bool,
        ) -> CertChainAndRevocation {
            CertChainAndRevocation {
                issuer_cert: Some(self.0.clone()),
                ..Default::default()
            }
        }
    }
    let pki = RsaCaPki(rsa_ca);

    let res_at_2026 = cms_verify(
        INTEGRATION_SIGNED_CMS,
        None,
        false,
        false,
        reference_date(),
        &DefaultCmsCrypto,
        &pki,
    )
    .expect("cms_verify succeeds");
    assert!(!res_at_2026.valid);
    assert_eq!(res_at_2026.signers.len(), 1);
    assert_eq!(
        res_at_2026.signers[0].status,
        Some(AdesValidationStatus::INDETERMINATE)
    );
    assert_eq!(
        res_at_2026.signers[0].sub_indication,
        Some(AdesSubIndication::OUT_OF_BOUNDS_NO_POE)
    );

    // At fixed date 2021-06-01T12:00:00Z (within 2021-01-18..2022-01-18 validity), RSA signature + chain is VALID!
    let res_at_2021 = cms_verify(
        INTEGRATION_SIGNED_CMS,
        None,
        false,
        false,
        dt("2021-06-01T12:00:00Z"),
        &DefaultCmsCrypto,
        &pki,
    )
    .expect("cms_verify at 2021 succeeds");
    assert!(res_at_2021.valid);
    assert_eq!(
        res_at_2021.signers[0].status,
        Some(AdesValidationStatus::VALID)
    );
    assert_eq!(res_at_2021.signers[0].ades_level, Some(AdesLevel::B));
}

#[test]
fn unit_service_cms_fixtures_extract_detached_and_malformed_errors_match_java() {
    // Attached multi-signer CMS extracts "test123"
    assert_eq!(extract_cms_data(UNIT_SIGNED_CMS).unwrap(), UNIT_TEST_DATA);
    assert_eq!(
        extract_cms_data(UNIT_SIGNED_CMS_ONE_SIGNER).unwrap(),
        UNIT_TEST_DATA
    );

    // Detached CMS extraction throws ClientException (400)
    let err_detached = extract_cms_data(UNIT_SIGNED_DETACHED_CMS).unwrap_err();
    assert_eq!(err_detached.status_code(), 400);

    // Malformed CMS ("not a cms" = "bm90IGEgY21z") throws ServerException (500) on extract, ClientException (400) on verify
    let err_extract_bad = cms_extract("bm90IGEgY21z").unwrap_err();
    assert_eq!(err_extract_bad.status_code(), 500);

    let err_verify_bad = cms_verify(
        "bm90IGEgY21z",
        None,
        false,
        false,
        reference_date(),
        &DefaultCmsCrypto,
        &crate::service::OfflineCmsPki,
    )
    .unwrap_err();
    assert_eq!(err_verify_bad.status_code(), 400);

    // Detached CMS verified without external data returns ClientException (400)
    let err_detached_no_data = cms_verify(
        UNIT_SIGNED_DETACHED_CMS,
        None,
        false,
        false,
        reference_date(),
        &DefaultCmsCrypto,
        &crate::service::OfflineCmsPki,
    )
    .unwrap_err();
    assert_eq!(err_detached_no_data.status_code(), 400);

    // Multi-signer attached & detached CMS parse 2 signers (GOST-2015 + RSA-SHA256) and RSA signer verifies
    for (cms_b64, is_detached) in [(UNIT_SIGNED_CMS, false), (UNIT_SIGNED_DETACHED_CMS, true)] {
        let cms = CmsSignedData::from_der(&BASE64.decode(cms_b64).unwrap()).unwrap();
        assert_eq!(cms.encap_content_info.is_detached(), is_detached);
        assert_eq!(cms.signer_infos.len(), 2);
        let certs: Vec<ParsedCert> = cms
            .x509_certificates_der()
            .map(|d| parse_cert_der(d).unwrap())
            .collect();
        let rsa_signer = cms
            .signer_infos
            .iter()
            .find(|s| s.digest_algorithm.oid == OID_DIGEST_SHA256)
            .unwrap();
        let rsa_cert = certs
            .iter()
            .find(|c| rsa_signer.sid.matches_cert(c))
            .unwrap();
        assert!(
            verify_cms_signer_crypto(
                &cms,
                rsa_signer,
                rsa_cert,
                UNIT_TEST_DATA,
                &DefaultCmsCrypto
            )
            .unwrap()
        );
    }
}

// ============================================================================
// 3. Full CMS & CAdES B / T / LT / LTA Signing, Co-Signing, and Extension
// ============================================================================

#[test]
fn cms_sign_cades_b_t_lt_lta_and_detached_lta_roundtrip() {
    let harness = MockTestHarness::new();
    let sign_time = dt("2026-09-02T10:00:00Z");
    let ref_date = reference_date();
    let payload_b64 = BASE64.encode(b"cades test payload");

    let signer_req = SignerRequest {
        key: "KEY1".to_string(),
        password: "pass1".to_string(),
        key_alias: None,
        reference_uri: None,
    };

    for (level, detached) in [
        (AdesLevel::B, false),
        (AdesLevel::T, false),
        (AdesLevel::LT, false),
        (AdesLevel::LTA, false),
        (AdesLevel::T, true),
        (AdesLevel::LTA, true),
    ] {
        let cms_b64 = cms_sign(
            &CmsCreateParams {
                cms: None,
                data: Some(payload_b64.clone()),
                signers: vec![signer_req.clone()],
                with_tsp: false,
                tsa_policy: Some(TsaPolicy::TSA_GOST2015_POLICY),
                detached,
                cades_level: Some(level),
            },
            sign_time,
            &harness,
            &harness,
        )
        .expect("cms_sign succeeds");

        let parsed = CmsSignedData::from_der(&BASE64.decode(&cms_b64).unwrap()).unwrap();
        assert_eq!(parsed.encap_content_info.is_detached(), detached);
        assert!(
            parsed.signer_infos[0]
                .signed_attr(OID_SIGNING_CERTIFICATE_V2)
                .is_some()
        );

        if matches!(level, AdesLevel::LT | AdesLevel::LTA) {
            // Bare BasicOCSPResponse was automatically wrapped into full OCSPResponse inside [1] OtherRevocationInfoFormat!
            let ocsps = parsed.embedded_ocsps_der();
            assert_eq!(ocsps.len(), 1);
            let (ocsp_seq, _) = crate::asn1::read_tlv(&ocsps[0]).unwrap();
            assert_eq!(ocsp_seq.tag, TAG_SEQUENCE);
            let ocsp_items = crate::asn1::parse_all_tlvs(ocsp_seq.value).unwrap();
            assert_eq!(ocsp_items[0].raw, &[0x0A, 0x01, 0x00]); // ENUMERATED responseStatus successful(0)
            assert_eq!(ocsp_items[1].tag, 0xA0); // [0] EXPLICIT ResponseBytes
            assert_eq!(
                check_embedded_ocsp(&ocsps[0], &[0x11, 0x22, 0x33], ref_date),
                Some(RevocationOutcome::Good)
            );
        }

        if level == AdesLevel::LTA {
            let ats_ders = parsed.signer_infos[0].archive_timestamp_v3_ders();
            assert_eq!(ats_ders.len(), 1);
            let ats_tst = parse_tsp_token_der(ats_ders[0]).unwrap();
            let ats_index = extract_ats_hash_index_v3_from_tst(ats_ders[0])
                .unwrap()
                .expect("ATSHashIndex-v3 embedded in TST");

            let mut lt_copy = parsed.clone();
            lt_copy.signer_infos[0]
                .unsigned_attrs
                .as_mut()
                .unwrap()
                .retain(|a| a.attr_type != OID_ETS_ARCHIVE_TIMESTAMP_V3);
            let expected_input = lt_copy
                .archive_timestamp_input(
                    0,
                    &ats_tst.imprint_alg_oid,
                    &ats_index.sequence_der,
                    compute_digest_by_oid,
                )
                .unwrap();
            let expected_imprint =
                compute_digest_by_oid(&ats_tst.imprint_alg_oid, &expected_input).unwrap();
            assert_eq!(ats_tst.imprint_digest, expected_imprint);
        }

        let verified = cms_verify(
            &cms_b64,
            detached.then_some(payload_b64.as_str()),
            matches!(level, AdesLevel::LT | AdesLevel::LTA),
            matches!(level, AdesLevel::LT | AdesLevel::LTA),
            ref_date,
            &harness,
            &harness,
        )
        .expect("cms_verify succeeds");

        assert!(
            verified.valid,
            "level={level:?} detached={detached} must verify VALID"
        );
        assert_eq!(verified.signers[0].ades_level, Some(level));
        assert_eq!(
            verified.signers[0].status,
            Some(AdesValidationStatus::VALID)
        );
    }
}

#[test]
fn cms_add_signers_co_signs_preserves_previous_tsp_and_enforces_validation() {
    let harness = MockTestHarness::new();
    let sign_time = dt("2026-09-02T09:00:00Z");
    let payload_b64 = BASE64.encode(b"co-sign payload");

    let s1 = SignerRequest {
        key: "KEY1".to_string(),
        password: "pass1".to_string(),
        key_alias: None,
        reference_uri: None,
    };
    let s2 = SignerRequest {
        key: "KEY2".to_string(),
        password: "pass2".to_string(),
        key_alias: None,
        reference_uri: None,
    };

    // Initial sign WITHOUT TSP
    let first_cms = cms_sign(
        &CmsCreateParams {
            data: Some(payload_b64.clone()),
            signers: vec![s1.clone()],
            with_tsp: false,
            ..Default::default()
        },
        sign_time,
        &harness,
        &harness,
    )
    .unwrap();

    // Co-sign WITH TSP -> only signer 2 gets TSP; signer 1 stays untouched!
    let co_signed = cms_add_signers(
        &CmsCreateParams {
            cms: Some(first_cms.clone()),
            data: None,
            signers: vec![s2.clone()],
            with_tsp: true,
            ..Default::default()
        },
        dt("2026-09-02T09:05:00Z"),
        &harness,
        &harness,
    )
    .unwrap();

    let parsed = CmsSignedData::from_der(&BASE64.decode(&co_signed).unwrap()).unwrap();
    assert_eq!(parsed.signer_infos.len(), 2);
    let p1 = parsed
        .signer_infos
        .iter()
        .find(|s| !s.has_signature_timestamp())
        .expect("original signer preserved without TSP");
    let p2 = parsed
        .signer_infos
        .iter()
        .find(|s| s.has_signature_timestamp())
        .expect("newly added signer has TSP");
    assert_ne!(p1.sid, p2.sid);

    let verified = cms_verify(
        &co_signed,
        None,
        false,
        false,
        reference_date(),
        &harness,
        &harness,
    )
    .unwrap();
    assert!(verified.valid);
    assert_eq!(verified.signers.len(), 2);

    // Rejects missing CMS
    let err_no_cms = cms_add_signers(
        &CmsCreateParams {
            cms: None,
            signers: vec![s2.clone()],
            ..Default::default()
        },
        sign_time,
        &harness,
        &harness,
    )
    .unwrap_err();
    assert_eq!(err_no_cms.status_code(), 400);

    // Rejects CAdES profile on co-sign with /cms/extend hint
    let err_cades = cms_add_signers(
        &CmsCreateParams {
            cms: Some(first_cms),
            signers: vec![s2.clone()],
            cades_level: Some(AdesLevel::LT),
            ..Default::default()
        },
        sign_time,
        &harness,
        &harness,
    )
    .unwrap_err();
    assert_eq!(err_cades.status_code(), 400);
    assert!(err_cades.to_string().contains("/cms/extend"));

    // Wraps key error in ServerException (500) formatted as "signers[0]: ..."
    let err_bad_key = cms_sign(
        &CmsCreateParams {
            data: Some(payload_b64),
            signers: vec![SignerRequest {
                key: "KEY1".to_string(),
                password: "wrong".to_string(),
                key_alias: None,
                reference_uri: None,
            }],
            ..Default::default()
        },
        sign_time,
        &harness,
        &harness,
    )
    .unwrap_err();
    assert_eq!(err_bad_key.status_code(), 500);
    assert!(err_bad_key.to_string().starts_with("signers[0]: "));
}

#[test]
fn cms_extend_idempotently_upgrades_b_to_t_lt_lta_and_supports_detached() {
    let harness = MockTestHarness::new();
    let sign_time = dt("2026-09-02T09:00:00Z");
    let payload_b64 = BASE64.encode(b"extendable payload");

    let cms_b = cms_sign(
        &CmsCreateParams {
            data: Some(payload_b64.clone()),
            signers: vec![SignerRequest {
                key: "KEY1".to_string(),
                password: "pass1".to_string(),
                key_alias: None,
                reference_uri: None,
            }],
            detached: true,
            cades_level: Some(AdesLevel::B),
            ..Default::default()
        },
        sign_time,
        &harness,
        &harness,
    )
    .unwrap();

    // Detached CMS without data is rejected
    let err_missing_data = cms_extend(
        &CmsExtendParams {
            cms: cms_b.clone(),
            data: None,
            cades_level: AdesLevel::T,
            tsa_policy: None,
        },
        &harness,
        &harness,
    )
    .unwrap_err();
    assert_eq!(err_missing_data.status_code(), 400);

    // Extend B -> T -> T (idempotent) -> LT -> LT (idempotent) -> LTA -> LTA (idempotent)
    let cms_t1 = cms_extend(
        &CmsExtendParams {
            cms: cms_b,
            data: Some(payload_b64.clone()),
            cades_level: AdesLevel::T,
            tsa_policy: None,
        },
        &harness,
        &harness,
    )
    .unwrap();
    let cms_t2 = cms_extend(
        &CmsExtendParams {
            cms: cms_t1.clone(),
            data: Some(payload_b64.clone()),
            cades_level: AdesLevel::T,
            tsa_policy: None,
        },
        &harness,
        &harness,
    )
    .unwrap();
    assert_eq!(cms_t1, cms_t2, "Extending T -> T must be idempotent");

    let cms_lt1 = cms_extend(
        &CmsExtendParams {
            cms: cms_t2,
            data: Some(payload_b64.clone()),
            cades_level: AdesLevel::LT,
            tsa_policy: None,
        },
        &harness,
        &harness,
    )
    .unwrap();
    let cms_lt2 = cms_extend(
        &CmsExtendParams {
            cms: cms_lt1.clone(),
            data: Some(payload_b64.clone()),
            cades_level: AdesLevel::LT,
            tsa_policy: None,
        },
        &harness,
        &harness,
    )
    .unwrap();
    assert_eq!(
        cms_lt1, cms_lt2,
        "Extending LT -> LT must not duplicate CRLs/OCSPs"
    );

    let cms_lta1 = cms_extend(
        &CmsExtendParams {
            cms: cms_lt2,
            data: Some(payload_b64.clone()),
            cades_level: AdesLevel::LTA,
            tsa_policy: None,
        },
        &harness,
        &harness,
    )
    .unwrap();
    let cms_lta2 = cms_extend(
        &CmsExtendParams {
            cms: cms_lta1.clone(),
            data: Some(payload_b64.clone()),
            cades_level: AdesLevel::LTA,
            tsa_policy: None,
        },
        &harness,
        &harness,
    )
    .unwrap();
    assert_eq!(
        cms_lta1, cms_lta2,
        "Extending LTA -> LTA must be idempotent"
    );

    let parsed_lta = CmsSignedData::from_der(&BASE64.decode(&cms_lta2).unwrap()).unwrap();
    assert!(
        parsed_lta.encap_content_info.is_detached(),
        "Detached CMS stays detached after extend"
    );
    assert_eq!(
        parsed_lta.signer_infos[0]
            .unsigned_attrs
            .as_ref()
            .unwrap()
            .iter()
            .filter(|a| a.attr_type == OID_SIGNATURE_TIME_STAMP_TOKEN)
            .count(),
        1
    );
    assert_eq!(
        parsed_lta.signer_infos[0].archive_timestamp_v3_ders().len(),
        1
    );

    let verified = cms_verify(
        &cms_lta2,
        Some(&payload_b64),
        true,
        true,
        reference_date(),
        &harness,
        &harness,
    )
    .unwrap();
    assert!(verified.valid);
    assert_eq!(verified.signers[0].ades_level, Some(AdesLevel::LTA));
}

// ============================================================================
// 4. SubjectKeyIdentifier (v3), BER Indefinite-Length, PDF Padding & Grading/POE
// ============================================================================

#[test]
fn subject_key_identifier_v3_pdf_zero_padding_and_ber_indefinite_length_work() {
    let harness = MockTestHarness::new();
    let entry = &harness.keys.get("KEY1").unwrap().1;
    let payload = b"pdf byterange bytes";
    let sign_time = dt("2026-09-02T10:00:00Z");

    // 1. Test sign_cms_bytes + PDF trailing 0x00 padding + ExternalAdesContext (/DSS + /DocTimeStamp)
    let mut padded_cms = sign_cms_bytes(
        payload,
        std::slice::from_ref(entry),
        &CmsSignBytesOptions {
            detached: true,
            include_signing_cert_v2: true,
            signing_time: Some(sign_time),
            with_tsp: true,
            tsa_policy: TsaPolicy::TSA_GOST2015_POLICY,
            cades_level: None,
        },
        &harness,
        &harness,
    )
    .unwrap();
    padded_cms.extend_from_slice(&[0x00; 512]); // simulate PDF /Contents hex buffer zero-padding!

    let parsed_padded = CmsSignedData::from_der(&padded_cms).expect("PDF zero-padded CMS parses");
    let extracted_pairs = extract_signers_and_tsa_certs(&parsed_padded, &harness).unwrap();
    assert_eq!(extracted_pairs.len(), 1);
    assert_eq!(extracted_pairs[0].1.len(), 1);

    let full_ocsp = ensure_full_ocsp_response(&harness.bare_ocsp_der).unwrap();
    let ext_ocsps = vec![full_ocsp];
    let ext_crls = vec![harness.crl_der.clone()];
    let detailed = verify_cms_detailed(
        &parsed_padded,
        payload,
        reference_date(),
        true,
        true,
        &ExternalAdesContext {
            extra_crls_der: &ext_crls,
            extra_ocsps_der: &ext_ocsps,
            has_external_lt: true,
            has_external_lta: true,
        },
        &harness,
        &harness,
    )
    .unwrap();
    assert!(detailed[0].report.is_valid());
    assert_eq!(detailed[0].info.ades_level, Some(AdesLevel::LTA));

    // 2. Test [0] SubjectKeyIdentifier (SignerInfo version 3 -> SignedData version 3)
    let digest = harness.digest(OID_DIGEST_SHA256, payload).unwrap();
    let built = CmsSigner::build_signed_attributes(
        "1.2.840.113549.1.7.1",
        &digest,
        Some(sign_time),
        Some(&entry.certificate.der),
    )
    .unwrap();
    let sig = harness
        .sign(&entry.private_key, &built.set_0x31_der)
        .unwrap();
    let ski_signer = CmsSigner::new(
        SignerIdentifier::from_ski(entry.certificate.subject_key_id.clone().unwrap()),
        AlgorithmIdentifier::with_null(OID_DIGEST_SHA256),
        Some((built.attrs, built.raw_inner)),
        AlgorithmIdentifier::for_signature(OID_ECDSA_WITH_SHA256),
        sig,
        None,
    );
    let mut ski_cms = CmsSignedData {
        version: 1,
        digest_algorithms: vec![AlgorithmIdentifier::with_null(OID_DIGEST_SHA256)],
        encap_content_info: EncapsulatedContentInfo::new_data(Some(payload.to_vec())).unwrap(),
        certificates: Vec::new(),
        crls: Vec::new(),
        signer_infos: vec![ski_signer],
    };
    ski_cms.add_certificate_distinct(entry.certificate.der.clone());
    ski_cms.recalculate_version();
    assert_eq!(
        ski_cms.version, 3,
        "SubjectKeyIdentifier signer sets SignedData version to 3"
    );

    let ski_b64 = BASE64.encode(ski_cms.to_der().unwrap());
    let ski_verified = cms_verify(
        &ski_b64,
        None,
        false,
        false,
        reference_date(),
        &harness,
        &harness,
    )
    .unwrap();
    assert!(ski_verified.valid);

    // 3. Test BER indefinite-length ContentInfo + constructed OCTET STRING (0x24)
    let sd_der = {
        let full = ski_cms.to_der().unwrap();
        let (ci, _) = crate::asn1::read_tlv(&full).unwrap();
        let parts = crate::asn1::parse_all_tlvs(ci.value).unwrap();
        let (sd, _) = crate::asn1::read_tlv(parts[1].value).unwrap();
        sd.raw.to_vec()
    };
    let mut ber_ci = vec![0x30, 0x80]; // SEQUENCE indefinite
    ber_ci.extend_from_slice(&encode_oid("1.2.840.113549.1.7.2").unwrap());
    ber_ci.extend_from_slice(&[0xA0, 0x80]); // [0] EXPLICIT indefinite
    ber_ci.extend_from_slice(&sd_der);
    ber_ci.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // EOCs

    let ber_parsed = CmsSignedData::from_der(&ber_ci).expect("BER indefinite-length CMS parses");
    assert_eq!(
        ber_parsed.encap_content_info.e_content.as_deref(),
        Some(&payload[..])
    );
}

#[test]
fn ades_grading_and_revocation_poe_scenarios_match_ades_verification_spec() {
    let harness = MockTestHarness::new();
    let signer_cert = &harness.keys.get("KEY1").unwrap().1.certificate;
    let sign_time = dt("2026-06-01T00:00:00Z");

    // Grade matrix matching AdesVerificationSpec.groovy
    assert_eq!(
        grade_ades_signature(
            false,
            false,
            true,
            false,
            false,
            None,
            true,
            sign_time,
            RevocationOutcome::Good
        )
        .sub_indication,
        Some(AdesSubIndication::NO_SIGNING_CERTIFICATE_FOUND)
    );
    assert_eq!(
        grade_ades_signature(
            true,
            false,
            true,
            false,
            false,
            Some(signer_cert),
            true,
            sign_time,
            RevocationOutcome::Good
        )
        .sub_indication,
        Some(AdesSubIndication::SIG_CRYPTO_FAILURE)
    );
    assert_eq!(
        grade_ades_signature(
            true,
            true,
            false,
            false,
            false,
            Some(signer_cert),
            true,
            sign_time,
            RevocationOutcome::Good
        )
        .sub_indication,
        Some(AdesSubIndication::CERT_HASH_MISMATCH)
    );
    assert_eq!(
        grade_ades_signature(
            true,
            true,
            true,
            true,
            false,
            Some(signer_cert),
            true,
            sign_time,
            RevocationOutcome::Good
        )
        .sub_indication,
        Some(AdesSubIndication::TIMESTAMP_INVALID)
    );
    assert_eq!(
        grade_ades_signature(
            true,
            true,
            true,
            false,
            false,
            Some(signer_cert),
            true,
            dt("2020-01-01T00:00:00Z"),
            RevocationOutcome::Good
        )
        .sub_indication,
        Some(AdesSubIndication::OUT_OF_BOUNDS_NO_POE)
    );
    assert_eq!(
        grade_ades_signature(
            true,
            true,
            true,
            false,
            false,
            Some(signer_cert),
            false,
            sign_time,
            RevocationOutcome::Good
        )
        .sub_indication,
        Some(AdesSubIndication::CHAIN_INCOMPLETE)
    );
    assert_eq!(
        grade_ades_signature(
            true,
            true,
            true,
            false,
            false,
            Some(signer_cert),
            true,
            sign_time,
            RevocationOutcome::RevokedBeforeSigning
        )
        .sub_indication,
        Some(AdesSubIndication::CERT_REVOKED)
    );
    assert!(
        grade_ades_signature(
            true,
            true,
            true,
            true,
            true,
            Some(signer_cert),
            true,
            sign_time,
            RevocationOutcome::RevokedAfterSigning
        )
        .is_valid()
    );
    assert_eq!(
        grade_ades_signature(
            true,
            true,
            true,
            false,
            false,
            Some(signer_cert),
            true,
            sign_time,
            RevocationOutcome::Missing
        )
        .sub_indication,
        Some(AdesSubIndication::REVOCATION_DATA_MISSING)
    );

    // POE revocation evaluation: revoked on 2026-07-01 -> AFTER 2026-06-01 (RevokedAfterSigning), BEFORE 2026-09-02 (RevokedBeforeSigning)
    let online_revoked = CertChainAndRevocation {
        issuer_cert: Some(harness.ca_cert.clone()),
        revocations: Vec::new(),
        ocsp_states: Vec::new(),
        crl_state: Some(OnlineRevocationState::Revoked {
            revocation_time: Some(dt("2026-07-01T00:00:00Z")),
        }),
    };
    assert_eq!(
        evaluate_revocation(
            signer_cert,
            sign_time,
            &[],
            &[],
            &online_revoked,
            false,
            true
        ),
        RevocationOutcome::RevokedAfterSigning
    );
    assert_eq!(
        evaluate_revocation(
            signer_cert,
            reference_date(),
            &[],
            &[],
            &online_revoked,
            false,
            true
        ),
        RevocationOutcome::RevokedBeforeSigning
    );

    // Real revoked OCSP fixture (`ocsp_response_ceo_2015_revoked.bin`) wraps into [1] OtherRevocationInfoFormat
    let revoked_ocsp = read_resource("ocsp/ocsp_response_ceo_2015_revoked.bin");
    let choice = RevocationInfoChoice::from_ocsp_der(&revoked_ocsp).unwrap();
    assert!(choice.is_tagged());
    // Full OCSPResponse is preserved verbatim (no double wrapping)
    assert_eq!(
        ensure_full_ocsp_response(&revoked_ocsp).unwrap(),
        revoked_ocsp
    );
}

/// Post-merge guard: once `ncanode-kalkan` implements GOST R 34.10-2015, the default provider must
/// verify the real NCALayer CAdES-B signature end-to-end (skipped while kalkan is still a stub).
#[test]
fn default_crypto_verifies_real_gost2015_cades_b_when_kalkan_is_available() {
    let raw = read_resource("cades/cades-test-signed-b.p7s");
    let cms = CmsSignedData::from_der(&raw).unwrap();
    let signer = &cms.signer_infos[0];
    let cert = cms
        .x509_certificates_der()
        .map(|d| parse_cert_der(d).unwrap())
        .find(|c| signer.sid.matches_cert(c))
        .unwrap();
    let content = cms.encap_content_info.e_content.clone().unwrap();
    match verify_cms_signer_crypto(&cms, signer, &cert, &content, &DefaultCmsCrypto) {
        Ok(ok) => assert!(ok, "real GOST-2015-512 CAdES-B signature must verify"),
        Err(e) => assert!(
            e.to_string().contains("requires Kalkan"),
            "unexpected error: {e}"
        ),
    }
}
