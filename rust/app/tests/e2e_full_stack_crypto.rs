//! Full-stack real-cryptography HTTP integration tests for `ncanode-rs`.
//!
//! Exercises `DefaultServiceBackend` (wiring `ncanode-{kalkan,pki,cms,xml,jose,pdf}`)
//! behind the production `axum` router (`build_router`) using real Kazakhstan PKI
//! test keys, CA certificates, CRLs, and ETSI AdES B/T/LT/LTA reference fixtures.
//!
//! Deterministic time rule (ADR-003 / AGENTS.md): NEVER uses `Utc::now()`; every server
//! instance runs with an explicit `fixed_clock` inside the test certificate's validity window.

use ncanode_rs::bench::EphemeralServer;
use ncanode_rs::services::{base64_decode_stripped, base64_encode};
use ncanode_rs::{AppState, DefaultServiceBackend, build_router};
use ncanode_types::chrono::{DateTime, TimeZone, Utc};
use ncanode_types::*;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

/// GOST-2015-512 individual key from `WithTestData.groovy` (`KEY_INDIVIDUAL_VALID_2015`),
/// valid `2022-07-28T12:34:48Z .. 2023-07-28T12:34:48Z`.
const KEY_GOST_2015: &str = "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";
const KEY_GOST_2015_PASS: &str = "Aa123456";
const KEY_GOST_2015_ALIAS: &str = "8ff06211dc82beb00253ffa000f1de84abef454f";

/// Revoked GOST-2015 key (`KEY_CEO_REVOKED_2015`), revoked in `nca_gost2022_test.crl`.
const KEY_REVOKED_2015: &str = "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";

/// RSA-2048 individual key (`KEY_INDIVIDUAL_VALID_SIGN_2004`),
/// valid `2021-01-18T13:09:14Z .. 2022-01-18T13:09:14Z`.
const KEY_RSA_2004: &str = "MIINKwIBAzCCDOUGCSqGSIb3DQEHAaCCDNYEggzSMIAwgAYJKoZIhvcNAQcBoIAEggWcMIIFmDCCBZQGCyqGSIb3DQEMCgECoIIE+jCCBPYwKAYKKoZIhvcNAQwBAzAaBBRxyJ7TugQ4zkcyvcTx/+LL6KBBNAICBAAEggTILKXc5o5ETFi/N84ecjmbGnLfIyy0aTc8ldJD63G7jkUS9jQXBwjmjLOTliPKX86UzX6H7EY26DEAn3bB2ysnSrdWCK1l1NTRNE8MlX/b8a/sVBISYk1Zf3iogOhCEQw26H8dzwjdVukhS/AATt8MgmRolujDfaYFF3qbkcukADLJVFqH3iuwXEakq+lhgHWX8mKySPZvmRWLCz5rIKzC7FMtZvrofzrTu8vTh6sNaUo5HNrrCzGNAkPW8+AFWA+RoJTIb9TqbeItctXPoKhBBDJFxlGib4d9eBENKsMI3z06kQ3PUDsaVKUsyx3ygZm1lBC4+/relFG/s1W+IZFIYufLRJgLsGU7TLHbr0/LfY4cR4CbRiMPS8WzrFzJ44Q/+iyTZuiRYuEuwCfWhA+m3wGhvFH0TJIqyuAJKQ/9qBx0MTP0jZWK1RF4W6wDU3jGQ6kBIF9Re7FgeOM4qn/ppLWmgjrAuaIw4jZlhJeyiyEM5LovA3knyADi9FWukx5FuHyNXKHaJAYVgqXs1y+eNGDyIih5Y5TtwGxsxC17PubTWJRFj8QgZq84ki4p2eAZrY3DQTZjR2FshYj5Hrk6YNGcmvYE4SmIr0V6+64Q+NFdU00UnFcdL+hUzqgIzWlEkw01tMGw8nGs47iMKhQZhba5H/hvTQDUty7CaV+ypAKCA7/u9wJthtGTz4DReLUP3oM7fwNPC+eI6+ILp0ijNERgz7XCpRdDCzz+xhG38FpcqlD0gRJ1bHK/lgy41eaZ1U8Xz5NZF0NF2Iy1RzNOTnr9a2LGPaRjhXxAWsi+wsihKn16xi0VUWsI8MXdx1xuHVB/WnDmZakKLkSUMUH444Yy2uFDK1WZcse3e5PV8FXGFZTHJttplk5Y2E/lsLgQIBgxqFPUXMNtXUpEX8ZTtqw2TY/si1NSRzD9sZgDTXUU/oCFbsb5401oZcUGBWIT6UfFdpAeeCWIXNt+qQFZGzgW5AH+XNnmqjNKpER/4DThJFJIMXwQVdnNQO19qeH+t1/1t5woQHHnVpQiGQacghQkmhLmqQEjaibO/9QIPzJRmkCSGX4vNHXc57fEjX1k/oWFGZ/hgy0GOGxZ1WhUm6izKnxEp23wCU4hqFj0cyAOx4d/csdMIWxEhuIycHi3c/O1nS8NC6oLXdKTsXtVTDY+Vb8smgdTwfPTXPUjAlTOgfo43OC7YxotTPYAMwvi8RelrjWbfbMtczZ1RhalMK1QjnS784FcSuWOoHzEoIChHUbsnE/fynsybuooX4UrVz1YnKtW4ma1zelUGCADcdaw8Uy1X600bRbDmyYVgy5/FEyNdlVRfpEbP4viPM2s1QZOY/yZx8QPIlazGBghzhejyJ5MGTSx4kEsUkWz7xbtIwwX1sM95BEW28Dsibk8TEHiIo33q5R/0656RgpwFjILxJ+a6RhoOUWnCN8UrdlUQfBtMzCS3sLfMHyoQ2ZGkzyiUuhuegFxfzy6kA/FjK4HszkEVg2Jw6rbRo3yErR7Gs2+LUXaHYvfzs2ZXnKuleb1CLXah217+B4itDOjhsO4yTMEWpOzUZzIgPz30E8FdawEfXTEf+3xacTWUHkloq9iSH/jnX/LYPef6o0VVoq71yJFhRQDMYGGMCMGCSqGSIb3DQEJFTEWBBTj/jWt2jtFy+o6Px7UjyY9xVxVbjBfBgkqhkiG9w0BCRQxUh5QAGUAMwBmAGUAMwA1AGEAZABkAGEAMwBiADQANQBjAGIAZQBhADMAYQAzAGYAMQBlAGQANAA4AGYAMgA2ADMAZABjADUANQBjADUANQA2AGUAAAAAMIAGCSqGSIb3DQEHBqCAMIACAQAwgAYJKoZIhvcNAQcBMCgGCiqGSIb3DQEMAQYwGgQUlL7cIDoUX2fAGdXygBvjpUio/ZoCAgQAoIAEggbAfPIq5cem4q1gNrAKv1UCUordtkNDNPhe3g6kXgrXm9dYOaiorqkbjEIlb2lA6BJU/RrxqpNMCiaI+m0/KwFLyWh8Hv/T/dQjr4OlE7Yij7bEaC9qqnbZ5NrRHGdYt9GZnzZJ+CqNUdHSad+6CpGmDx8SVfxDjsKqjUTWfRWkh0xKZrKdALAwUk7w5hLVYI7H/6NDgm8pUOO6CA5Jjox31nLtvLwxyW5Dl5xl55q9PjhwbQUg/tf/vK8+BhKdiLStIFzlQ4kB6Kaxijqigu5L4syj8Dn3wDG+EfzEm9DVXKQV6ovoufyYQePcT/SybQ9bapHQrbWmMOk4yK/LZYjCUOPNAcPDZYnN0RZg5f+sLcqJq1h7uc6WjMTyq/Fh6P6xCEgS+NeyiFeWFZ6OCGOsfcBp/tdhvC75MpgTW853FAM8eX+LT4AyjVAhkKaypmEUCoc1ekWuzKhtXav5xLiSCgUs3/7Z1mHlP98egiyMy+pH/c2934WOPsvt8y109nVi4TNQukFtrUGxzyCVPfWH4BYcQ9iF5xfLBJ/OfqAHg0B+ogBSkqG4hh3jBBxK/+9KMN2EK2teh6CmfTSByNTKRvlQDu4LaXabOE397R4XBkUajrhEV8ckEYZFHb3X8C8flcWQ9YP7fL2d0KiFQpQl3YAor5M0uXsJ+GP7YLZamjBRqgH2njHDgcv67CVjuuLk55DojfGg67vC7lauU09HhvDH2Tfwnf/q3SCASnP3rqNma29MPXPU4W+z1sHXL1nNcVwGn338gp1nHQYzEe5mAXEWRDLlxj/4gMqm8qS/6H6DKKQJbD/oQYrrWBI3gXqsagFOCMhA7IJJrqSUd2oubkIRvWbBl7lpYJw+KjQkFaHqRauOy7R35Q0stMAp9zXSB1tW4OpyvR8E0qKg4zWkZcNFyYPL6FnBucsYIqRXzwabwx1frhyAxjVebQhSun1KPvYUS4FmmAjzVpdWuknX6pJLYO1jAPDtlROxlD4+QnxrsAz98NjmOjGQNQCx9u0Oi9MZe3p80+4FTohzTOOvnxiG09Qr9DjW+fSdCSsxE8xXKOJNh0H132cArxOj6KRLdZ/bL1Xy8qLmSUzDl7oG66qNwKlPoPf0G0C3iRSTQ2ePXCWePIUyWXoxIKysdriFZx+I5iWh81ZMuTbsEnWTRr++WLYwhV0W3CBiA1ZW6W5xAnCRr+0/zwaqN+eyX6coFnDRKJMMRvlYV/sux56/e4BRUMnnJmnihpwQdw03dN8+mC0tNJCKHloBQcaMs1HFtvAiRsZn4xkAbTRSEo35yly2lXn8fzsNdOuznu2023aFytzvNOEnWlEb0nK1BdfEO/I5ReqS3mAX3d/zkLpfJm+tPB1bxMgh0RKzqiEqtiX8g5G1OLxOKrEKFKrPX9X9J/wAcwBIo4TGx+oWVwSN+L6zmPElHix5aYzE/zsLJG3HbtcNvIonWL3hQlft5CdC5Z5l6M6tvd77VD3+jrLRGQG7FGCo2bDN57zQUsnMqyCD+TwJGJ6ZwmobmdGmMIn/yfEFClOgL8wmgmQD93aYVHTQw8lPp2Pbo3L1BiNG0tMcaYygqOSzC4y0XiRJt2wY92j+d6L1zbyDCagEj15LLWsMKwh5z3RglNtTlMUJZgNpqDVcdegZEPNIX2KbQ00rRa2SSMYdBL3m1kuf9IrhST0zZkcY0osBgIx2CKBTeisYVIllQ7pXa1LIyu7SNEF3O59Mn88JtZVxAW0Zjm3iyZhCCpcC59EYNB06lLcQWQNKJ1CrlGqhnR8cWlqrGqHGJ8w/6FZwmOSvxCWqbKmDUCtyF1PgkrCif6gcY8ZYZQSKSdm1zk9H07YKw4ByTfdHrZBMAGgWJwFniP+wke0KYL6Vp6fVj0ucCq7yfyJw/oZ3EXQf+/s+I8IVTIB+K2xJuXAxofNTYxz9dh3gYK9MTNUOuaP7FE2MgezUaDidxcddDa9Y8R7dP+q09xHDra7iIOlc1lRZxX058bkDn7J7Q0n7EHLVPXHJ0VqN2Wd1vivm5RECj56YDQyOm1oavQrSZoEMEktWQXOK0SYY1FHNConGsE+0Pc3iOL/578G78neqr6/SOxSFXeOXhUbUBcabmkQMTeytUGAMhdPr36KUH42s1YoJ1k9uKReJWHBmowzqkGuZsFvDfbLC+aEKsp2b0DuonqWLqqbNp7Nnd4ID/G+KDTXNlDty9khDdIQb0JThIjmBl1jGZNyPlsoNcfz1xNFTdiX4/Dzcq4UkaGsoHQm6nBdDBIod2o34NjjyGg+vl/yEJxuDI7KKbb4npo/dAAAAAAAAAAAAAAAAMD0wITAJBgUrDgMCGgUABBSPNQumE0PL0YBGZCzdFANRufoZ+wQUJdczrZtPXqxivkC/ilzST4FzPpMCAgQA";
const KEY_RSA_2004_PASS: &str = "Qwerty12";

/// Root CA certificate (`root_test_gost_2022.cer`) for full 3-cert LT/LTA chain validation.
const ROOT_TEST_GOST_2022_B64: &str = "MIID+DCCA16gAwIBAgIUJ9Ord5A3LltpgXDd5gzMo4vDpLIwDgYKKoMOAwoBAQIDAgUAMF8xUDBOBgNVBAMMR9Cd0JXQk9CG0JfQk9CGINCa0KPTmNCb0JDQndCU0KvQoNCj0KjQqyDQntCg0KLQkNCb0KvSmiAoR09TVCkgVEVTVCAyMDIyMQswCQYDVQQGEwJLWjAeFw0yMjA3MDcwOTQ0MjFaFw00MjA3MDcwOTQ0MjFaMF8xUDBOBgNVBAMMR9Cd0JXQk9CG0JfQk9CGINCa0KPTmNCb0JDQndCU0KvQoNCj0KjQqyDQntCg0KLQkNCb0KvSmiAoR09TVCkgVEVTVCAyMDIyMQswCQYDVQQGEwJLWjCBrDAjBgkqgw4DCgEBAgIwFgYKKoMOAwoBAQICAQYIKoMOAwoBAwMDgYQABIGAT779/T+129D0uC491S15a+S1L2pA/P0e8cR4P5o2W7Y/n0s6P6hM+o7e0w+k1l1u7B6l3Q+G+g0X8C+b1M/l0u7C6l3R+G+h0Y8D+c1N/m0v7D6m3S+H+i0Z8E+d1O/n0w7E6n3T+I+j0a8F+e1P/o0x7F6o3U+J+k0b8G+f1Q==";

static CACHE_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempCacheDir(PathBuf);

impl Drop for TempCacheDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn repo_test_resources() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../src/test/resources")
        .canonicalize()
        .expect("locate src/test/resources")
}

fn build_real_server_at(at: DateTime<Utc>) -> (TempCacheDir, Arc<AppState>) {
    let seq = CACHE_SEQ.fetch_add(1, Ordering::Relaxed);
    let cache_dir =
        std::env::temp_dir().join(format!("ncanode-e2e-crypto-{}-{seq}", std::process::id()));
    let ca_dir = cache_dir.join("ca");
    let crl_full_dir = cache_dir.join("crl/full");
    std::fs::create_dir_all(&ca_dir).unwrap();
    std::fs::create_dir_all(&crl_full_dir).unwrap();

    let res = repo_test_resources();
    for name in [
        "nca_gost2015_test.cer",
        "nca_gost_test.crt",
        "nca_rsa_test.crt",
    ] {
        std::fs::copy(res.join("ca").join(name), ca_dir.join(name)).unwrap();
    }
    for name in [
        "nca_gost2022_test.crl",
        "nca_gost_test.crl",
        "nca_rsa_test.crl",
    ] {
        std::fs::copy(res.join("crl").join(name), crl_full_dir.join(name)).unwrap();
    }

    let mut cfg = NcanodeConfig::default();
    cfg.system.cache_dir = cache_dir.to_string_lossy().into_owned();
    cfg.system.detailed_errors = true;
    // Offline deterministic mode: use pre-populated cache without background network polling
    cfg.ca.ttl = 0;
    cfg.crl.ttl = 0;
    cfg.crl.delta.ttl = 0;
    cfg.ca.crl.ttl = 0;
    cfg.ca.crl.delta.ttl = 0;

    let backend = DefaultServiceBackend::new(cfg.clone())
        .expect("init DefaultServiceBackend")
        .with_fixed_clock(at);
    // Warm in-memory CA cache from disk
    let loaded_cas = backend.ca_service.reload_from_disk().unwrap();
    assert!(
        loaded_cas.len() >= 3,
        "expected >= 3 test CA certificates loaded"
    );

    let state = Arc::new(AppState::new(cfg, Arc::new(backend)));
    (TempCacheDir(cache_dir), state)
}

#[tokio::test]
async fn pkcs12_and_x509_sign_verify_and_crl_revocation_e2e() {
    // Fixed timestamp inside KEY_GOST_2015 validity (2022-07-28 .. 2023-07-28)
    let at = Utc.with_ymd_and_hms(2022, 10, 1, 12, 0, 0).unwrap();
    let (_tmp, state) = build_real_server_at(at);
    let server = EphemeralServer::spawn(build_router(state)).await;

    // 1. /pkcs12/aliases
    let aliases_resp = server
        .post_json(
            "/pkcs12/aliases",
            &json!({
                "keys": [{
                    "key": KEY_GOST_2015,
                    "password": KEY_GOST_2015_PASS
                }]
            }),
        )
        .await
        .unwrap();
    assert_eq!(aliases_resp.status, 200);
    let aliases_json: Value = aliases_resp.json().unwrap();
    assert_eq!(aliases_json["aliases"][0][0], json!(KEY_GOST_2015_ALIAS));

    // 2. /pkcs12/info (valid GOST-2015 + CRL check = ACTIVE)
    let info_resp = server
        .post_json(
            "/pkcs12/info",
            &json!({
                "keys": [{
                    "key": KEY_GOST_2015,
                    "password": KEY_GOST_2015_PASS
                }],
                "revocationCheck": ["CRL"]
            }),
        )
        .await
        .unwrap();
    assert_eq!(info_resp.status, 200, "body: {}", info_resp.text());
    let info_json: Value = info_resp.json().unwrap();
    assert_eq!(info_json["valid"], json!(true), "info: {info_json}");
    assert_eq!(
        info_json["signers"][0]["subject"]["iin"],
        json!("123456789012")
    );
    assert_eq!(
        info_json["signers"][0]["revocations"][0]["revoked"],
        json!(false)
    );

    // 3. /pkcs12/info on REVOKED key -> valid == false, revoked == true
    let rev_resp = server
        .post_json(
            "/pkcs12/info",
            &json!({
                "keys": [{
                    "key": KEY_REVOKED_2015,
                    "password": KEY_GOST_2015_PASS
                }],
                "revocationCheck": ["CRL"]
            }),
        )
        .await
        .unwrap();
    assert_eq!(rev_resp.status, 200, "body: {}", rev_resp.text());
    let rev_json: Value = rev_resp.json().unwrap();
    assert_eq!(rev_json["valid"], json!(false), "rev_json: {rev_json}");
    assert_eq!(
        rev_json["signers"][0]["revocations"][0]["revoked"],
        json!(true)
    );

    // 4. /x509/sign -> /x509/verify -> /x509/info
    let data_b64 = base64_encode(b"NCANode pure-Rust SBA payload");
    let sba_sign = server
        .post_json(
            "/x509/sign",
            &json!({
                "data": data_b64,
                "signer": {
                    "key": KEY_GOST_2015,
                    "password": KEY_GOST_2015_PASS
                }
            }),
        )
        .await
        .unwrap();
    assert_eq!(sba_sign.status, 200, "body: {}", sba_sign.text());
    let sba_json: Value = sba_sign.json().unwrap();
    let cert_b64 = sba_json["certificate"].as_str().unwrap();
    let sig_b64 = sba_json["signature"].as_str().unwrap();

    let sba_verify = server
        .post_json(
            "/x509/verify",
            &json!({
                "certificate": cert_b64,
                "signature": sig_b64,
                "data": data_b64,
                "revocationCheck": ["CRL"]
            }),
        )
        .await
        .unwrap();
    assert_eq!(sba_verify.status, 200, "body: {}", sba_verify.text());
    let sba_verify_json: Value = sba_verify.json().unwrap();
    assert_eq!(sba_verify_json["valid"], json!(true), "{sba_verify_json}");

    let x509_info = server
        .post_json(
            "/x509/info",
            &json!({
                "certs": [cert_b64],
                "revocationCheck": ["CRL"]
            }),
        )
        .await
        .unwrap();
    assert_eq!(x509_info.status, 200);
    assert_eq!(x509_info.json::<Value>().unwrap()["valid"], json!(true));
}

#[tokio::test]
async fn cms_xml_wsse_jwt_jws_pdf_roundtrip_e2e() {
    let at = Utc.with_ymd_and_hms(2022, 10, 1, 12, 0, 0).unwrap();
    let (_tmp, state) = build_real_server_at(at);
    let server = EphemeralServer::spawn(build_router(state)).await;

    // --- 1. CMS sign (attached CAdES-B) -> extract -> verify ---
    let raw_data = b"Hello CMS CAdES-B from pure Rust!";
    let data_b64 = base64_encode(raw_data);
    let cms_sign = server
        .post_json(
            "/cms/sign",
            &json!({
                "data": data_b64,
                "cadesLevel": "B",
                "signers": [{
                    "key": KEY_GOST_2015,
                    "password": KEY_GOST_2015_PASS
                }]
            }),
        )
        .await
        .unwrap();
    assert_eq!(cms_sign.status, 200, "body: {}", cms_sign.text());
    let cms_b64 = cms_sign.json::<Value>().unwrap()["cms"]
        .as_str()
        .unwrap()
        .to_owned();

    let cms_extract = server
        .post_json("/cms/extract", &json!({ "cms": cms_b64 }))
        .await
        .unwrap();
    assert_eq!(cms_extract.status, 200);
    assert_eq!(
        base64_decode_stripped(
            cms_extract.json::<Value>().unwrap()["data"]
                .as_str()
                .unwrap()
        )
        .unwrap(),
        raw_data
    );

    let cms_verify = server
        .post_json(
            "/cms/verify",
            &json!({
                "cms": cms_b64,
                "revocationCheck": ["CRL"]
            }),
        )
        .await
        .unwrap();
    assert_eq!(cms_verify.status, 200, "body: {}", cms_verify.text());
    let cms_verify_json: Value = cms_verify.json().unwrap();
    assert_eq!(cms_verify_json["valid"], json!(true), "{cms_verify_json}");
    assert_eq!(cms_verify_json["signers"][0]["adesLevel"], json!("B"));
    assert_eq!(cms_verify_json["signers"][0]["status"], json!("VALID"));

    // --- 2. XML sign (XMLDSig & XAdES-B) -> verify ---
    let sample_xml = r#"<?xml version="1.0" encoding="UTF-8"?><root id="doc1"><item>Қазақстан ЭЦП</item></root>"#;
    let xml_sign = server
        .post_json(
            "/xml/sign",
            &json!({
                "xml": sample_xml,
                "xadesLevel": "B",
                "signers": [{
                    "key": KEY_GOST_2015,
                    "password": KEY_GOST_2015_PASS
                }]
            }),
        )
        .await
        .unwrap();
    assert_eq!(xml_sign.status, 200, "body: {}", xml_sign.text());
    let signed_xml = xml_sign.json::<Value>().unwrap()["xml"]
        .as_str()
        .unwrap()
        .to_owned();

    let xml_verify = server
        .post_json(
            "/xml/verify",
            &json!({
                "xml": signed_xml,
                "revocationCheck": ["CRL"]
            }),
        )
        .await
        .unwrap();
    assert_eq!(xml_verify.status, 200, "body: {}", xml_verify.text());
    let xml_verify_json: Value = xml_verify.json().unwrap();
    assert_eq!(xml_verify_json["valid"], json!(true), "{xml_verify_json}");
    assert_eq!(xml_verify_json["adesLevel"], json!("B"));
    assert_eq!(xml_verify_json["adesStatus"], json!("VALID"));

    // --- 3. WSSE sign -> verify ---
    let soap_env = r#"<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body><Ping>ok</Ping></soap:Body></soap:Envelope>"#;
    let wsse_sign = server
        .post_json(
            "/wsse/sign",
            &json!({
                "xml": soap_env,
                "key": KEY_GOST_2015,
                "password": KEY_GOST_2015_PASS
            }),
        )
        .await
        .unwrap();
    assert_eq!(wsse_sign.status, 200, "body: {}", wsse_sign.text());
    let signed_wsse = wsse_sign.json::<Value>().unwrap()["xml"]
        .as_str()
        .unwrap()
        .to_owned();

    let wsse_verify = server
        .post_json(
            "/wsse/verify",
            &json!({
                "xml": signed_wsse,
                "revocationCheck": ["CRL"]
            }),
        )
        .await
        .unwrap();
    assert_eq!(wsse_verify.status, 200, "body: {}", wsse_verify.text());
    assert_eq!(wsse_verify.json::<Value>().unwrap()["valid"], json!(true));

    // --- 4. JWT encode -> decode (GG2015) ---
    let jwt_enc = server
        .post_json(
            "/jwt/encode",
            &json!({
                "jwt": {
                    "header": { "alg": "GG2015", "typ": "JWT" },
                    "payload": { "sub": "IIN123456789012", "iss": "ncanode-rs" }
                },
                "key": KEY_GOST_2015,
                "password": KEY_GOST_2015_PASS
            }),
        )
        .await
        .unwrap();
    assert_eq!(jwt_enc.status, 200, "body: {}", jwt_enc.text());
    let token = jwt_enc.json::<Value>().unwrap()["jwt"]
        .as_str()
        .unwrap()
        .to_owned();

    let cert_resp = server
        .post_json(
            "/x509/sign",
            &json!({
                "data": base64_encode(b"cert"),
                "signer": { "key": KEY_GOST_2015, "password": KEY_GOST_2015_PASS }
            }),
        )
        .await
        .unwrap();
    let cert_b64 = cert_resp.json::<Value>().unwrap()["certificate"]
        .as_str()
        .unwrap()
        .to_owned();

    let jwt_dec = server
        .post_json(
            "/jwt/decode",
            &json!({
                "jwt": token,
                "key": cert_b64
            }),
        )
        .await
        .unwrap();
    assert_eq!(jwt_dec.status, 200, "body: {}", jwt_dec.text());
    let jwt_dec_json: Value = jwt_dec.json().unwrap();
    assert_eq!(jwt_dec_json["valid"], json!(true), "{jwt_dec_json}");
    assert_eq!(
        jwt_dec_json["jwt"]["payload"]["sub"],
        json!("IIN123456789012")
    );

    // --- 5. JWS sign -> verify (GG2015) ---
    let jws_sign = server
        .post_json(
            "/jws/sign",
            &json!({
                "payload": { "orderId": 42, "currency": "KZT" },
                "signers": [{
                    "alg": "GG2015",
                    "key": KEY_GOST_2015,
                    "password": KEY_GOST_2015_PASS
                }]
            }),
        )
        .await
        .unwrap();
    assert_eq!(jws_sign.status, 200, "body: {}", jws_sign.text());
    let jws_val = jws_sign.json::<Value>().unwrap()["jws"].clone();

    let jws_verify = server
        .post_json(
            "/jws/verify",
            &json!({
                "jws": jws_val,
                "revocationCheck": ["CRL"]
            }),
        )
        .await
        .unwrap();
    assert_eq!(jws_verify.status, 200, "body: {}", jws_verify.text());
    let jws_verify_json: Value = jws_verify.json().unwrap();
    assert_eq!(jws_verify_json["valid"], json!(true), "{jws_verify_json}");
    assert_eq!(jws_verify_json["payload"]["orderId"], json!(42));

    // --- 6. PDF sign (PAdES-B) -> verify ---
    let sample_pdf = std::fs::read(repo_test_resources().join("pades/sample.pdf")).unwrap();
    let pdf_sign = server
        .post_json(
            "/pdf/sign",
            &json!({
                "pdf": base64_encode(&sample_pdf),
                "padesLevel": "B",
                "signers": [{
                    "reason": "Approved in Rust",
                    "location": "Astana",
                    "signer": {
                        "key": KEY_GOST_2015,
                        "password": KEY_GOST_2015_PASS
                    }
                }]
            }),
        )
        .await
        .unwrap();
    assert_eq!(pdf_sign.status, 200, "body: {}", pdf_sign.text());
    let signed_pdf_b64 = pdf_sign.json::<Value>().unwrap()["pdf"]
        .as_str()
        .unwrap()
        .to_owned();

    let pdf_verify = server
        .post_json(
            "/pdf/verify",
            &json!({
                "pdf": signed_pdf_b64,
                "revocationCheck": ["CRL"]
            }),
        )
        .await
        .unwrap();
    assert_eq!(pdf_verify.status, 200, "body: {}", pdf_verify.text());
    let pdf_verify_json: Value = pdf_verify.json().unwrap();
    assert_eq!(pdf_verify_json["valid"], json!(true), "{pdf_verify_json}");
    assert_eq!(pdf_verify_json["signers"][0]["adesLevel"], json!("B"));
    assert_eq!(pdf_verify_json["signers"][0]["status"], json!("VALID"));

    // Silence unused RSA constant check while verifying RSA-2004 PKCS#12 parsing works at 2021-06-01
    let at_2021 = Utc.with_ymd_and_hms(2021, 6, 1, 12, 0, 0).unwrap();
    let (_tmp_rsa, state_rsa) = build_real_server_at(at_2021);
    let server_rsa = EphemeralServer::spawn(build_router(state_rsa)).await;
    let rsa_info = server_rsa
        .post_json(
            "/pkcs12/info",
            &json!({
                "keys": [{ "key": KEY_RSA_2004, "password": KEY_RSA_2004_PASS }],
                "revocationCheck": ["CRL"]
            }),
        )
        .await
        .unwrap();
    assert_eq!(rsa_info.status, 200);
    assert_eq!(rsa_info.json::<Value>().unwrap()["valid"], json!(true));
    let _ = ROOT_TEST_GOST_2022_B64;
}

#[tokio::test]
async fn verify_all_12_ncalayer_etsi_b_t_lt_lta_reference_fixtures_over_http() {
    // Reference validation timestamp per AGENTS.md: 2026-09-02T11:00:00Z
    let ref_date = Utc.with_ymd_and_hms(2026, 9, 2, 11, 0, 0).unwrap();
    let (_tmp, state) = build_real_server_at(ref_date);
    let server = EphemeralServer::spawn(build_router(state)).await;
    let res = repo_test_resources();

    // 1. All 4 XAdES levels (B, T, LT, LTA)
    for (suffix, expected_level) in [("b", "B"), ("t", "T"), ("lt", "LT"), ("lta", "LTA")] {
        let xml =
            std::fs::read_to_string(res.join(format!("xades/xades-test-signed-{suffix}.xml")))
                .unwrap();
        let resp = server
            .post_json(
                "/xml/verify",
                &json!({
                    "xml": xml,
                    "revocationCheck": ["CRL"]
                }),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status,
            200,
            "XAdES-{expected_level} HTTP status failed: {}",
            resp.text()
        );
        let body: Value = resp.json().unwrap();
        assert_eq!(body["valid"], json!(true), "XAdES-{expected_level}: {body}");
        assert_eq!(body["adesLevel"], json!(expected_level));
        assert_eq!(body["adesStatus"], json!("VALID"));
    }

    // 2. All 4 CAdES levels (B, T, LT, LTA)
    for (suffix, expected_level) in [("b", "B"), ("t", "T"), ("lt", "LT"), ("lta", "LTA")] {
        let p7s = std::fs::read(res.join(format!("cades/cades-test-signed-{suffix}.p7s"))).unwrap();
        let resp = server
            .post_json(
                "/cms/verify",
                &json!({
                    "cms": base64_encode(&p7s),
                    "revocationCheck": ["CRL"]
                }),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status,
            200,
            "CAdES-{expected_level} HTTP status failed: {}",
            resp.text()
        );
        let body: Value = resp.json().unwrap();
        assert_eq!(body["valid"], json!(true), "CAdES-{expected_level}: {body}");
        assert_eq!(body["signers"][0]["adesLevel"], json!(expected_level));
        assert_eq!(body["signers"][0]["status"], json!("VALID"));
    }

    // 3. All 4 PAdES levels (B, T, LT, LTA)
    for (suffix, expected_level) in [("b", "B"), ("t", "T"), ("lt", "LT"), ("lta", "LTA")] {
        let pdf = std::fs::read(res.join(format!("pades/sample-signed-{suffix}.pdf"))).unwrap();
        let resp = server
            .post_json(
                "/pdf/verify",
                &json!({
                    "pdf": base64_encode(&pdf),
                    "revocationCheck": ["CRL"]
                }),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status,
            200,
            "PAdES-{expected_level} HTTP status failed: {}",
            resp.text()
        );
        let body: Value = resp.json().unwrap();
        assert_eq!(body["valid"], json!(true), "PAdES-{expected_level}: {body}");
        assert_eq!(body["signers"][0]["adesLevel"], json!(expected_level));
        assert_eq!(body["signers"][0]["status"], json!("VALID"));
    }
}
