//! End-to-end HTTP router integration tests for `ncanode-rs` (`axum`).
//!
//! Tests all 25 routes, request validation (`@NotEmpty` / `@NotNull`), `ErrorResponse`
//! formatting (`NCANODE_DEBUG=false` vs `true`), `NCANODE_MAX_JSON_STRING_LENGTH`,
//! Actuator health & warmup `/*/verify` 503 interceptor, OpenAPI 3.1 JSON/YAML, CORS,
//! and the benchmark/parity harness.
//!
//! Deterministic time rule (ADR-003): NEVER calls `Utc::now()` — uses fixed timestamp
//! `2026-09-02T11:00:00Z`.

use ncanode_rs::bench::{
    BenchCase, EphemeralServer, bench_router, compare_json_parity, format_markdown_table,
};
use ncanode_rs::services::ready_res;
use ncanode_rs::{AppState, ServiceBackend, ServiceFuture, banner, build_router};
use ncanode_types::chrono::{DateTime, TimeZone, Utc};
use ncanode_types::*;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::sync::Arc;

fn fixed_validation_time() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 9, 2, 11, 0, 0).unwrap()
}

struct MockServiceBackend {
    ca_ready: bool,
    crl_ready: bool,
}

impl Default for MockServiceBackend {
    fn default() -> Self {
        Self {
            ca_ready: true,
            crl_ready: true,
        }
    }
}

impl ServiceBackend for MockServiceBackend {
    fn now(&self) -> DateTime<Utc> {
        fixed_validation_time()
    }

    fn is_ca_ready(&self) -> bool {
        self.ca_ready
    }

    fn is_crl_ready(&self) -> bool {
        self.crl_ready
    }

    fn pkcs12_aliases<'a>(
        &'a self,
        req: Pkcs12InfoRequest,
    ) -> ServiceFuture<'a, Pkcs12AliasesResponse> {
        if req.keys[0].password == "bad-pass" {
            return ready_res(Err(AppError::key_with_details(
                messages::KEY_INVALID_PASSWORD,
                "MAC verification failed",
            )));
        }
        ready_res(Ok(Pkcs12AliasesResponse::ok(vec![vec![
            "e3fe35adda3b45cbea3a3f1ed48f263dc55c556e".into(),
        ]])))
    }

    fn pkcs12_info<'a>(
        &'a self,
        _req: Pkcs12InfoRequest,
        at: DateTime<Utc>,
    ) -> ServiceFuture<'a, VerificationResponse> {
        let mut resp = VerificationResponse::from_certs(true, Vec::new());
        resp.best_signature_time = Some(at);
        ready_res(Ok(resp))
    }

    fn x509_info<'a>(
        &'a self,
        req: X509InfoRequest,
        _at: DateTime<Utc>,
    ) -> ServiceFuture<'a, VerificationResponse> {
        if req.certs.is_empty() {
            return ready_res(Ok(VerificationResponse::from_certs(false, Vec::new())));
        }
        ready_res(Ok(VerificationResponse::with_optional_certs(
            false,
            vec![None],
            messages::cert_invalid(0),
        )))
    }

    fn x509_sign<'a>(&'a self, _req: SbaSignRequest) -> ServiceFuture<'a, SbaSignResponse> {
        ready_res(Ok(SbaSignResponse::ok("Y2VydA==", "c2ln")))
    }

    fn x509_verify<'a>(
        &'a self,
        req: SbaVerifyRequest,
        _at: DateTime<Utc>,
    ) -> ServiceFuture<'a, VerificationResponse> {
        if req.certificate == "YXNkYXNk" {
            return ready_res(Ok(VerificationResponse::with_optional_certs(
                false,
                vec![None],
                messages::cert_invalid(0),
            )));
        }
        ready_res(Ok(VerificationResponse::from_certs(true, Vec::new())))
    }

    fn cms_sign<'a>(&'a self, req: CmsCreateRequest) -> ServiceFuture<'a, CmsResponse> {
        if req.data.as_deref() == Some("trigger-500") {
            return ready_res(Err(AppError::server_with_details(
                "Error signing CMS",
                "simulated TSP IO error",
            )));
        }
        ready_res(Ok(CmsResponse::ok("U0lHTkVEX0NNUw==")))
    }

    fn cms_sign_add<'a>(&'a self, req: CmsCreateRequest) -> ServiceFuture<'a, CmsResponse> {
        if req.cades_level.is_some() {
            return ready_res(Err(AppError::client(
                "cadesLevel is not supported on /cms/sign/add; use /cms/extend",
            )));
        }
        ready_res(Ok(CmsResponse::ok("Q09fU0lHTkVEX0NNUw==")))
    }

    fn cms_extend<'a>(&'a self, _req: CmsExtendRequest) -> ServiceFuture<'a, CmsResponse> {
        ready_res(Ok(CmsResponse::ok("RVhURU5ERURfQ01T")))
    }

    fn cms_verify<'a>(
        &'a self,
        req: CmsVerifyRequest,
        at: DateTime<Utc>,
    ) -> ServiceFuture<'a, CmsVerificationResponse> {
        let signer = CmsSignerInfo {
            certificates: Vec::new(),
            tsp: None,
            ades_level: Some(AdesLevel::B),
            best_signature_time: Some(at),
            status: Some(AdesValidationStatus::VALID),
            sub_indication: None,
            message: Some(format!("ocsp={},crl={}", req.check_ocsp(), req.check_crl())),
        };
        ready_res(Ok(CmsVerificationResponse::ok(true, vec![signer])))
    }

    fn cms_extract<'a>(&'a self, _req: CmsVerifyRequest) -> ServiceFuture<'a, CmsDataResponse> {
        ready_res(Ok(CmsDataResponse::ok("bG9sX2tlaw==")))
    }

    fn xml_sign<'a>(&'a self, _req: XmlSignRequest) -> ServiceFuture<'a, XmlSignResponse> {
        ready_res(Ok(XmlSignResponse::ok("<a><ds:Signature/></a>")))
    }

    fn xml_verify<'a>(
        &'a self,
        _req: XmlVerifyRequest,
        at: DateTime<Utc>,
    ) -> ServiceFuture<'a, VerificationResponse> {
        let mut resp = VerificationResponse::from_certs(true, Vec::new());
        resp.ades_level = Some(AdesLevel::LTA);
        resp.ades_status = Some(AdesValidationStatus::VALID);
        resp.best_signature_time = Some(at);
        ready_res(Ok(resp))
    }

    fn wsse_sign<'a>(&'a self, _req: WsseSignRequest) -> ServiceFuture<'a, XmlSignResponse> {
        ready_res(Ok(XmlSignResponse::ok(
            "<SOAP-ENV:Envelope><SOAP-ENV:Header/></SOAP-ENV:Envelope>",
        )))
    }

    fn wsse_verify<'a>(
        &'a self,
        _req: XmlVerifyRequest,
        _at: DateTime<Utc>,
    ) -> ServiceFuture<'a, VerificationResponse> {
        ready_res(Ok(VerificationResponse::from_certs(true, Vec::new())))
    }

    fn jwt_encode<'a>(&'a self, _req: JwtEncodeRequest) -> ServiceFuture<'a, JwtEncodeResponse> {
        ready_res(Ok(JwtEncodeResponse::ok("hdr.pld.sig")))
    }

    fn jwt_decode<'a>(
        &'a self,
        _req: JwtDecodeRequest,
        _at: DateTime<Utc>,
    ) -> ServiceFuture<'a, JwtDecodeResponse> {
        let mut jwt = DecodedJwt::default();
        jwt.header.insert("alg".into(), json!("GG2015"));
        jwt.header.insert("typ".into(), json!("JWT"));
        jwt.payload.insert("sub".into(), json!("int-test"));
        ready_res(Ok(JwtDecodeResponse::ok(true, jwt)))
    }

    fn jws_sign<'a>(&'a self, _req: JwsSignRequest) -> ServiceFuture<'a, JwsSignResponse> {
        ready_res(Ok(JwsSignResponse::ok(json!({
            "payload": "eyJzdWIiOiJpbnQtdGVzdCJ9",
            "signatures": [{ "protected": "eyJhbGciOiJHRzIwMTUifQ", "signature": "c2ln" }]
        }))))
    }

    fn jws_sign_add<'a>(&'a self, _req: JwsSignRequest) -> ServiceFuture<'a, JwsSignResponse> {
        ready_res(Ok(JwsSignResponse::ok(json!({
            "payload": "eyJzdWIiOiJpbnQtdGVzdCJ9",
            "signatures": [
                { "protected": "p1", "signature": "s1" },
                { "protected": "p2", "signature": "s2" }
            ]
        }))))
    }

    fn jws_verify<'a>(
        &'a self,
        _req: JwsVerifyRequest,
        _at: DateTime<Utc>,
    ) -> ServiceFuture<'a, JwsVerifyResponse> {
        ready_res(Ok(JwsVerifyResponse::ok(
            true,
            Vec::new(),
            Some(json!({"sub": "int-test"})),
        )))
    }

    fn pdf_sign<'a>(&'a self, _req: PdfSignRequest) -> ServiceFuture<'a, PdfSignResponse> {
        ready_res(Ok(PdfSignResponse::ok("U0lHTkVEX1BERg==")))
    }

    fn pdf_extend<'a>(&'a self, _req: PdfExtendRequest) -> ServiceFuture<'a, PdfSignResponse> {
        ready_res(Ok(PdfSignResponse::ok("RVhURU5ERURfUERGPw==")))
    }

    fn pdf_verify<'a>(
        &'a self,
        req: PdfVerifyRequest,
        at: DateTime<Utc>,
    ) -> ServiceFuture<'a, PdfVerificationResponse> {
        if req.pdf == "unsigned-pdf" {
            return ready_res(Err(AppError::client(messages::PDF_NO_SIGNATURES)));
        }
        let info = PdfSignerInfo {
            valid: true,
            ades_level: Some(AdesLevel::LTA),
            best_signature_time: Some(at),
            status: Some(AdesValidationStatus::VALID),
            ..Default::default()
        };
        ready_res(Ok(PdfVerificationResponse::ok(true, vec![info])))
    }
}

#[tokio::test]
async fn home_page_actuator_and_openapi_endpoints_match_spring_boot() {
    let cfg = NcanodeConfig {
        swagger_relative_path: "/api-prefix".to_string(),
        ..Default::default()
    };
    let state = Arc::new(AppState::new(cfg, Arc::new(MockServiceBackend::default())));
    let server = EphemeralServer::spawn(build_router(state)).await;

    // GET /
    let home = server.get("/").await.unwrap();
    assert_eq!(home.status, 200);
    assert!(
        home.headers
            .get("content-type")
            .unwrap()
            .starts_with("text/html")
    );
    let html = home.text();
    assert!(!html.contains("#{VERSION}"));
    assert!(!html.contains("#{BANNER}"));
    assert!(html.contains("NCANode v3.0.0"));
    assert!(html.contains(banner()));

    // GET /actuator/health (UP)
    let health = server.get("/actuator/health").await.unwrap();
    assert_eq!(health.status, 200);
    assert_eq!(
        health.json::<Value>().unwrap(),
        json!({
            "status": "UP",
            "components": {
                "ca": { "status": "UP" },
                "crl": { "status": "UP" }
            }
        })
    );

    // GET /v3/api-docs (JSON) & /v3/api-docs.yaml & /v3/api-docs/swagger-config
    let docs_json = server.get("/v3/api-docs").await.unwrap();
    assert_eq!(docs_json.status, 200);
    let spec: Value = docs_json.json().unwrap();
    assert_eq!(spec["openapi"], "3.1.0");
    assert_eq!(spec["servers"][0]["url"], "/api-prefix");
    let paths = spec["paths"].as_object().unwrap();
    assert_eq!(paths.len(), 22);
    for expected_path in [
        "/pkcs12/aliases",
        "/pkcs12/info",
        "/x509/info",
        "/x509/sign",
        "/x509/verify",
        "/cms/sign",
        "/cms/sign/add",
        "/cms/extend",
        "/cms/verify",
        "/cms/extract",
        "/xml/sign",
        "/xml/verify",
        "/wsse/sign",
        "/wsse/verify",
        "/jwt/encode",
        "/jwt/decode",
        "/jws/sign",
        "/jws/sign/add",
        "/jws/verify",
        "/pdf/sign",
        "/pdf/extend",
        "/pdf/verify",
    ] {
        assert!(paths.contains_key(expected_path), "missing {expected_path}");
    }
    assert_eq!(spec["components"]["schemas"].as_object().unwrap().len(), 45);

    let docs_yaml = server.get("/v3/api-docs.yaml").await.unwrap();
    assert_eq!(docs_yaml.status, 200);
    assert!(docs_yaml.text().contains("  url: \"/api-prefix\"\n"));

    let swagger_cfg = server.get("/v3/api-docs/swagger-config").await.unwrap();
    assert_eq!(swagger_cfg.status, 200);
    assert_eq!(
        swagger_cfg.json::<Value>().unwrap()["url"],
        "/api-prefix/v3/api-docs"
    );
}

#[tokio::test]
async fn all_20_post_routes_serve_valid_responses_with_fixed_clock() {
    let state = Arc::new(AppState::new(
        NcanodeConfig::default(),
        Arc::new(MockServiceBackend::default()),
    ));
    let server = EphemeralServer::spawn(build_router(state)).await;

    // 1. /pkcs12/aliases
    let r = server
        .post_json(
            "/pkcs12/aliases",
            &json!({ "keys": [{ "key": "k", "password": "p" }] }),
        )
        .await
        .unwrap();
    assert_eq!(r.status, 200);
    assert_eq!(
        r.json::<Pkcs12AliasesResponse>().unwrap().aliases[0][0],
        "e3fe35adda3b45cbea3a3f1ed48f263dc55c556e"
    );

    // 2. /pkcs12/info
    let r = server
        .post_json(
            "/pkcs12/info",
            &json!({ "keys": [{ "key": "k", "password": "p" }] }),
        )
        .await
        .unwrap();
    assert_eq!(r.status, 200);
    assert_eq!(
        r.json::<Value>().unwrap()["bestSignatureTime"],
        "2026-09-02T11:00:00.000+00:00"
    );

    // 3. /x509/info (empty certs allowed -> valid=false)
    let r = server
        .post_json("/x509/info", &json!({ "certs": [] }))
        .await
        .unwrap();
    assert_eq!(r.status, 200);
    assert!(!r.json::<VerificationResponse>().unwrap().valid);

    // 4. /x509/sign
    let r = server
        .post_json(
            "/x509/sign",
            &json!({ "data": "hello", "signer": { "key": "k", "password": "p" } }),
        )
        .await
        .unwrap();
    assert_eq!(r.status, 200);
    assert_eq!(r.json::<SbaSignResponse>().unwrap().certificate, "Y2VydA==");

    // 5. /x509/verify (invalid cert -> HTTP 200 with [0]: Invalid certificate given.)
    let r = server
        .post_json(
            "/x509/verify",
            &json!({ "certificate": "YXNkYXNk", "signature": "YXNk", "data": "x" }),
        )
        .await
        .unwrap();
    assert_eq!(r.status, 200);
    let v = r.json::<Value>().unwrap();
    assert_eq!(v["message"], "[0]: Invalid certificate given.");
    assert_eq!(v["signers"], json!([null]));

    // 6-10. /cms/{sign, sign/add, extend, verify, extract}
    let r = server
        .post_json(
            "/cms/sign",
            &json!({ "data": "bG9s", "signers": [{ "key": "k", "password": "p" }] }),
        )
        .await
        .unwrap();
    assert_eq!(r.status, 200);
    assert_eq!(r.json::<CmsResponse>().unwrap().cms, "U0lHTkVEX0NNUw==");

    let r = server
        .post_json(
            "/cms/sign/add",
            &json!({ "cms": "MII", "signers": [{ "key": "k", "password": "p" }] }),
        )
        .await
        .unwrap();
    assert_eq!(r.status, 200);

    let r = server
        .post_json("/cms/extend", &json!({ "cms": "MII", "cadesLevel": "LTA" }))
        .await
        .unwrap();
    assert_eq!(r.status, 200);

    let r = server
        .post_json(
            "/cms/verify",
            &json!({ "cms": "MII", "revocationCheck": ["OCSP", "CRL"] }),
        )
        .await
        .unwrap();
    assert_eq!(r.status, 200);
    let cv: CmsVerificationResponse = r.json().unwrap();
    assert_eq!(cv.signers[0].message.as_deref(), Some("ocsp=true,crl=true"));
    assert_eq!(
        cv.signers[0].best_signature_time,
        Some(fixed_validation_time())
    );

    let r = server
        .post_json("/cms/extract", &json!({ "cms": "MII" }))
        .await
        .unwrap();
    assert_eq!(r.status, 200);
    assert_eq!(r.json::<CmsDataResponse>().unwrap().data, "bG9sX2tlaw==");

    // 11-14. /xml/{sign, verify} & /wsse/{sign, verify}
    let r = server
        .post_json(
            "/xml/sign",
            &json!({ "xml": "<a/>", "signers": [{ "key": "k", "password": "p" }] }),
        )
        .await
        .unwrap();
    assert_eq!(r.status, 200);

    let r = server
        .post_json("/xml/verify", &json!({ "xml": "<a/>" }))
        .await
        .unwrap();
    assert_eq!(r.status, 200);
    assert_eq!(
        r.json::<VerificationResponse>().unwrap().ades_level,
        Some(AdesLevel::LTA)
    );

    let r = server
        .post_json(
            "/wsse/sign",
            &json!({ "xml": "<env/>", "key": "k", "password": "p" }),
        )
        .await
        .unwrap();
    assert_eq!(r.status, 200);

    let r = server
        .post_json("/wsse/verify", &json!({ "xml": "<env/>" }))
        .await
        .unwrap();
    assert_eq!(r.status, 200);

    // 15-19. /jwt/{encode, decode} & /jws/{sign, sign/add, verify}
    let r = server
        .post_json(
            "/jwt/encode",
            &json!({
                "jwt": { "header": { "alg": "GG2015", "typ": "JWT" }, "payload": { "sub": "int-test" } },
                "key": "k",
                "password": "p"
            }),
        )
        .await
        .unwrap();
    assert_eq!(r.status, 200);
    assert_eq!(r.json::<JwtEncodeResponse>().unwrap().jwt, "hdr.pld.sig");

    let r = server
        .post_json(
            "/jwt/decode",
            &json!({ "jwt": "hdr.pld.sig", "key": "cert" }),
        )
        .await
        .unwrap();
    assert_eq!(r.status, 200);
    assert_eq!(
        r.json::<JwtDecodeResponse>().unwrap().jwt.payload["sub"],
        "int-test"
    );

    let r = server
        .post_json(
            "/jws/sign",
            &json!({
                "payload": { "sub": "int-test" },
                "signers": [{ "alg": "GG2015", "key": "k", "password": "p" }]
            }),
        )
        .await
        .unwrap();
    assert_eq!(r.status, 200);

    let r = server
        .post_json(
            "/jws/sign/add",
            &json!({
                "jws": { "signatures": [] },
                "signers": [{ "alg": "GG2015", "key": "k", "password": "p" }]
            }),
        )
        .await
        .unwrap();
    assert_eq!(r.status, 200);
    assert_eq!(
        r.json::<Value>().unwrap()["jws"]["signatures"]
            .as_array()
            .unwrap()
            .len(),
        2
    );

    let r = server
        .post_json("/jws/verify", &json!({ "jws": { "signatures": [] } }))
        .await
        .unwrap();
    assert_eq!(r.status, 200);

    // 20-22. /pdf/{sign, extend, verify}
    let r = server
        .post_json(
            "/pdf/sign",
            &json!({ "pdf": "JVBERg==", "signers": [{ "signer": { "key": "k", "password": "p" } }] }),
        )
        .await
        .unwrap();
    assert_eq!(r.status, 200);

    let r = server
        .post_json(
            "/pdf/extend",
            &json!({ "pdf": "JVBERg==", "padesLevel": "LT" }),
        )
        .await
        .unwrap();
    assert_eq!(r.status, 200);

    let r = server
        .post_json("/pdf/verify", &json!({ "pdf": "JVBERg==" }))
        .await
        .unwrap();
    assert_eq!(r.status, 200);
    assert!(r.json::<PdfVerificationResponse>().unwrap().valid);

    // Unsigned PDF -> NoSignaturesFoundException -> HTTP 404 ErrorResponse
    let r404 = server
        .post_json("/pdf/verify", &json!({ "pdf": "unsigned-pdf" }))
        .await
        .unwrap();
    assert_eq!(r404.status, 404);
    assert_eq!(
        r404.json::<ErrorResponse>().unwrap(),
        ErrorResponse::new(404, messages::PDF_NO_SIGNATURES, None)
    );
}

#[tokio::test]
async fn validation_json_rejection_debug_details_max_len_warmup_and_cors() {
    // 1. NCANODE_DEBUG=false hides internal details
    let cfg_no_dbg = NcanodeConfig {
        system: SystemConfig {
            max_json_string_length: 64,
            ..Default::default()
        },
        ..Default::default()
    };
    let server_no_dbg = EphemeralServer::spawn(build_router(Arc::new(AppState::new(
        cfg_no_dbg,
        Arc::new(MockServiceBackend::default()),
    ))))
    .await;

    // Key error -> 400 without details
    let bad_pw = server_no_dbg
        .post_json(
            "/pkcs12/aliases",
            &json!({ "keys": [{ "key": "k", "password": "bad-pass" }] }),
        )
        .await
        .unwrap();
    assert_eq!(bad_pw.status, 400);
    let err_val: Value = bad_pw.json().unwrap();
    assert_eq!(err_val["status"], 400);
    assert_eq!(err_val["message"], messages::KEY_INVALID_PASSWORD);
    assert!(err_val.get("details").is_none());

    // Server error -> 500 without details
    let srv_err = server_no_dbg
        .post_json(
            "/cms/sign",
            &json!({ "data": "trigger-500", "signers": [{ "key": "k", "password": "p" }] }),
        )
        .await
        .unwrap();
    assert_eq!(srv_err.status, 500);
    assert!(srv_err.json::<Value>().unwrap().get("details").is_none());

    // Validation failures -> 400 ErrorResponse
    for (path, payload) in [
        ("/xml/sign", json!({ "xml": "", "signers": [] })),
        ("/cms/verify", json!({ "cms": "" })),
        ("/cms/extend", json!({ "cms": "MII" })), // missing @NotNull cadesLevel
        ("/jws/verify", json!({ "jws": null })),
        ("/x509/info", json!({})), // missing @NotNull certs
    ] {
        let resp = server_no_dbg.post_json(path, &payload).await.unwrap();
        assert_eq!(resp.status, 400, "expected 400 for {path}");
        assert_eq!(resp.json::<ErrorResponse>().unwrap().status, 400);
    }

    // Malformed JSON -> 400 ErrorResponse
    let malformed = server_no_dbg
        .post_raw("/xml/verify", "application/json", b"{not-json")
        .await
        .unwrap();
    assert_eq!(malformed.status, 400);
    assert_eq!(malformed.json::<ErrorResponse>().unwrap().status, 400);

    // NCANODE_MAX_JSON_STRING_LENGTH (64): 80-char string rejected with 400
    let long_xml = "x".repeat(80);
    let too_long = server_no_dbg
        .post_json("/xml/verify", &json!({ "xml": long_xml }))
        .await
        .unwrap();
    assert_eq!(too_long.status, 400);
    assert!(
        too_long
            .json::<ErrorResponse>()
            .unwrap()
            .message
            .contains("exceeds the maximum allowed (64)")
    );

    // CORS preflight OPTIONS
    let cors = server_no_dbg
        .request(
            "OPTIONS",
            "/cms/sign",
            &[
                ("Origin", "https://example.kz"),
                ("Access-Control-Request-Method", "POST"),
            ],
            &[],
        )
        .await
        .unwrap();
    assert_eq!(cors.status, 200);
    assert!(cors.headers.contains_key("access-control-allow-origin"));

    // 2. NCANODE_DEBUG=true exposes details
    let cfg_dbg = NcanodeConfig {
        system: SystemConfig {
            detailed_errors: true,
            ..Default::default()
        },
        ..Default::default()
    };
    let server_dbg = EphemeralServer::spawn(build_router(Arc::new(AppState::new(
        cfg_dbg,
        Arc::new(MockServiceBackend::default()),
    ))))
    .await;

    let srv_err_dbg = server_dbg
        .post_json(
            "/cms/sign",
            &json!({ "data": "trigger-500", "signers": [{ "key": "k", "password": "p" }] }),
        )
        .await
        .unwrap();
    assert_eq!(srv_err_dbg.status, 500);
    assert_eq!(
        srv_err_dbg
            .json::<ErrorResponse>()
            .unwrap()
            .details
            .as_deref(),
        Some("simulated TSP IO error")
    );

    // 3. Warmup not ready -> /actuator/health 503 DOWN and /*/verify 503 WarmupException
    let server_cold = EphemeralServer::spawn(build_router(Arc::new(AppState::new(
        NcanodeConfig::default(),
        Arc::new(MockServiceBackend {
            ca_ready: false,
            crl_ready: true,
        }),
    ))))
    .await;

    let cold_health = server_cold.get("/actuator/health").await.unwrap();
    assert_eq!(cold_health.status, 503);
    let ch_json: Value = cold_health.json().unwrap();
    assert_eq!(ch_json["status"], "DOWN");
    assert_eq!(
        ch_json["components"]["ca"]["details"]["reason"],
        "CA certificates are not downloaded yet"
    );
    assert_eq!(ch_json["components"]["crl"]["status"], "UP");

    for verify_path in [
        "/cms/verify",
        "/xml/verify",
        "/wsse/verify",
        "/x509/verify",
        "/jws/verify",
        "/pdf/verify",
    ] {
        let r = server_cold
            .post_json(verify_path, &json!({}))
            .await
            .unwrap();
        assert_eq!(r.status, 503, "expected 503 warmup on {verify_path}");
        assert_eq!(
            r.json::<ErrorResponse>().unwrap().message,
            messages::WARMUP_NOT_READY
        );
    }

    // Non-verify endpoint still works during warmup
    let sign_during_warmup = server_cold
        .post_json(
            "/cms/sign",
            &json!({ "data": "bG9s", "signers": [{ "key": "k", "password": "p" }] }),
        )
        .await
        .unwrap();
    assert_eq!(sign_during_warmup.status, 200);
}

#[tokio::test]
async fn bench_and_parity_harness_executes_cleanly() {
    let router = build_router(Arc::new(AppState::new(
        NcanodeConfig::default(),
        Arc::new(MockServiceBackend::default()),
    )));
    let stats = bench_router(
        router,
        &BenchCase::get("GET /actuator/health", "/actuator/health"),
        2,
        10,
        2,
    )
    .await;
    assert_eq!(stats.iterations, 10);
    assert_eq!(stats.errors, 0);
    assert!(stats.req_per_sec > 0.0);

    let md = format_markdown_table(std::slice::from_ref(&stats));
    assert!(md.contains("GET /actuator/health"));

    let mut ignored = BTreeSet::new();
    ignored.insert("signature".to_string());
    let report = compare_json_parity(
        200,
        &json!({ "status": 200, "message": "OK", "signature": "java-sig" }),
        200,
        &json!({ "status": 200, "message": "OK", "signature": "rust-sig" }),
        &ignored,
    );
    assert!(report.is_compatible());
}
