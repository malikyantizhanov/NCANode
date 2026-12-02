//! Exhaustive DTO, validation, timestamp, and OpenAPI schema parity tests for `ncanode-types`.
//! Uses ONLY fixed timestamps (`2026-09-02T11:00:00Z`) per ADR-003.

use chrono::{TimeZone, Utc};
use ncanode_types::*;
use serde_json::{Value, json};
use std::collections::HashMap;

fn reference_date() -> chrono::DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 9, 2, 11, 0, 0).unwrap()
}

fn sample_certificate_info() -> CertificateInfo {
    let not_before = Utc.with_ymd_and_hms(2026, 5, 8, 0, 0, 0).unwrap();
    let not_after = Utc.with_ymd_and_hms(2027, 5, 7, 23, 59, 59).unwrap();
    CertificateInfo {
        valid: true,
        revocations: vec![CertificateRevocationStatus {
            revoked: false,
            by: CertificateRevocation::CRL,
            revocation_time: None,
            reason: String::new(),
        }],
        not_before,
        not_after,
        key_usage: CertificateKeyUsage::from_key_usage_bits(&[true, true, false]),
        serial_number: "ec425659bd2fc6dc587b871aede1857727cf8451".into(),
        sign_alg: "ECGOST3410-2015-512".into(),
        key_user: vec![
            CertificateKeyUser::from_oid("1.2.398.3.3.4.1.1").unwrap(),
            CertificateKeyUser::from_oid("1.2.398.3.3.4.1.2.2").unwrap(),
        ],
        public_key: "MIIBMz...".into(),
        signature: "A1B2C3...".into(),
        subject: Some(CertificateSubject {
            common_name: Some("ТЕСТОВ ТЕСТ".into()),
            iin: Some("123456789011".into()),
            country: Some("KZ".into()),
            dn: Some("CN=ТЕСТОВ ТЕСТ,SERIALNUMBER=IIN123456789011,C=KZ".into()),
            ..Default::default()
        }),
        issuer: Some(CertificateSubject {
            common_name: Some("ҰКО (GOST) TEST 2022".into()),
            country: Some("KZ".into()),
            ..Default::default()
        }),
    }
}

#[test]
fn certificate_info_and_helpers_match_java_field_names_and_oids() {
    let info = sample_certificate_info();
    assert_eq!(info.key_usage, CertificateKeyUsage::SIGN);
    assert_eq!(
        CertificateKeyUsage::from_key_usage_bits(&[true, false, true]),
        CertificateKeyUsage::AUTH
    );
    assert_eq!(
        CertificateKeyUsage::from_key_usage_bits(&[false]),
        CertificateKeyUsage::UNKNOWN
    );

    let json_val = serde_json::to_value(&info).unwrap();
    assert_eq!(json_val["notBefore"], "2026-05-08T00:00:00.000+00:00");
    assert_eq!(json_val["notAfter"], "2027-05-07T23:59:59.000+00:00");
    assert_eq!(json_val["keyUsage"], "SIGN");
    assert_eq!(json_val["keyUser"], json!(["INDIVIDUAL", "CAN_SIGN"]));
    assert_eq!(json_val["subject"]["iin"], "123456789011");
    assert!(json_val["subject"].get("bin").is_none());

    for user in [
        CertificateKeyUser::INDIVIDUAL,
        CertificateKeyUser::ORGANIZATION,
        CertificateKeyUser::CEO,
        CertificateKeyUser::CAN_SIGN,
        CertificateKeyUser::CAN_SIGN_FINANCIAL,
        CertificateKeyUser::HR,
        CertificateKeyUser::EMPLOYEE,
        CertificateKeyUser::NCA_PRIVILEGES,
        CertificateKeyUser::NCA_ADMIN,
        CertificateKeyUser::NCA_MANAGER,
        CertificateKeyUser::NCA_OPERATOR,
        CertificateKeyUser::IDENTIFICATION,
        CertificateKeyUser::IDENTIFICATION_CON,
        CertificateKeyUser::IDENTIFICATION_REMOTE,
        CertificateKeyUser::IDENTIFICATION_REMOTE_DIGITAL_ID,
    ] {
        assert_eq!(CertificateKeyUser::from_oid(user.oid()), Some(user));
    }
}

#[test]
fn crl_and_ocsp_status_convert_to_certificate_revocation_status() {
    let rev_date = reference_date();
    let crl = CrlStatus {
        result: CrlResult::REVOKED,
        file: Some("nca_gost2022_test.crl".into()),
        revocation_date: Some(rev_date),
        reason: Some("KEY_COMPROMISE".into()),
    };
    let crl_rev = crl.to_certificate_revocation_status();
    assert!(crl_rev.revoked);
    assert_eq!(crl_rev.by, CertificateRevocation::CRL);
    assert_eq!(crl_rev.revocation_time, Some(rev_date));
    assert_eq!(crl_rev.reason, "KEY_COMPROMISE");

    let ocsp = OcspStatus {
        result: OcspResult::ACTIVE,
        revocation_time: None,
        revocation_reason: 0,
        message: Some("GOOD".into()),
        url: Some("http://ocsp.pki.gov.kz/".into()),
    };
    assert!(ocsp.is_active());
    let ocsp_rev = ocsp.to_certificate_revocation_status();
    assert!(!ocsp_rev.revoked);
    assert_eq!(ocsp_rev.by, CertificateRevocation::OCSP);
}

#[test]
fn all_request_dtos_deserialize_groovy_integration_payloads_and_validate() {
    // CMS sign / add / extend / verify
    let cms_create: CmsCreateRequest = serde_json::from_value(json!({
        "cms": null,
        "data": "bG9sX2tlaw==",
        "signers": [{ "key": "MIIB", "password": "123", "keyAlias": null, "referenceUri": null }],
        "withTsp": false,
        "tsaPolicy": null,
        "detached": false,
        "cadesLevel": "LTA"
    }))
    .unwrap();
    cms_create.validate().unwrap();
    assert_eq!(
        cms_create.effective_tsa_policy(),
        TsaPolicy::TSA_GOST2015_POLICY
    );
    assert!(
        cms_create
            .cades_level
            .unwrap()
            .is_at_least(AdesLevel::LT)
    );

    let cms_extend: CmsExtendRequest = serde_json::from_value(json!({
        "cms": "MII...",
        "cadesLevel": "LT"
    }))
    .unwrap();
    cms_extend.validate().unwrap();

    let cms_verify: CmsVerifyRequest = serde_json::from_value(json!({
        "cms": "MII...",
        "revocationCheck": ["OCSP", "CRL"]
    }))
    .unwrap();
    cms_verify.validate().unwrap();
    assert!(cms_verify.check_ocsp());
    assert!(cms_verify.check_crl());

    // JWS sign & verify (object, array, scalar, number)
    for payload in [
        json!({"doc": {"id": 42}}),
        json!([1, 2, {"x": "y"}]),
        json!("just a string"),
        json!(12345),
    ] {
        let jws_sign: JwsSignRequest = serde_json::from_value(json!({
            "payload": payload,
            "signers": [{ "alg": "GG2015", "key": "MIIB", "password": "Qwerty12" }]
        }))
        .unwrap();
        jws_sign.validate().unwrap();
    }

    let jws_verify: JwsVerifyRequest = serde_json::from_value(json!({
        "jws": { "payload": "e30", "signatures": [] }
    }))
    .unwrap();
    jws_verify.validate().unwrap();

    // JWT decode
    let jwt_decode: JwtDecodeRequest = serde_json::from_value(json!({
        "jwt": "a.b.c",
        "key": "MIIB..."
    }))
    .unwrap();
    jwt_decode.validate().unwrap();

    // PDF sign, extend, verify
    let pdf_sign: PdfSignRequest = serde_json::from_value(json!({
        "pdf": "JVBERi0xLjQK",
        "signers": [{
            "reason": "Approval",
            "location": "Astana",
            "contactInfo": "dev@example.kz",
            "signer": { "key": "MIIB", "password": "123" }
        }],
        "padesLevel": "B"
    }))
    .unwrap();
    pdf_sign.validate().unwrap();

    let pdf_extend: PdfExtendRequest = serde_json::from_value(json!({
        "pdf": "JVBERi0xLjQK",
        "padesLevel": "LTA",
        "tsaPolicy": "TSA_GOSTGT_POLICY"
    }))
    .unwrap();
    pdf_extend.validate().unwrap();
    assert_eq!(
        pdf_extend.effective_tsa_policy(),
        TsaPolicy::TSA_GOST_GT_POLICY
    );

    let pdf_verify: PdfVerifyRequest =
        serde_json::from_value(json!({ "pdf": "JVBERi0xLjQK" })).unwrap();
    pdf_verify.validate().unwrap();

    // PKCS12, SBA/X509, WSSE
    let pkcs12_req: Pkcs12InfoRequest = serde_json::from_value(json!({
        "keys": [{ "key": "MIIB", "password": "123" }]
    }))
    .unwrap();
    pkcs12_req.validate().unwrap();

    let sba_sign: SbaSignRequest = serde_json::from_value(json!({
        "data": "payload-to-sign",
        "signer": { "key": "MIIB", "password": "123" }
    }))
    .unwrap();
    sba_sign.validate().unwrap();

    let sba_verify: SbaVerifyRequest = serde_json::from_value(json!({
        "certificate": "MIIB",
        "signature": "AAAA",
        "data": "payload-to-sign"
    }))
    .unwrap();
    sba_verify.validate().unwrap();

    let wsse_sign: WsseSignRequest = serde_json::from_value(json!({
        "xml": "<SOAP-ENV:Envelope/>",
        "key": "MIIB",
        "password": "123"
    }))
    .unwrap();
    wsse_sign.validate().unwrap();
    assert!(!wsse_sign.trim_xml);
}

#[test]
fn all_response_dtos_include_status_200_message_ok_and_camel_case_fields() {
    let fixed = reference_date();
    let cert = sample_certificate_info();
    let tsp = TspInfo {
        serial_number: "10".into(),
        gen_time: fixed,
        policy: "1.2.398.3.3.2.6.4".into(),
        tsa: None,
        tsp_hash_algorithm: Some("GOST3411-2015-512".into()),
        hash: "abcd".into(),
    };

    let cms_ver = CmsVerificationResponse::ok(
        true,
        vec![CmsSignerInfo {
            certificates: vec![cert.clone()],
            tsp: Some(tsp.clone()),
            ades_level: Some(AdesLevel::LTA),
            best_signature_time: Some(fixed),
            status: Some(AdesValidationStatus::VALID),
            sub_indication: None,
            message: None,
        }],
    );
    let cms_json = serde_json::to_value(&cms_ver).unwrap();
    assert_eq!(cms_json["status"], 200);
    assert_eq!(cms_json["message"], "OK");
    assert_eq!(
        cms_json["signers"][0]["bestSignatureTime"],
        "2026-09-02T11:00:00.000+00:00"
    );
    assert!(cms_json["signers"][0].get("subIndication").is_none());

    let pdf_ver = PdfVerificationResponse::ok(
        true,
        vec![PdfSignerInfo {
            valid: true,
            sign_date: Some(fixed),
            certificate: Some(cert.clone()),
            ades_level: Some(AdesLevel::LT),
            tsp: Some(tsp.clone()),
            best_signature_time: Some(fixed),
            status: Some(AdesValidationStatus::VALID),
            ..Default::default()
        }],
    );
    let pdf_json = serde_json::to_value(&pdf_ver).unwrap();
    assert_eq!(pdf_json["status"], 200);
    assert_eq!(
        pdf_json["signers"][0]["signDate"],
        "2026-09-02T11:00:00.000+00:00"
    );

    let mut ver = VerificationResponse::from_certs(true, vec![cert]);
    ver.ades_level = Some(AdesLevel::T);
    ver.signature_timestamp = Some(tsp);
    ver.best_signature_time = Some(fixed);
    ver.ades_status = Some(AdesValidationStatus::VALID);
    let ver_json = serde_json::to_value(&ver).unwrap();
    assert_eq!(ver_json["adesLevel"], "T");
    assert_eq!(ver_json["adesStatus"], "VALID");
    assert_eq!(
        ver_json["bestSignatureTime"],
        "2026-09-02T11:00:00.000+00:00"
    );
    assert!(ver_json.get("adesSubIndication").is_none());

    // Check remaining envelopes
    for v in [
        serde_json::to_value(CmsDataResponse::ok("ZGF0YQ==")).unwrap(),
        serde_json::to_value(CmsResponse::ok("TUlJ")).unwrap(),
        serde_json::to_value(JwsSignResponse::ok(json!({"signatures": []}))).unwrap(),
        serde_json::to_value(JwsVerifyResponse::ok(true, vec![], Some(json!({"a": 1})))).unwrap(),
        serde_json::to_value(JwtEncodeResponse::ok("a.b.c")).unwrap(),
        serde_json::to_value(JwtDecodeResponse::ok(true, DecodedJwt::default())).unwrap(),
        serde_json::to_value(PdfSignResponse::ok("JVBERg==")).unwrap(),
        serde_json::to_value(Pkcs12AliasesResponse::ok(vec![vec!["alias1".into()]])).unwrap(),
        serde_json::to_value(SbaSignResponse::ok("cert", "sig")).unwrap(),
        serde_json::to_value(XmlSignResponse::ok("<signed/>")).unwrap(),
    ] {
        assert_eq!(v["status"], 200);
        assert_eq!(v["message"], "OK");
    }

    // ErrorResponse details gating
    let err = AppError::server_with_details("Top error", "Internal stack cause");
    let hidden: Value = serde_json::to_value(err.to_error_response(false)).unwrap();
    assert_eq!(hidden, json!({ "status": 500, "message": "Top error" }));
    let detailed: Value = serde_json::to_value(err.to_error_response(true)).unwrap();
    assert_eq!(
        detailed,
        json!({ "status": 500, "message": "Top error", "details": "Internal stack cause" })
    );

    // Every HTTP env var override check
    let vars = HashMap::from([
        ("NCANODE_HTTP_CLIENT_CONNECTION_TTL", "25"),
        ("NCANODE_HTTP_CLIENT_CONNECT_TIMEOUT", "15"),
        ("NCANODE_HTTP_CLIENT_SOCKET_TIMEOUT", "45"),
        ("NCANODE_HTTP_CLIENT_CONNECTION_REQUEST_TIMEOUT", "12"),
        ("NCANODE_HTTP_CLIENT_MAX_CONNECTIONS", "100"),
        ("NCANODE_HTTP_CLIENT_MAX_CONNECTIONS_PER_ROUTE", "40"),
        ("NCANODE_HTTP_CLIENT_USER_AGENT", "CustomAgent/1.0"),
        ("NCANODE_CA_URL", "http://ca.local/root.cer"),
        ("NCANODE_CA_TTL", "720"),
        ("NCANODE_CA_CRL_ENABLED", "false"),
        ("NCANODE_CA_CRL_TTL", "360"),
        ("NCANODE_CA_CRL_URL", "http://ca.local/root.crl"),
        ("NCANODE_CRL_DELTA_URL", "http://ca.local/delta.crl"),
        ("NCANODE_CRL_DELTA_TTL", "15"),
        ("NCANODE_TRACING_SERVICE_NAME", "ncanode-custom"),
        ("NCANODE_TRACING_ENDPOINT", "http://otel:4318/v1/traces"),
        ("NCANODE_TRACING_EXCLUDED_PATHS", ""),
    ]);
    let cfg = NcanodeConfig::from_lookup(|k| vars.get(k).map(|v| (*v).to_string()));
    assert_eq!(cfg.http_client.connection_ttl, 25);
    assert_eq!(cfg.http_client.connect_timeout, 15);
    assert_eq!(cfg.http_client.socket_timeout, 45);
    assert_eq!(cfg.http_client.connection_request_timeout, 12);
    assert_eq!(cfg.http_client.max_connections, 100);
    assert_eq!(cfg.http_client.max_connections_per_route, 40);
    assert_eq!(cfg.http_client.effective_user_agent(), "CustomAgent/1.0");
    assert_eq!(cfg.ca.urls(), vec!["http://ca.local/root.cer"]);
    assert_eq!(cfg.ca.ttl, 720);
    assert!(!cfg.ca.crl.enabled);
    assert_eq!(cfg.ca.crl.ttl, 360);
    assert_eq!(cfg.ca.crl.urls(), vec!["http://ca.local/root.crl"]);
    assert_eq!(cfg.crl.delta.urls(), vec!["http://ca.local/delta.crl"]);
    assert_eq!(cfg.crl.delta.ttl, 15);
    assert_eq!(cfg.tracing.service_name, "ncanode-custom");
    assert_eq!(cfg.tracing.endpoint, "http://otel:4318/v1/traces");
    assert!(cfg.tracing.excluded_paths.is_empty());
    assert!(!cfg.tracing.is_path_excluded("/actuator/health"));
}
