//! Shared domain types, REST DTOs, configuration, constants, validation, and error envelopes for NCANode.

pub mod ades;
pub mod config;
pub mod dto;
pub mod error;
pub mod messages;
pub mod request;
pub mod response;
pub mod serde_date;
pub mod validation;

pub use ades::*;
pub use chrono;
pub use config::*;
pub use dto::*;
pub use error::*;
pub use request::*;
pub use response::*;
pub use validation::*;

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{TimeZone, Utc};
    use serde_json::json;
    use std::collections::HashMap;

    #[test]
    fn default_config_matches_application_yml_1_to_1() {
        let cfg = NcanodeConfig::from_lookup(|_| None);
        assert_eq!(cfg.port, 14579);
        assert!(!cfg.system.detailed_errors);
        assert_eq!(cfg.system.cache_dir, "./cache");
        assert_eq!(cfg.system.max_json_string_length, 31_457_280);

        assert!(cfg.crl.enabled);
        assert_eq!(cfg.crl.ttl, 1440);
        assert_eq!(
            cfg.crl.urls(),
            vec![
                "http://crl.pki.gov.kz/nca_rsa_2022.crl",
                "http://crl.pki.gov.kz/nca_gost_2022.crl",
            ]
        );
        assert!(cfg.crl.delta.enabled);
        assert_eq!(cfg.crl.delta.ttl, 60);
        assert_eq!(
            cfg.crl.delta.urls(),
            vec![
                "http://crl.pki.gov.kz/nca_d_rsa_2022.crl",
                "http://crl.pki.gov.kz/nca_d_gost_2022.crl",
            ]
        );

        assert!(cfg.ca.enabled);
        assert_eq!(cfg.ca.ttl, 1440);
        assert_eq!(cfg.ca.urls().len(), 6);
        assert!(cfg.ca.crl.enabled);
        assert_eq!(cfg.ca.crl.ttl, 1440);
        assert_eq!(cfg.ca.crl.urls().len(), 4);
        assert!(!cfg.ca.crl.delta.enabled);
        assert!(cfg.ca.crl.delta.urls().is_empty());

        assert_eq!(cfg.ocsp.url, "http://ocsp.pki.gov.kz/");
        assert_eq!(cfg.tsp.url, "http://tsp.pki.gov.kz/");
        assert_eq!(cfg.tsp.retries, 3);

        assert_eq!(cfg.http_client.connection_ttl, 10);
        assert_eq!(cfg.http_client.connect_timeout, 10);
        assert_eq!(cfg.http_client.socket_timeout, 30);
        assert_eq!(cfg.http_client.connection_request_timeout, 10);
        assert_eq!(cfg.http_client.max_connections, 50);
        assert_eq!(cfg.http_client.max_connections_per_route, 20);
        assert_eq!(cfg.http_client.user_agent, "");
        assert!(!cfg.http_client.proxy.is_configured());

        assert!(!cfg.tracing.enabled);
        assert_eq!(cfg.tracing.service_name, "NCANode");
        assert!((cfg.tracing.sampling - 1.0).abs() < f64::EPSILON);
        assert_eq!(cfg.tracing.endpoint, "http://localhost:4318/v1/traces");
        assert_eq!(cfg.tracing.timeout, "10s");
        assert_eq!(
            cfg.tracing.timeout_duration(),
            std::time::Duration::from_secs(10)
        );
        assert_eq!(cfg.swagger_relative_path, "");
    }

    #[test]
    fn config_reads_ncanode_env_overrides_and_port_fallback() {
        let mut vars = HashMap::from([
            ("PORT", "18080"),
            ("NCANODE_DEBUG", "true"),
            ("NCANODE_CACHE_DIR", "/var/cache/ncanode"),
            ("NCANODE_MAX_JSON_STRING_LENGTH", "1048576"),
            ("NCANODE_CRL_ENABLED", "false"),
            ("NCANODE_CRL_TTL", "120"),
            ("NCANODE_OCSP_URL", "http://test.pki.gov.kz/ocsp/"),
            ("NCANODE_TSP_URL", "http://test.pki.gov.kz/tsp/"),
            ("NCANODE_TSP_RETRIES", "5"),
            ("NCANODE_PROXY_URL", "http://proxy.local:8080"),
            ("NCANODE_PROXY_USERNAME", "svc"),
            ("NCANODE_PROXY_PASSWORD", "secret"),
            ("NCANODE_TRACING_ENABLED", "true"),
            ("NCANODE_TRACING_SAMPLING", "0.25"),
            ("NCANODE_TRACING_TIMEOUT", "2500ms"),
            ("SWAGGER_RELATIVE_PATH", "/ncanode"),
        ]);

        let cfg = NcanodeConfig::from_lookup(|k| vars.get(k).map(|s| (*s).to_string()));
        assert_eq!(cfg.port, 18080);
        assert!(cfg.system.detailed_errors);
        assert_eq!(cfg.system.cache_dir, "/var/cache/ncanode");
        assert_eq!(cfg.system.max_json_string_length, 1_048_576);
        assert!(!cfg.crl.enabled);
        assert_eq!(cfg.crl.ttl, 120);
        assert_eq!(cfg.ocsp.url, "http://test.pki.gov.kz/ocsp/");
        assert_eq!(cfg.tsp.url, "http://test.pki.gov.kz/tsp/");
        assert_eq!(cfg.tsp.retries, 5);
        assert!(cfg.http_client.proxy.is_configured());
        assert!(cfg.http_client.proxy.has_credentials());
        assert!(cfg.tracing.enabled);
        assert!((cfg.tracing.sampling - 0.25).abs() < f64::EPSILON);
        assert_eq!(
            cfg.tracing.timeout_duration(),
            std::time::Duration::from_millis(2500)
        );
        assert_eq!(cfg.swagger_relative_path, "/ncanode");

        // Explicit NCANODE_PORT overrides PORT
        vars.insert("NCANODE_PORT", "19000");
        let cfg2 = NcanodeConfig::from_lookup(|k| vars.get(k).map(|s| (*s).to_string()));
        assert_eq!(cfg2.port, 19000);
    }

    #[test]
    fn tracing_excluded_paths_matches_groovy_spec() {
        let cfg = NcanodeConfig::default().tracing;
        assert!(cfg.is_path_excluded("/actuator/health"));
        assert!(cfg.is_path_excluded("/actuator/metrics/jvm.memory.used"));
        assert!(cfg.is_path_excluded("/swagger-ui/index.html"));
        assert!(cfg.is_path_excluded("/v3/api-docs/swagger-config"));
        assert!(cfg.is_path_excluded("/favicon.ico"));

        assert!(!cfg.is_path_excluded("/cms/sign"));
        assert!(!cfg.is_path_excluded("/xml/verify"));
        assert!(!cfg.is_path_excluded("/"));
    }

    #[test]
    fn jackson_utc_timestamp_serializes_with_plus_00_00_and_parses_all_variants() {
        let fixed = Utc.with_ymd_and_hms(2026, 9, 2, 11, 0, 0).unwrap();
        let tsp = TspInfo {
            serial_number: "01ab".into(),
            gen_time: fixed,
            policy: TsaPolicy::TSA_GOST2015_POLICY.oid().into(),
            tsa: Some("CN=TSA".into()),
            tsp_hash_algorithm: Some("1.2.398.3.10.1.3.3".into()),
            hash: "deadbeef".into(),
        };

        let val = serde_json::to_value(&tsp).unwrap();
        assert_eq!(val["genTime"], "2026-09-02T11:00:00.000+00:00");

        // Parse Z, +00:00, +05:00, +0000, and epoch millis
        for raw in [
            json!("2026-09-02T11:00:00Z"),
            json!("2026-09-02T11:00:00.000+00:00"),
            json!("2026-09-02T16:00:00+05:00"),
            json!("2026-09-02T11:00:00.000+0000"),
            json!(fixed.timestamp_millis()),
        ] {
            let mut obj = val.clone();
            obj["genTime"] = raw;
            let parsed: TspInfo = serde_json::from_value(obj).unwrap();
            assert_eq!(parsed.gen_time, fixed);
        }
    }

    #[test]
    fn tsa_policy_wire_name_matches_openapi_and_alias() {
        assert_eq!(
            serde_json::to_value(TsaPolicy::TSA_GOST_GT_POLICY).unwrap(),
            json!("TSA_GOSTGT_POLICY")
        );
        let p1: TsaPolicy = serde_json::from_value(json!("TSA_GOSTGT_POLICY")).unwrap();
        let p2: TsaPolicy = serde_json::from_value(json!("TSA_GOST_GT_POLICY")).unwrap();
        assert_eq!(p1, TsaPolicy::TSA_GOST_GT_POLICY);
        assert_eq!(p2, TsaPolicy::TSA_GOSTGT_POLICY);
    }

    #[test]
    fn jwt_encode_request_flattens_claims_and_validates() {
        let raw = json!({
            "jwt": {
                "header": { "alg": "GG2015", "typ": "JWT" },
                "payload": {
                    "sub": "int-test",
                    "address": { "city": "Almaty", "zip": "050000" },
                    "roles": ["admin", "user"]
                }
            },
            "key": "MIIB...",
            "password": "secret"
        });
        let req: JwtEncodeRequest = serde_json::from_value(raw.clone()).unwrap();
        req.validate().unwrap();
        assert_eq!(req.jwt.payload.claims["sub"], "int-test");
        assert_eq!(req.jwt.payload.claims["address"]["city"], "Almaty");
        assert_eq!(serde_json::to_value(&req).unwrap(), raw);
    }

    #[test]
    fn xml_sign_request_defaults_and_null_handling() {
        let raw = json!({
            "xml": "<root/>",
            "signers": [{ "key": "k", "password": "p", "keyAlias": null, "referenceUri": null }],
            "tsaPolicy": null,
            "trimXml": null
        });
        let req: XmlSignRequest = serde_json::from_value(raw).unwrap();
        req.validate().unwrap();
        assert!(!req.trim_xml);
        assert!(!req.clear_signatures);
        assert_eq!(req.tsa_policy, TsaPolicy::TSA_GOST2015_POLICY);
        assert!(req.xades_level.is_none());
    }

    #[test]
    fn verification_response_supports_null_signer_entry_for_invalid_cert() {
        let resp = VerificationResponse::with_optional_certs(
            false,
            vec![None],
            messages::cert_invalid(0),
        );
        let val = serde_json::to_value(&resp).unwrap();
        assert_eq!(
            val,
            json!({
                "status": 200,
                "message": "[0]: Invalid certificate given.",
                "valid": false,
                "signers": [null]
            })
        );
    }

    #[test]
    fn request_validation_rejects_empty_required_fields() {
        let bad_xml: XmlVerifyRequest = serde_json::from_value(json!({ "xml": "" })).unwrap();
        assert_eq!(bad_xml.validate().unwrap_err().status_code(), 400);

        let bad_jws: JwsVerifyRequest = serde_json::from_value(json!({})).unwrap();
        assert_eq!(bad_jws.validate().unwrap_err().status_code(), 400);

        let ok_empty_x509: X509InfoRequest =
            serde_json::from_value(json!({ "certs": [] })).unwrap();
        assert!(ok_empty_x509.validate().is_ok());
    }
}
