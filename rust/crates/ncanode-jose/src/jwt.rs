use crate::backend::JoseBackend;
use crate::types::{
    DecodedJwtContent, JoseAlg, JwtDecodeRequest, JwtDecodeResponse, JwtEncodeRequest,
    JwtEncodeResponse, JwtVerifyOptions,
};
use base64::Engine as _;
use chrono::{DateTime, Utc};
use ncanode_types::AppError;
use serde_json::{Map, Value};

pub(crate) fn b64url_encode(data: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(data)
}

pub(crate) fn b64url_decode(input: &str) -> Result<Vec<u8>, AppError> {
    let stripped = input.trim_end_matches('=');
    let pad_len = input.len() - stripped.len();
    if pad_len > 2 || stripped.len() % 4 == 1 {
        return Err(AppError::client("Invalid base64url encoding"));
    }
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(stripped)
        .map_err(|e| AppError::client(format!("Invalid base64url encoding: {e}")))
}

pub(crate) fn build_x5c_list(entry: &ncanode_kalkan::Pkcs12KeyEntry) -> Vec<Value> {
    let mut certs = Vec::with_capacity(1 + entry.chain.len());
    let leaf_b64 = base64::engine::general_purpose::STANDARD.encode(&entry.certificate.der);
    certs.push(Value::String(leaf_b64));
    for c in &entry.chain {
        if c.der != entry.certificate.der {
            certs.push(Value::String(
                base64::engine::general_purpose::STANDARD.encode(&c.der),
            ));
        }
    }
    certs
}

/// Encodes and signs a JWT (`POST /jwt/encode`) matching `JwtService.encode`.
pub fn encode_jwt(
    backend: &dyn JoseBackend,
    request: &JwtEncodeRequest,
) -> Result<JwtEncodeResponse, AppError> {
    if request.key.trim().is_empty() {
        return Err(AppError::client("key argument not specified"));
    }
    if request.password.is_empty() {
        return Err(AppError::client("password argument not specified"));
    }

    let alg = JoseAlg::from_header_str(&request.jwt.header.alg)?;
    let entry = backend.read_pkcs12(
        &request.key,
        request.jwt_alias(),
        &request.password,
    )?;

    let mut header_map = Map::new();
    header_map.insert("alg".to_string(), Value::String(alg.as_str().to_string()));
    let typ = if request.jwt.header.typ.is_empty() {
        "JWT"
    } else {
        request.jwt.header.typ.as_str()
    };
    header_map.insert("typ".to_string(), Value::String(typ.to_string()));

    if let Some(ref kid) = request.jwt.header.kid {
        header_map.insert("kid".to_string(), Value::String(kid.clone()));
    }
    if let Some(ref x5c) = request.jwt.header.x5c {
        header_map.insert(
            "x5c".to_string(),
            Value::Array(x5c.iter().cloned().map(Value::String).collect()),
        );
    } else if request.include_x5c {
        header_map.insert("x5c".to_string(), Value::Array(build_x5c_list(&entry)));
    }

    let mut payload_map = Map::new();
    for (k, v) in &request.jwt.payload.claims {
        if !v.is_null() {
            payload_map.insert(k.clone(), v.clone());
        }
    }

    let header_bytes = serde_json::to_vec(&header_map)
        .map_err(|e| AppError::server(format!("Failed to serialize JWT header: {e}")))?;
    let payload_bytes = serde_json::to_vec(&payload_map)
        .map_err(|e| AppError::server(format!("Failed to serialize JWT payload: {e}")))?;

    let header_b64 = b64url_encode(&header_bytes);
    let payload_b64 = b64url_encode(&payload_bytes);
    let signing_input = format!("{header_b64}.{payload_b64}");

    let signature = backend.sign_jws_input(alg, &entry, signing_input.as_bytes())?;
    let sig_b64 = b64url_encode(&signature);

    Ok(JwtEncodeResponse::ok(format!("{signing_input}.{sig_b64}")))
}

impl JwtEncodeRequest {
    fn jwt_alias(&self) -> Option<&str> {
        self.key_alias.as_deref().filter(|s| !s.is_empty())
    }
}

/// Decodes and verifies a JWT (`POST /jwt/decode`) at an explicit `validation_time`.
pub fn decode_jwt(
    backend: &dyn JoseBackend,
    request: &JwtDecodeRequest,
    validation_time: DateTime<Utc>,
) -> Result<JwtDecodeResponse, AppError> {
    let options = JwtVerifyOptions::at(validation_time);
    decode_jwt_with_options(backend, request, &options)
}

/// Decodes and verifies a JWT (`POST /jwt/decode`) with full claim & clock options.
pub fn decode_jwt_with_options(
    backend: &dyn JoseBackend,
    request: &JwtDecodeRequest,
    options: &JwtVerifyOptions,
) -> Result<JwtDecodeResponse, AppError> {
    // Match JwtService.java: if key is provided, parse it first so malformed key raises ClientException.
    let explicit_cert = if !request.key.trim().is_empty() {
        Some(backend.parse_cert(request.key.as_bytes())?)
    } else {
        None
    };

    let parts: Vec<&str> = request.jwt.split('.').collect();
    if parts.len() != 3 {
        return Err(AppError::client(format!(
            "The token was expected to have 3 parts, but got {}.",
            parts.len()
        )));
    }

    let header_b64 = parts[0];
    let payload_b64 = parts[1];
    let sig_b64 = parts[2];

    let header_bytes = b64url_decode(header_b64)?;
    let payload_bytes = b64url_decode(payload_b64)?;

    let raw_header: Map<String, Value> = serde_json::from_slice(&header_bytes)
        .map_err(|e| AppError::client(format!("Invalid JWT header JSON: {e}")))?;
    let payload: Map<String, Value> = serde_json::from_slice(&payload_bytes)
        .map_err(|e| AppError::client(format!("Invalid JWT payload JSON: {e}")))?;

    let cert = match explicit_cert {
        Some(c) => c,
        None => extract_x5c_leaf_cert(backend, &raw_header)?,
    };

    let alg_str = raw_header
        .get("alg")
        .and_then(Value::as_str)
        .ok_or_else(|| AppError::client("JWT header does not contain 'alg'"))?;
    let alg = JoseAlg::from_header_str(alg_str)?;

    let signing_input = format!("{header_b64}.{payload_b64}");
    let mut valid = match b64url_decode(sig_b64) {
        Ok(sig_bytes) => backend.verify_jws_input(alg, &cert, signing_input.as_bytes(), &sig_bytes)?,
        Err(_) => false,
    };

    if valid && !verify_jwt_claims(&payload, options) {
        valid = false;
    }

    let mut header_out = Map::new();
    header_out.insert("alg".to_string(), Value::String(alg_str.to_string()));
    header_out.insert(
        "typ".to_string(),
        raw_header.get("typ").cloned().unwrap_or(Value::Null),
    );
    for (k, v) in &raw_header {
        if k != "alg" && k != "typ" {
            header_out.insert(k.clone(), v.clone());
        }
    }

    Ok(JwtDecodeResponse {
        status: 200,
        message: "OK".to_string(),
        valid,
        jwt: DecodedJwtContent {
            header: header_out,
            payload,
        },
    })
}

fn extract_x5c_leaf_cert(
    backend: &dyn JoseBackend,
    header: &Map<String, Value>,
) -> Result<ncanode_kalkan::ParsedCert, AppError> {
    let x5c = header
        .get("x5c")
        .and_then(Value::as_array)
        .filter(|a| !a.is_empty())
        .ok_or_else(|| {
            AppError::client("Verification certificate key or header x5c must be provided")
        })?;
    let first = x5c[0]
        .as_str()
        .ok_or_else(|| AppError::client("Invalid x5c[0] entry in JWT header"))?;
    backend.parse_cert(first.as_bytes())
}

fn claim_as_epoch_secs(val: &Value) -> Option<i64> {
    if let Some(i) = val.as_i64() {
        Some(i)
    } else if let Some(u) = val.as_u64() {
        i64::try_from(u).ok()
    } else {
        val.as_f64().map(|f| f.floor() as i64)
    }
}

/// Validates JWT standard & custom claims matching `JWTVerifier.BaseVerification` in `java-jwt`.
fn verify_jwt_claims(payload: &Map<String, Value>, options: &JwtVerifyOptions) -> bool {
    let now_secs = options.validation_time.timestamp();
    let leeway = options.leeway_seconds.max(0);

    // exp: (now - leeway) < exp
    if let Some(exp_val) = payload.get("exp")
        && !exp_val.is_null()
    {
        let Some(exp_secs) = claim_as_epoch_secs(exp_val) else {
            return false;
        };
        if (now_secs - leeway) >= exp_secs {
            return false;
        }
    }

    // nbf: nbf <= (now + leeway)
    if let Some(nbf_val) = payload.get("nbf")
        && !nbf_val.is_null()
    {
        let Some(nbf_secs) = claim_as_epoch_secs(nbf_val) else {
            return false;
        };
        if nbf_secs > (now_secs + leeway) {
            return false;
        }
    }

    // iat: iat <= (now + leeway) unless ignore_issued_at is set
    if !options.ignore_issued_at
        && let Some(iat_val) = payload.get("iat")
        && !iat_val.is_null()
    {
        let Some(iat_secs) = claim_as_epoch_secs(iat_val) else {
            return false;
        };
        if iat_secs > (now_secs + leeway) {
            return false;
        }
    }

    // iss
    if let Some(ref issuers) = options.expected_issuers {
        let Some(iss) = payload.get("iss").and_then(Value::as_str) else {
            return false;
        };
        if !issuers.iter().any(|expected| expected == iss) {
            return false;
        }
    }

    // sub
    if let Some(ref expected_sub) = options.expected_subject {
        let Some(sub) = payload.get("sub").and_then(Value::as_str) else {
            return false;
        };
        if sub != expected_sub {
            return false;
        }
    }

    // aud (supports string or array of strings per RFC 7519 §4.1.3)
    if let Some(ref req_aud) = options.expected_audience {
        let token_aud: Vec<&str> = match payload.get("aud") {
            Some(Value::String(s)) => vec![s.as_str()],
            Some(Value::Array(arr)) => {
                let mut out = Vec::with_capacity(arr.len());
                for item in arr {
                    let Some(s) = item.as_str() else {
                        return false;
                    };
                    out.push(s);
                }
                out
            }
            _ => return false,
        };
        if options.require_all_audiences {
            if !req_aud.iter().all(|req| token_aud.contains(&req.as_str())) {
                return false;
            }
        } else if !req_aud.iter().any(|req| token_aud.contains(&req.as_str())) {
            return false;
        }
    }

    // custom expected claims
    for (key, expected_val) in &options.expected_claims {
        match payload.get(key) {
            Some(actual) if actual == expected_val => {}
            _ => return false,
        }
    }

    true
}
