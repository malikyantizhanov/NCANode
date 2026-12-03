use crate::backend::JoseBackend;
use crate::jwt::{b64url_decode, b64url_encode, build_x5c_list};
use crate::types::{
    JoseAlg, JwsSignRequest, JwsSignResponse, JwsSignerInfo, JwsSignerRequest, JwsVerifyRequest,
    JwsVerifyResponse,
};
use chrono::{DateTime, Utc};
use ncanode_kalkan::ParsedCert;
use ncanode_types::{AppError, CertificateRevocation};
use serde_json::{Map, Value};

#[derive(Debug, Clone)]
struct RawSignatureEntry {
    protected_b64: String,
    signature_b64: String,
}

#[derive(Debug, Clone)]
struct ParsedJwsEnvelope {
    payload_b64: Option<String>,
    signatures: Vec<RawSignatureEntry>,
}

/// Creates a new JWS in General JSON Serialization (`POST /jws/sign`) matching `JwsService.sign`.
pub fn sign_jws(
    backend: &dyn JoseBackend,
    request: &JwsSignRequest,
) -> Result<JwsSignResponse, AppError> {
    let payload = match request.payload {
        Some(ref v) if !v.is_null() => v,
        _ => return Err(AppError::client("payload argument not specified")),
    };
    if request.signers.is_empty() {
        return Err(AppError::client("signers argument not specified"));
    }

    let payload_bytes = serde_json::to_vec(payload)
        .map_err(|e| AppError::server(format!("Failed to serialize JWS payload: {e}")))?;
    let payload_b64 = b64url_encode(&payload_bytes);

    let mut signatures = Vec::with_capacity(request.signers.len());
    for signer in &request.signers {
        signatures.push(sign_one(
            backend,
            signer,
            &payload_b64,
            request.typ.as_deref(),
        )?);
    }

    let jws = build_general_jws_json(
        if request.detached {
            None
        } else {
            Some(payload_b64)
        },
        signatures,
    );
    Ok(JwsSignResponse::ok(jws))
}

/// Appends one or more signers to an existing General, Flattened, or Compact JWS (`POST /jws/sign/add`).
pub fn add_jws_signers(
    backend: &dyn JoseBackend,
    request: &JwsSignRequest,
) -> Result<JwsSignResponse, AppError> {
    let existing = match request.jws {
        Some(ref v) if !v.is_null() => v,
        _ => return Err(AppError::client("jws argument not specified")),
    };
    if request.signers.is_empty() {
        return Err(AppError::client("signers argument not specified"));
    }

    let parsed = parse_jws_envelope_for_add(existing)?;
    let detached = parsed.payload_b64.is_none();
    let payload_b64 = match parsed.payload_b64 {
        Some(p) => p,
        None => {
            let payload = match request.payload {
                Some(ref v) if !v.is_null() => v,
                _ => {
                    return Err(AppError::client(
                        "payload must be specified for detached JWS",
                    ))
                }
            };
            let bytes = serde_json::to_vec(payload)
                .map_err(|e| AppError::server(format!("Failed to serialize JWS payload: {e}")))?;
            b64url_encode(&bytes)
        }
    };

    let mut signatures: Vec<Value> = parsed
        .signatures
        .into_iter()
        .map(|entry| {
            let mut m = Map::new();
            m.insert("protected".to_string(), Value::String(entry.protected_b64));
            m.insert("signature".to_string(), Value::String(entry.signature_b64));
            Value::Object(m)
        })
        .collect();

    for signer in &request.signers {
        signatures.push(sign_one(
            backend,
            signer,
            &payload_b64,
            request.typ.as_deref(),
        )?);
    }

    let jws = build_general_jws_json(if detached { None } else { Some(payload_b64) }, signatures);
    Ok(JwsSignResponse::ok(jws))
}

/// Verifies a General, Flattened, or Compact JWS (`POST /jws/verify`) at explicit `validation_time`.
pub fn verify_jws(
    backend: &dyn JoseBackend,
    request: &JwsVerifyRequest,
    validation_time: DateTime<Utc>,
) -> Result<JwsVerifyResponse, AppError> {
    let parsed = parse_jws_envelope_for_verify(&request.jws)?;
    if parsed.signatures.is_empty() {
        return Err(AppError::client("JWS has no signatures"));
    }

    let check_ocsp = request
        .revocation_check
        .contains(&CertificateRevocation::OCSP);
    let check_crl = request
        .revocation_check
        .contains(&CertificateRevocation::CRL);

    let (payload_b64, payload_out) = match parsed.payload_b64 {
        Some(p_b64) => {
            let raw = b64url_decode(&p_b64)?;
            let val: Value = serde_json::from_slice(&raw)
                .map_err(|e| AppError::client(format!("Invalid JWS payload JSON: {e}")))?;
            (p_b64, Some(val))
        }
        None => {
            let payload = match request.payload {
                Some(ref v) if !v.is_null() => v,
                _ => {
                    return Err(AppError::client(
                        "payload must be specified for detached JWS",
                    ))
                }
            };
            let bytes = serde_json::to_vec(payload)
                .map_err(|e| AppError::client(format!("Failed to serialize JWS payload: {e}")))?;
            (b64url_encode(&bytes), Some(payload.clone()))
        }
    };

    let mut all_valid = true;
    let mut signers = Vec::with_capacity(parsed.signatures.len());

    for sig in &parsed.signatures {
        let header_bytes = b64url_decode(&sig.protected_b64)?;
        let header: Map<String, Value> = serde_json::from_slice(&header_bytes)
            .map_err(|e| AppError::client(format!("Invalid protected header JSON: {e}")))?;

        let x5c = header
            .get("x5c")
            .and_then(Value::as_array)
            .filter(|arr| !arr.is_empty())
            .ok_or_else(|| {
                AppError::client("Signature protected header has no x5c certificate")
            })?;

        let mut x5c_certs: Vec<ParsedCert> = Vec::with_capacity(x5c.len());
        for (idx, cert_node) in x5c.iter().enumerate() {
            let cert_str = cert_node.as_str().ok_or_else(|| {
                AppError::client(format!("Invalid x5c[{idx}] certificate string"))
            })?;
            x5c_certs.push(backend.parse_cert(cert_str.as_bytes())?);
        }
        let leaf_cert = &x5c_certs[0];
        let extra_chain = &x5c_certs[1..];

        let alg_str = header
            .get("alg")
            .and_then(Value::as_str)
            .ok_or_else(|| AppError::client("Signature protected header has no alg"))?;
        let alg = JoseAlg::from_header_str(alg_str)?;

        let signing_input = format!("{}.{}", sig.protected_b64, payload_b64);
        let mut signature_valid = match b64url_decode(&sig.signature_b64) {
            Ok(sig_bytes) => {
                backend.verify_jws_input(alg, leaf_cert, signing_input.as_bytes(), &sig_bytes)?
            }
            Err(_) => false,
        };

        let (cert_valid, revocations) = backend.check_certificate(
            leaf_cert,
            extra_chain,
            validation_time,
            check_ocsp,
            check_crl,
        )?;
        if (check_ocsp || check_crl) && !cert_valid {
            signature_valid = false;
        }

        if !signature_valid {
            all_valid = false;
        }

        signers.push(JwsSignerInfo {
            valid: signature_valid,
            header,
            certificate: leaf_cert.to_certificate_info(cert_valid, revocations),
        });
    }

    Ok(JwsVerifyResponse::ok(all_valid, signers, payload_out))
}

/// Converts a Compact Serialization JWS (`header.payload.signature` or `header..signature`)
/// into a Flattened JSON Serialization object.
pub fn parse_compact_jws(compact: &str) -> Result<Value, AppError> {
    let env = parse_compact_envelope(compact)?;
    let sig = env
        .signatures
        .into_iter()
        .next()
        .ok_or_else(|| AppError::client("JWS has no signatures"))?;
    let mut obj = Map::new();
    if let Some(p) = env.payload_b64 {
        obj.insert("payload".to_string(), Value::String(p));
    }
    obj.insert("protected".to_string(), Value::String(sig.protected_b64));
    obj.insert("signature".to_string(), Value::String(sig.signature_b64));
    Ok(Value::Object(obj))
}

/// Converts a single-signer General or Flattened JWS JSON object into Compact Serialization.
pub fn jws_to_compact(jws: &Value) -> Result<String, AppError> {
    let env = parse_jws_envelope_for_verify(jws)?;
    if env.signatures.len() != 1 {
        return Err(AppError::client(
            "Compact serialization supports exactly one JWS signature",
        ));
    }
    let sig = &env.signatures[0];
    let payload = env.payload_b64.as_deref().unwrap_or("");
    Ok(format!("{}.{}.{}", sig.protected_b64, payload, sig.signature_b64))
}

fn sign_one(
    backend: &dyn JoseBackend,
    signer: &JwsSignerRequest,
    payload_b64: &str,
    typ: Option<&str>,
) -> Result<Value, AppError> {
    if signer.key.trim().is_empty() {
        return Err(AppError::client("key argument not specified"));
    }
    if signer.password.is_empty() {
        return Err(AppError::client("password argument not specified"));
    }
    let alg = JoseAlg::from_header_str(&signer.alg)?;
    let entry = backend.read_pkcs12(
        &signer.key,
        signer.key_alias.as_deref().filter(|s| !s.is_empty()),
        &signer.password,
    )?;

    let mut header = Map::new();
    header.insert("alg".to_string(), Value::String(alg.as_str().to_string()));
    header.insert(
        "typ".to_string(),
        Value::String(typ.unwrap_or("JWT").to_string()),
    );
    header.insert("x5c".to_string(), Value::Array(build_x5c_list(&entry)));

    let header_bytes = serde_json::to_vec(&header)
        .map_err(|e| AppError::server(format!("Failed to serialize JWS protected header: {e}")))?;
    let protected_b64 = b64url_encode(&header_bytes);

    let signing_input = format!("{protected_b64}.{payload_b64}");
    let signature = backend.sign_jws_input(alg, &entry, signing_input.as_bytes())?;

    let mut node = Map::new();
    node.insert("protected".to_string(), Value::String(protected_b64));
    node.insert(
        "signature".to_string(),
        Value::String(b64url_encode(&signature)),
    );
    Ok(Value::Object(node))
}

fn build_general_jws_json(payload_b64: Option<String>, signatures: Vec<Value>) -> Value {
    let mut jws = Map::new();
    if let Some(p) = payload_b64 {
        jws.insert("payload".to_string(), Value::String(p));
    }
    jws.insert("signatures".to_string(), Value::Array(signatures));
    Value::Object(jws)
}

fn parse_compact_envelope(compact: &str) -> Result<ParsedJwsEnvelope, AppError> {
    let parts: Vec<&str> = compact.split('.').collect();
    if parts.len() != 3 || parts[0].is_empty() || parts[2].is_empty() {
        return Err(AppError::client("Invalid compact JWS format"));
    }
    Ok(ParsedJwsEnvelope {
        payload_b64: if parts[1].is_empty() {
            None
        } else {
            Some(parts[1].to_string())
        },
        signatures: vec![RawSignatureEntry {
            protected_b64: parts[0].to_string(),
            signature_b64: parts[2].to_string(),
        }],
    })
}

fn parse_jws_object_envelope(obj: &Map<String, Value>) -> Result<ParsedJwsEnvelope, AppError> {
    let payload_b64 = obj
        .get("payload")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let mut signatures = Vec::new();
    if let Some(sigs_val) = obj.get("signatures") {
        let arr = sigs_val
            .as_array()
            .ok_or_else(|| AppError::client("JWS 'signatures' field must be an array"))?;
        for item in arr {
            let item_obj = item
                .as_object()
                .ok_or_else(|| AppError::client("JWS signature entry must be an object"))?;
            let protected_b64 = item_obj
                .get("protected")
                .and_then(Value::as_str)
                .ok_or_else(|| AppError::client("JWS signature entry missing 'protected'"))?
                .to_string();
            let signature_b64 = item_obj
                .get("signature")
                .and_then(Value::as_str)
                .ok_or_else(|| AppError::client("JWS signature entry missing 'signature'"))?
                .to_string();
            signatures.push(RawSignatureEntry {
                protected_b64,
                signature_b64,
            });
        }
    } else if obj.contains_key("signature") {
        let protected_b64 = obj
            .get("protected")
            .and_then(Value::as_str)
            .ok_or_else(|| AppError::client("Flattened JWS missing 'protected'"))?
            .to_string();
        let signature_b64 = obj
            .get("signature")
            .and_then(Value::as_str)
            .ok_or_else(|| AppError::client("Flattened JWS missing 'signature'"))?
            .to_string();
        signatures.push(RawSignatureEntry {
            protected_b64,
            signature_b64,
        });
    }

    Ok(ParsedJwsEnvelope {
        payload_b64,
        signatures,
    })
}

fn parse_jws_envelope_for_add(value: &Value) -> Result<ParsedJwsEnvelope, AppError> {
    match value {
        Value::Object(obj) => parse_jws_object_envelope(obj),
        Value::String(s) => parse_compact_envelope(s),
        _ => Err(AppError::client("jws argument not specified")),
    }
}

fn parse_jws_envelope_for_verify(value: &Value) -> Result<ParsedJwsEnvelope, AppError> {
    match value {
        Value::Object(obj) => parse_jws_object_envelope(obj),
        Value::String(s) => parse_compact_envelope(s),
        _ => Err(AppError::client("jws argument not specified")),
    }
}
