//! SOAP 1.1 & SOAP 1.2 WS-Security (`WsseService` / SmartBridge RK) signing and verification.

use std::collections::BTreeSet;

use base64::Engine as _;
use chrono::{DateTime, Utc};
use ncanode_kalkan::{ParsedCert, PrivateKeyMaterial};
use ncanode_types::AppError;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::alg::{DS_NS, digest_alg_from_xml_uri, resolve_sign_method_and_alg};
use crate::backend::XmlBackend;
use crate::c14n::{ALGO_C14N_EXCL, C14nMode, canonicalize_subtree, dereference_and_transform};
use crate::dom::{NodeId, WSU_NS, XmlDocument};
use crate::xades::{XmlVerifyResult, prepare_xml};
use crate::xmldsig::{extract_x509_cert_from_signature, verify_xmldsig_signature_with_cert};

pub const SOAP11_NS: &str = "http://schemas.xmlsoap.org/soap/envelope/";
pub const SOAP12_NS: &str = "http://www.w3.org/2003/05/soap-envelope";
pub const WSSE_NS: &str =
    "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd";
pub const WSSE_BASE64_BINARY: &str = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-soap-message-security-1.0#Base64Binary";
pub const WSSE_X509_V3: &str =
    "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-x509-token-profile-1.0#X509v3";

/// Token reference encoding inside `<wsse:Security>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum WsseTokenMode {
    /// `<wsse:SecurityTokenReference><wsse:KeyIdentifier ValueType="...#X509v3">...</wsse:KeyIdentifier></wsse:SecurityTokenReference>`
    /// (Default — matches `WsseService.java` and SmartBridge RK reference implementation 1-to-1).
    #[default]
    KeyIdentifier,
    /// `<wsse:BinarySecurityToken wsu:Id="cert-..." ValueType="...#X509v3">...</wsse:BinarySecurityToken>`
    /// referenced by `<wsse:SecurityTokenReference><wsse:Reference URI="#cert-..."/></wsse:SecurityTokenReference>`.
    BinarySecurityToken,
}

/// Request parameters for `/wsse/sign` (`WsseSignRequest` parity).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WsseSignOptions {
    pub xml: String,
    pub key: String,
    pub password: String,
    #[serde(default)]
    pub key_alias: Option<String>,
    #[serde(default)]
    pub trim_xml: bool,
    #[serde(default)]
    pub token_mode: WsseTokenMode,
}

/// Signs a SOAP 1.1 or SOAP 1.2 envelope according to WS-Security / SmartBridge RK (`WsseService.sign`).
pub fn wsse_sign(options: &WsseSignOptions, backend: &dyn XmlBackend) -> Result<String, AppError> {
    if options.xml.trim().is_empty() {
        return Err(AppError::client("SOAP XML must not be empty"));
    }

    let entry = backend.read_pkcs12(
        &options.key,
        options.key_alias.as_deref(),
        &options.password,
    )?;

    let prepared = prepare_xml(&options.xml, options.trim_xml)?;
    let mut doc = XmlDocument::parse(&prepared)?;

    let env_el = doc
        .document_element()
        .ok_or_else(|| AppError::client("SOAP message has no root element"))?;

    let (soap_prefix, soap_ns) = {
        let el = doc
            .element(env_el)
            .ok_or_else(|| AppError::client("Invalid SOAP Envelope"))?;
        if el.local_name != "Envelope"
            || (el.namespace_uri != SOAP11_NS && el.namespace_uri != SOAP12_NS)
        {
            return Err(AppError::client(format!(
                "Root element '{}:{}' ({}) is not a SOAP 1.1 or SOAP 1.2 Envelope",
                el.prefix, el.local_name, el.namespace_uri
            )));
        }
        (el.prefix.clone(), el.namespace_uri.clone())
    };

    let body_el = *doc
        .child_elements_ns(env_el, &soap_ns, "Body")
        .first()
        .ok_or_else(|| AppError::client("SOAP Envelope does not contain a Body element"))?;

    // EnsureSOAP Header exists as direct child of Envelope (insert before Body if absent)
    let header_el =
        if let Some(&existing_hdr) = doc.child_elements_ns(env_el, &soap_ns, "Header").first() {
            existing_hdr
        } else {
            let hdr = doc.create_element(&soap_prefix, "Header", &soap_ns);
            doc.prepend_child(env_el, hdr);
            hdr
        };

    // Add wsu:Id="id-<uuid>" on SOAP Body
    let body_id = format!("id-{}", Uuid::new_v4());
    let body_in_scope = doc.in_scope_namespaces(body_el);
    if body_in_scope.get("wsu").map(String::as_str) != Some(WSU_NS) {
        doc.add_ns_decl(body_el, "wsu", WSU_NS);
    }
    doc.set_attr(body_el, "wsu", "Id", WSU_NS, &body_id);

    // Build <wsse:Security xmlns:wsse="..." xmlns:wsu="..." SOAP-ENV:mustUnderstand="1">
    let sec_el = doc.create_element("wsse", "Security", WSSE_NS);
    doc.add_ns_decl(sec_el, "wsse", WSSE_NS);
    doc.add_ns_decl(sec_el, "wsu", WSU_NS);

    let must_understand_val = if soap_ns == SOAP12_NS { "true" } else { "1" };
    let mu_prefix = if soap_prefix.is_empty() {
        doc.add_ns_decl(sec_el, "soapenv", &soap_ns);
        "soapenv".to_string()
    } else {
        soap_prefix.clone()
    };
    doc.set_attr(
        sec_el,
        &mu_prefix,
        "mustUnderstand",
        &soap_ns,
        must_understand_val,
    );

    let (uris, effective_sign_alg) =
        resolve_sign_method_and_alg(entry.private_key.sign_alg, &entry.certificate.sign_alg_oid);
    let digest_alg = digest_alg_from_xml_uri(uris.digest_uri)?;
    let cert_b64 = base64::engine::general_purpose::STANDARD.encode(&entry.certificate.der);

    let cert_token_id = if options.token_mode == WsseTokenMode::BinarySecurityToken {
        let cid = format!("cert-{}", Uuid::new_v4());
        let bst = doc.create_element("wsse", "BinarySecurityToken", WSSE_NS);
        doc.set_attr(bst, "", "EncodingType", "", WSSE_BASE64_BINARY);
        doc.set_attr(bst, "", "ValueType", "", WSSE_X509_V3);
        doc.set_attr(bst, "wsu", "Id", WSU_NS, &cid);
        doc.set_text_content(bst, &cert_b64);
        doc.append_child(sec_el, bst);
        Some(cid)
    } else {
        None
    };

    // Build <ds:Signature>
    let sig_el = doc.create_element("ds", "Signature", DS_NS);
    doc.add_ns_decl(sig_el, "ds", DS_NS);

    let signed_info = doc.create_element("ds", "SignedInfo", DS_NS);
    let c14n_method = doc.create_element("ds", "CanonicalizationMethod", DS_NS);
    doc.set_attr(c14n_method, "", "Algorithm", "", ALGO_C14N_EXCL);

    let sig_method = doc.create_element("ds", "SignatureMethod", DS_NS);
    doc.set_attr(sig_method, "", "Algorithm", "", uris.sign_uri);

    let reference = doc.create_element("ds", "Reference", DS_NS);
    doc.set_attr(reference, "", "URI", "", &format!("#{body_id}"));

    let transforms = doc.create_element("ds", "Transforms", DS_NS);
    let t_excl = doc.create_element("ds", "Transform", DS_NS);
    doc.set_attr(t_excl, "", "Algorithm", "", ALGO_C14N_EXCL);
    doc.append_child(transforms, t_excl);

    let digest_method = doc.create_element("ds", "DigestMethod", DS_NS);
    doc.set_attr(digest_method, "", "Algorithm", "", uris.digest_uri);
    let digest_value = doc.create_element("ds", "DigestValue", DS_NS);

    doc.append_child(reference, transforms);
    doc.append_child(reference, digest_method);
    doc.append_child(reference, digest_value);

    doc.append_child(signed_info, c14n_method);
    doc.append_child(signed_info, sig_method);
    doc.append_child(signed_info, reference);

    let sig_value = doc.create_element("ds", "SignatureValue", DS_NS);

    // Build <ds:KeyInfo><wsse:SecurityTokenReference>...</wsse:SecurityTokenReference></ds:KeyInfo>
    let key_info = doc.create_element("ds", "KeyInfo", DS_NS);
    let str_el = doc.create_element("wsse", "SecurityTokenReference", WSSE_NS);

    if let Some(cid) = cert_token_id {
        let wsse_ref = doc.create_element("wsse", "Reference", WSSE_NS);
        doc.set_attr(wsse_ref, "", "URI", "", &format!("#{cid}"));
        doc.set_attr(wsse_ref, "", "ValueType", "", WSSE_X509_V3);
        doc.append_child(str_el, wsse_ref);
    } else {
        let key_id_el = doc.create_element("wsse", "KeyIdentifier", WSSE_NS);
        doc.set_attr(key_id_el, "", "EncodingType", "", WSSE_BASE64_BINARY);
        doc.set_attr(key_id_el, "", "ValueType", "", WSSE_X509_V3);
        doc.set_text_content(key_id_el, &cert_b64);
        doc.append_child(str_el, key_id_el);
    }
    doc.append_child(key_info, str_el);

    doc.append_child(sig_el, signed_info);
    doc.append_child(sig_el, sig_value);
    doc.append_child(sig_el, key_info);
    doc.append_child(sec_el, sig_el);
    doc.prepend_child(header_el, sec_el);

    // 1. Compute Reference digest over #body_id
    let body_bytes =
        dereference_and_transform(&doc, &format!("#{body_id}"), Some(transforms), sig_el)?;
    let body_digest = backend.digest(digest_alg, &body_bytes)?;
    doc.set_text_content(
        digest_value,
        &base64::engine::general_purpose::STANDARD.encode(&body_digest),
    );

    // 2. Canonicalize <ds:SignedInfo> (exc-c14n) and sign
    let excl_mode = C14nMode::Exclusive10 {
        with_comments: false,
        inclusive_prefixes: BTreeSet::new(),
    };
    let signed_info_c14n = canonicalize_subtree(&doc, signed_info, &excl_mode, None)?;
    let mut key_for_sign: PrivateKeyMaterial = entry.private_key.clone();
    key_for_sign.sign_alg = effective_sign_alg;
    let raw_sig = backend.sign_data(&key_for_sign, &signed_info_c14n)?;
    doc.set_text_content(
        sig_value,
        &base64::engine::general_purpose::STANDARD.encode(&raw_sig),
    );

    Ok(doc.to_xml_string())
}

/// Verifies a signed SOAP 1.1 / SOAP 1.2 WS-Security envelope (`WsseService.verify` parity).
/// Accepts an explicit `validation_time` (`DateTime<Utc>`) per ADR-003.
///
/// Supports:
/// - `<wsse:SecurityTokenReference>/<wsse:KeyIdentifier>` (SmartBridge RK / `WsseService.sign`)
/// - `<wsse:SecurityTokenReference>/<wsse:Reference URI="#cert_id">` -> `<wsse:BinarySecurityToken>`
/// - `<ds:KeyInfo>/<ds:X509Data>/<ds:X509Certificate>`
pub fn wsse_verify(
    xml: &str,
    check_ocsp: bool,
    check_crl: bool,
    validation_time: DateTime<Utc>,
    backend: &dyn XmlBackend,
) -> Result<XmlVerifyResult, AppError> {
    let prepared = prepare_xml(xml, false)?;
    let doc = XmlDocument::parse(&prepared)?;

    let env_el = doc
        .document_element()
        .ok_or_else(|| AppError::client("SOAP message has no root element"))?;
    let env_data = doc
        .element(env_el)
        .ok_or_else(|| AppError::client("Invalid SOAP Envelope"))?;
    if env_data.local_name != "Envelope"
        || (env_data.namespace_uri != SOAP11_NS && env_data.namespace_uri != SOAP12_NS)
    {
        return Err(AppError::client(
            "XML document is not a valid SOAP 1.1 or SOAP 1.2 Envelope",
        ));
    }

    let sig_elems = doc.find_elements_ns(env_el, DS_NS, "Signature");
    if sig_elems.is_empty() {
        return Ok(XmlVerifyResult {
            valid: false,
            signers: Vec::new(),
            ades_level: None,
            signature_timestamp: None,
            best_signature_time: None,
            ades_status: None,
            ades_sub_indication: None,
        });
    }

    let sig_el = sig_elems[0];
    let cert = extract_wsse_signer_cert(&doc, env_el, sig_el, backend).ok_or_else(|| {
        AppError::client("Cannot extract X.509 certificate from WSSE Security header")
    })?;

    let cert_validation =
        backend.validate_signer_cert(&cert, validation_time, check_ocsp, check_crl)?;
    let sig_ok = verify_xmldsig_signature_with_cert(&doc, sig_el, &cert, backend)?;
    let cert_ok = cert_validation.is_cert_valid_at(&cert, validation_time, check_ocsp, check_crl);
    let valid = sig_ok && cert_ok;

    let signer_info =
        cert_validation.to_certificate_info(&cert, validation_time, check_ocsp, check_crl);

    Ok(XmlVerifyResult {
        valid,
        signers: vec![signer_info],
        ades_level: None,
        signature_timestamp: None,
        best_signature_time: None,
        ades_status: None,
        ades_sub_indication: None,
    })
}

fn extract_wsse_signer_cert(
    doc: &XmlDocument,
    env_el: NodeId,
    sig_el: NodeId,
    backend: &dyn XmlBackend,
) -> Option<ParsedCert> {
    // 1. Check <wsse:SecurityTokenReference> inside <ds:Signature> (or anywhere in Envelope)
    let mut str_nodes = doc.find_elements_ns(sig_el, WSSE_NS, "SecurityTokenReference");
    if str_nodes.is_empty() {
        str_nodes = doc.find_elements_ns(env_el, WSSE_NS, "SecurityTokenReference");
    }

    for str_el in str_nodes {
        // 1a. <wsse:KeyIdentifier>BASE64_CERT</wsse:KeyIdentifier>
        if let Some(&ki_el) = doc
            .find_elements_ns(str_el, WSSE_NS, "KeyIdentifier")
            .first()
            && let Some(cert) = decode_b64_cert_from_node(doc, ki_el, backend)
        {
            return Some(cert);
        }

        // 1b. <wsse:Reference URI="#cert_id"/> -> <wsse:BinarySecurityToken wsu:Id="cert_id">
        if let Some(&ref_el) = doc.find_elements_ns(str_el, WSSE_NS, "Reference").first()
            && let Some(uri) = doc.get_attr(ref_el, "URI")
            && let Some(id_val) = uri.strip_prefix('#')
            && let Some(bst_el) = doc.resolve_element_by_id(id_val)
            && let Some(cert) = decode_b64_cert_from_node(doc, bst_el, backend)
        {
            return Some(cert);
        }
    }

    // 2. Standard <ds:KeyInfo>/<ds:X509Data>/<ds:X509Certificate>
    if let Some(cert) = extract_x509_cert_from_signature(doc, sig_el, backend) {
        return Some(cert);
    }

    // 3. Fallback: first <wsse:BinarySecurityToken> in Envelope
    if let Some(&bst_el) = doc
        .find_elements_ns(env_el, WSSE_NS, "BinarySecurityToken")
        .first()
    {
        return decode_b64_cert_from_node(doc, bst_el, backend);
    }

    None
}

fn decode_b64_cert_from_node(
    doc: &XmlDocument,
    node_id: NodeId,
    backend: &dyn XmlBackend,
) -> Option<ParsedCert> {
    let b64: String = doc
        .text_content(node_id)
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    if b64.is_empty() {
        return None;
    }
    let der = base64::engine::general_purpose::STANDARD.decode(b64).ok()?;
    backend.parse_x509_der(&der).ok()
}
