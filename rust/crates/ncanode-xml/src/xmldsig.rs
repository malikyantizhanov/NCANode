//! Core W3C XMLDSig signing & cryptographic verification (`XMLSignatureWrapper` & `DocumentWrapper`).

use base64::Engine as _;
use ncanode_kalkan::{ParsedCert, Pkcs12KeyEntry, PrivateKeyMaterial};
use ncanode_types::AppError;

use crate::alg::{
    DS_NS, digest_alg_from_xml_uri, resolve_sign_method_and_alg, sign_alg_oid_from_xml_uri,
};
use crate::backend::XmlBackend;
use crate::c14n::{
    ALGO_C14N_10, ALGO_C14N_10_WITH_COMMENTS, ALGO_ENVELOPED_SIGNATURE, C14nMode,
    canonicalize_subtree, dereference_and_transform,
};
use crate::dom::{NodeId, XmlDocument};

/// Appends and signs an enveloped plain XMLDSig `<ds:Signature>` on the root element of `doc`,
/// matching `DocumentWrapper.createXmlSignature` + `XMLSignatureWrapper.sign`.
pub fn sign_enveloped_xmldsig(
    doc: &mut XmlDocument,
    entry: &Pkcs12KeyEntry,
    reference_uri: Option<&str>,
    backend: &dyn XmlBackend,
) -> Result<NodeId, AppError> {
    let root_el = doc
        .document_element()
        .ok_or_else(|| AppError::client("XML document has no root element"))?;

    let ref_uri = reference_uri
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("");

    if let Some(id_val) = ref_uri.strip_prefix('#')
        && doc.resolve_element_by_id(id_val).is_none()
    {
        return Err(AppError::client(format!(
            "Cannot resolve XMLDSig referenceUri '{ref_uri}'"
        )));
    }

    let (uris, effective_sign_alg) =
        resolve_sign_method_and_alg(entry.private_key.sign_alg, &entry.certificate.sign_alg_oid);
    let digest_alg = digest_alg_from_xml_uri(uris.digest_uri)?;

    // Build <ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
    let sig_el = doc.create_element("ds", "Signature", DS_NS);
    doc.add_ns_decl(sig_el, "ds", DS_NS);

    let signed_info = doc.create_element("ds", "SignedInfo", DS_NS);
    let c14n_method = doc.create_element("ds", "CanonicalizationMethod", DS_NS);
    doc.set_attr(c14n_method, "", "Algorithm", "", ALGO_C14N_10);

    let sig_method = doc.create_element("ds", "SignatureMethod", DS_NS);
    doc.set_attr(sig_method, "", "Algorithm", "", uris.sign_uri);

    let reference = doc.create_element("ds", "Reference", DS_NS);
    doc.set_attr(reference, "", "URI", "", ref_uri);

    let transforms = doc.create_element("ds", "Transforms", DS_NS);
    let t_env = doc.create_element("ds", "Transform", DS_NS);
    doc.set_attr(t_env, "", "Algorithm", "", ALGO_ENVELOPED_SIGNATURE);
    let t_c14n = doc.create_element("ds", "Transform", DS_NS);
    doc.set_attr(t_c14n, "", "Algorithm", "", ALGO_C14N_10_WITH_COMMENTS);
    doc.append_child(transforms, t_env);
    doc.append_child(transforms, t_c14n);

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

    let key_info = build_x509_key_info(doc, &entry.certificate.der);

    doc.append_child(sig_el, signed_info);
    doc.append_child(sig_el, sig_value);
    doc.append_child(sig_el, key_info);
    doc.append_child(root_el, sig_el);

    // 1. Compute Reference digest in-place on the live DOM
    let ref_bytes = dereference_and_transform(doc, ref_uri, Some(transforms), sig_el)?;
    let ref_digest = backend.digest(digest_alg, &ref_bytes)?;
    doc.set_text_content(
        digest_value,
        &base64::engine::general_purpose::STANDARD.encode(&ref_digest),
    );

    // 2. Canonicalize <ds:SignedInfo> and sign
    let signed_info_c14n = canonicalize_subtree(
        doc,
        signed_info,
        &C14nMode::Inclusive10 {
            with_comments: false,
        },
        None,
    )?;
    let mut key_for_sign: PrivateKeyMaterial = entry.private_key.clone();
    key_for_sign.sign_alg = effective_sign_alg;
    let raw_sig = backend.sign_data(&key_for_sign, &signed_info_c14n)?;
    doc.set_text_content(
        sig_value,
        &base64::engine::general_purpose::STANDARD.encode(&raw_sig),
    );

    Ok(sig_el)
}

pub(crate) fn build_x509_key_info(doc: &mut XmlDocument, cert_der: &[u8]) -> NodeId {
    let key_info = doc.create_element("ds", "KeyInfo", DS_NS);
    let x509_data = doc.create_element("ds", "X509Data", DS_NS);
    let x509_cert = doc.create_element("ds", "X509Certificate", DS_NS);
    doc.set_text_content(
        x509_cert,
        &base64::engine::general_purpose::STANDARD.encode(cert_der),
    );
    doc.append_child(x509_data, x509_cert);
    doc.append_child(key_info, x509_data);
    key_info
}

/// Extracts `<ds:KeyInfo>/<ds:X509Data>/<ds:X509Certificate>` from a `<ds:Signature>` element, if present.
pub fn extract_x509_cert_from_signature(
    doc: &XmlDocument,
    sig_elem: NodeId,
    backend: &dyn XmlBackend,
) -> Option<ParsedCert> {
    let key_infos = doc.child_elements_ns(sig_elem, DS_NS, "KeyInfo");
    let key_info = *key_infos.first()?;
    let cert_nodes = doc.find_elements_ns(key_info, DS_NS, "X509Certificate");
    let cert_node = *cert_nodes.first()?;
    let b64: String = doc
        .text_content(cert_node)
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    if b64.is_empty() {
        return None;
    }
    let der = base64::engine::general_purpose::STANDARD
        .decode(b64)
        .ok()?;
    backend.parse_x509_der(&der).ok()
}

/// Verifies all `<ds:Reference>` digests AND `<ds:SignatureValue>` over canonicalized `<ds:SignedInfo>`
/// against `signer_cert`.
pub fn verify_xmldsig_signature_with_cert(
    doc: &XmlDocument,
    sig_elem: NodeId,
    signer_cert: &ParsedCert,
    backend: &dyn XmlBackend,
) -> Result<bool, AppError> {
    let signed_infos = doc.child_elements_ns(sig_elem, DS_NS, "SignedInfo");
    let Some(&signed_info) = signed_infos.first() else {
        return Ok(false);
    };

    let references = doc.child_elements_ns(signed_info, DS_NS, "Reference");
    if references.is_empty() {
        return Err(AppError::client(
            "Bad signature: Element 'ds:Reference' is not found in XML document",
        ));
    }

    let c14n_elems = doc.child_elements_ns(signed_info, DS_NS, "CanonicalizationMethod");
    let Some(&c14n_elem) = c14n_elems.first() else {
        return Ok(false);
    };
    let c14n_mode = match C14nMode::from_method_element(doc, c14n_elem) {
        Ok(m) => m,
        Err(_) => return Ok(false),
    };

    let sig_method_elems = doc.child_elements_ns(signed_info, DS_NS, "SignatureMethod");
    let Some(&sig_method_elem) = sig_method_elems.first() else {
        return Ok(false);
    };
    let Some(sig_alg_uri) = doc.get_attr(sig_method_elem, "Algorithm") else {
        return Ok(false);
    };
    let Ok(sign_alg_oid) = sign_alg_oid_from_xml_uri(sig_alg_uri) else {
        return Ok(false);
    };

    // 1. Verify every <ds:Reference> digest
    for ref_elem in references {
        if !verify_single_reference(doc, ref_elem, sig_elem, backend)? {
            return Ok(false);
        }
    }

    // 2. Canonicalize <ds:SignedInfo> and verify <ds:SignatureValue>
    let signed_info_c14n = canonicalize_subtree(doc, signed_info, &c14n_mode, None)?;

    let sig_val_elems = doc.child_elements_ns(sig_elem, DS_NS, "SignatureValue");
    let Some(&sig_val_elem) = sig_val_elems.first() else {
        return Ok(false);
    };
    let sig_b64: String = doc
        .text_content(sig_val_elem)
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    let Ok(sig_bytes) = base64::engine::general_purpose::STANDARD.decode(sig_b64) else {
        return Ok(false);
    };

    match backend.verify_data(
        &signer_cert.spki_der,
        sign_alg_oid,
        &signed_info_c14n,
        &sig_bytes,
    ) {
        Ok(ok) => Ok(ok),
        Err(_) => Ok(false),
    }
}

/// Verifies a single `<ds:Reference>` digest in `doc`.
pub fn verify_single_reference(
    doc: &XmlDocument,
    ref_elem: NodeId,
    sig_elem: NodeId,
    backend: &dyn XmlBackend,
) -> Result<bool, AppError> {
    let uri = doc.get_attr(ref_elem, "URI").unwrap_or("");
    let transforms_elem = doc
        .child_elements_ns(ref_elem, DS_NS, "Transforms")
        .into_iter()
        .next();

    let transformed = match dereference_and_transform(doc, uri, transforms_elem, sig_elem) {
        Ok(b) => b,
        Err(_) => return Ok(false),
    };

    let dm_elems = doc.child_elements_ns(ref_elem, DS_NS, "DigestMethod");
    let Some(&dm_elem) = dm_elems.first() else {
        return Ok(false);
    };
    let Some(dm_uri) = doc.get_attr(dm_elem, "Algorithm") else {
        return Ok(false);
    };
    let Ok(digest_alg) = digest_alg_from_xml_uri(dm_uri) else {
        return Ok(false);
    };

    let dv_elems = doc.child_elements_ns(ref_elem, DS_NS, "DigestValue");
    let Some(&dv_elem) = dv_elems.first() else {
        return Ok(false);
    };
    let expected_b64: String = doc
        .text_content(dv_elem)
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    let Ok(expected_digest) = base64::engine::general_purpose::STANDARD.decode(expected_b64) else {
        return Ok(false);
    };

    let actual_digest = backend.digest(digest_alg, &transformed)?;
    Ok(actual_digest == expected_digest)
}
