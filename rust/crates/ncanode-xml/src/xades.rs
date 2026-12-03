//! XMLDSig & XAdES (B / T / LT / LTA) signing and verification service (`XmlService` & `XadesSignatureWrapper`).

use std::collections::BTreeSet;

use base64::Engine as _;
use chrono::{DateTime, Utc};
use ncanode_kalkan::{ParsedCert, Pkcs12KeyEntry, PrivateKeyMaterial};
use ncanode_pki::{AdesValidationData, ParsedTspToken, detect_ades_level};
use ncanode_types::{
    AdesLevel, AdesSubIndication, AdesValidationStatus, AppError, CertificateInfo, SignerRequest,
    TsaPolicy, TspInfo,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::alg::{
    DS_NS, SIGNED_PROPERTIES_TYPE, XADES_NS, XADES141_NS, digest_alg_from_xml_uri,
    get_xades_tsp_imprint_digest, resolve_sign_method_and_alg,
};
use crate::backend::{
    SignerCertValidation, XmlBackend, check_xades_revocation, encode_issuer_serial_v2,
    grade_ades_signature,
};
use crate::c14n::{
    ALGO_C14N_EXCL, ALGO_ENVELOPED_SIGNATURE, C14nMode, canonicalize_subtree,
    dereference_and_transform,
};
use crate::dom::{NodeId, XmlDocument};
use crate::xmldsig::{
    build_x509_key_info, extract_x509_cert_from_signature, sign_enveloped_xmldsig,
    verify_xmldsig_signature_with_cert,
};

/// Request parameters for `/xml/sign` (`XmlSignRequest` parity).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct XmlSignOptions {
    pub xml: String,
    pub signers: Vec<SignerRequest>,
    #[serde(default)]
    pub clear_signatures: bool,
    #[serde(default)]
    pub trim_xml: bool,
    #[serde(default)]
    pub xades_level: Option<AdesLevel>,
    #[serde(default)]
    pub tsa_policy: TsaPolicy,
}

/// Verification result for `/xml/verify` and `/wsse/verify` (`VerificationResponse` parity).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct XmlVerifyResult {
    pub valid: bool,
    pub signers: Vec<CertificateInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ades_level: Option<AdesLevel>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature_timestamp: Option<TspInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub best_signature_time: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ades_status: Option<AdesValidationStatus>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ades_sub_indication: Option<AdesSubIndication>,
}

/// Parses XML securely and optionally removes existing `<ds:Signature>` elements (`XmlService.read`).
pub fn read_xml_document(xml: &str, remove_signatures: bool) -> Result<XmlDocument, AppError> {
    let mut doc = XmlDocument::parse(xml)?;
    if remove_signatures && let Some(root_el) = doc.document_element() {
        let sigs = doc.find_elements_ns(root_el, DS_NS, "Signature");
        for sig_id in sigs {
            doc.remove_node(sig_id);
        }
    }
    Ok(doc)
}

/// Strips whitespace-only text nodes across an XML string (`XmlService.removeWhitespace(String)`).
pub fn remove_whitespace_xml(xml: &str) -> Result<String, AppError> {
    let mut doc = read_xml_document(xml, false)?;
    doc.remove_whitespace();
    Ok(doc.to_xml_string())
}

/// Prepares XML string by optionally removing whitespace-only text nodes and trimming (`XmlService.prepare`).
pub fn prepare_xml(xml: &str, trim_xml: bool) -> Result<String, AppError> {
    if trim_xml {
        Ok(remove_whitespace_xml(xml)?.trim().to_string())
    } else {
        Ok(xml.trim().to_string())
    }
}

/// Signs XML (plain XMLDSig or XAdES B/T/LT/LTA) with one or more signers (`XmlService.sign`).
/// Accepts an explicit `signing_time` (`DateTime<Utc>`) for deterministic `<xades:SigningTime>`.
pub fn xml_sign(
    options: &XmlSignOptions,
    signing_time: DateTime<Utc>,
    backend: &dyn XmlBackend,
) -> Result<String, AppError> {
    if options.xml.trim().is_empty() {
        return Err(AppError::client("XML must not be empty"));
    }
    if options.signers.is_empty() {
        return Err(AppError::client("At least one signer is required"));
    }

    let mut doc = read_xml_document(&options.xml, options.clear_signatures)?;
    if options.trim_xml {
        doc.remove_whitespace();
    }

    let mut entries = Vec::with_capacity(options.signers.len());
    for signer in &options.signers {
        let entry =
            backend.read_pkcs12(&signer.key, signer.key_alias.as_deref(), &signer.password)?;
        entries.push((entry, signer.reference_uri.as_deref()));
    }

    for (entry, ref_uri) in entries {
        match options.xades_level {
            None => {
                sign_enveloped_xmldsig(&mut doc, &entry, ref_uri, backend)?;
            }
            Some(level) => {
                sign_enveloped_xades(
                    &mut doc,
                    &entry,
                    ref_uri,
                    level,
                    options.tsa_policy,
                    signing_time,
                    backend,
                )?;
            }
        }
    }

    Ok(doc.to_xml_string())
}

/// Signs a single enveloped XAdES signature (B -> T -> LT -> LTA) on `doc`,
/// matching `XmlService.signXades` and `XadesSignatureWrapper` 1-to-1.
pub fn sign_enveloped_xades(
    doc: &mut XmlDocument,
    entry: &Pkcs12KeyEntry,
    reference_uri: Option<&str>,
    level: AdesLevel,
    tsa_policy: TsaPolicy,
    signing_time: DateTime<Utc>,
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
            "Cannot resolve XAdES referenceUri '{ref_uri}'"
        )));
    }

    let (uris, effective_sign_alg) =
        resolve_sign_method_and_alg(entry.private_key.sign_alg, &entry.certificate.sign_alg_oid);
    let digest_alg = digest_alg_from_xml_uri(uris.digest_uri)?;

    let signature_id = format!("sig-{}", Uuid::new_v4());
    let data_ref_id = format!("{signature_id}-ref0");
    let signed_props_id = format!("{signature_id}-signedprops");

    // 1. Construct <ds:Signature xmlns:ds="..." Id="sig-...">
    let sig_el = doc.create_element("ds", "Signature", DS_NS);
    doc.add_ns_decl(sig_el, "ds", DS_NS);
    doc.set_attr(sig_el, "", "Id", "", &signature_id);

    let signed_info = doc.create_element("ds", "SignedInfo", DS_NS);
    let c14n_method = doc.create_element("ds", "CanonicalizationMethod", DS_NS);
    doc.set_attr(c14n_method, "", "Algorithm", "", ALGO_C14N_EXCL);

    let sig_method = doc.create_element("ds", "SignatureMethod", DS_NS);
    doc.set_attr(sig_method, "", "Algorithm", "", uris.sign_uri);

    // Reference 0: document/element content (enveloped-signature + exc-c14n)
    let ref0 = doc.create_element("ds", "Reference", DS_NS);
    doc.set_attr(ref0, "", "Id", "", &data_ref_id);
    doc.set_attr(ref0, "", "URI", "", ref_uri);

    let transforms0 = doc.create_element("ds", "Transforms", DS_NS);
    let t0_env = doc.create_element("ds", "Transform", DS_NS);
    doc.set_attr(t0_env, "", "Algorithm", "", ALGO_ENVELOPED_SIGNATURE);
    let t0_c14n = doc.create_element("ds", "Transform", DS_NS);
    doc.set_attr(t0_c14n, "", "Algorithm", "", ALGO_C14N_EXCL);
    doc.append_child(transforms0, t0_env);
    doc.append_child(transforms0, t0_c14n);

    let dm0 = doc.create_element("ds", "DigestMethod", DS_NS);
    doc.set_attr(dm0, "", "Algorithm", "", uris.digest_uri);
    let dv0 = doc.create_element("ds", "DigestValue", DS_NS);

    doc.append_child(ref0, transforms0);
    doc.append_child(ref0, dm0);
    doc.append_child(ref0, dv0);

    // Reference 1: #sig-...-signedprops (Type="http://uri.etsi.org/01903#SignedProperties", exc-c14n)
    let ref1 = doc.create_element("ds", "Reference", DS_NS);
    doc.set_attr(ref1, "", "Type", "", SIGNED_PROPERTIES_TYPE);
    doc.set_attr(ref1, "", "URI", "", &format!("#{signed_props_id}"));

    let transforms1 = doc.create_element("ds", "Transforms", DS_NS);
    let t1_c14n = doc.create_element("ds", "Transform", DS_NS);
    doc.set_attr(t1_c14n, "", "Algorithm", "", ALGO_C14N_EXCL);
    doc.append_child(transforms1, t1_c14n);

    let dm1 = doc.create_element("ds", "DigestMethod", DS_NS);
    doc.set_attr(dm1, "", "Algorithm", "", uris.digest_uri);
    let dv1 = doc.create_element("ds", "DigestValue", DS_NS);

    doc.append_child(ref1, transforms1);
    doc.append_child(ref1, dm1);
    doc.append_child(ref1, dv1);

    doc.append_child(signed_info, c14n_method);
    doc.append_child(signed_info, sig_method);
    doc.append_child(signed_info, ref0);
    doc.append_child(signed_info, ref1);

    let sig_value = doc.create_element("ds", "SignatureValue", DS_NS);
    let key_info = build_x509_key_info(doc, &entry.certificate.der);

    // Build <ds:Object><xades:QualifyingProperties>...</xades:QualifyingProperties></ds:Object>
    let cert_digest_bytes = backend.digest(digest_alg, &entry.certificate.der)?;
    let issuer_serial_der = encode_issuer_serial_v2(&entry.certificate);

    let ds_object = doc.create_element("ds", "Object", DS_NS);
    let qual_props = doc.create_element("xades", "QualifyingProperties", XADES_NS);
    doc.add_ns_decl(qual_props, "xades", XADES_NS);
    doc.set_attr(qual_props, "", "Target", "", &format!("#{signature_id}"));

    let signed_props = doc.create_element("xades", "SignedProperties", XADES_NS);
    doc.set_attr(signed_props, "", "Id", "", &signed_props_id);

    let signed_sig_props = doc.create_element("xades", "SignedSignatureProperties", XADES_NS);
    let signing_time_el = doc.create_element("xades", "SigningTime", XADES_NS);
    doc.set_text_content(
        signing_time_el,
        &signing_time.format("%Y-%m-%dT%H:%M:%SZ").to_string(),
    );

    let signing_cert_v2 = doc.create_element("xades", "SigningCertificateV2", XADES_NS);
    let cert_el = doc.create_element("xades", "Cert", XADES_NS);
    let cert_digest_el = doc.create_element("xades", "CertDigest", XADES_NS);
    let cert_dm = doc.create_element("ds", "DigestMethod", DS_NS);
    doc.set_attr(cert_dm, "", "Algorithm", "", uris.digest_uri);
    let cert_dv = doc.create_element("ds", "DigestValue", DS_NS);
    doc.set_text_content(
        cert_dv,
        &base64::engine::general_purpose::STANDARD.encode(&cert_digest_bytes),
    );
    doc.append_child(cert_digest_el, cert_dm);
    doc.append_child(cert_digest_el, cert_dv);

    let issuer_serial_el = doc.create_element("xades", "IssuerSerialV2", XADES_NS);
    doc.set_text_content(
        issuer_serial_el,
        &base64::engine::general_purpose::STANDARD.encode(&issuer_serial_der),
    );

    doc.append_child(cert_el, cert_digest_el);
    doc.append_child(cert_el, issuer_serial_el);
    doc.append_child(signing_cert_v2, cert_el);

    doc.append_child(signed_sig_props, signing_time_el);
    doc.append_child(signed_sig_props, signing_cert_v2);

    let signed_data_obj_props = doc.create_element("xades", "SignedDataObjectProperties", XADES_NS);
    let data_obj_fmt = doc.create_element("xades", "DataObjectFormat", XADES_NS);
    doc.set_attr(
        data_obj_fmt,
        "",
        "ObjectReference",
        "",
        &format!("#{data_ref_id}"),
    );
    let mime_type = doc.create_element("xades", "MimeType", XADES_NS);
    doc.set_text_content(mime_type, "text/xml");
    doc.append_child(data_obj_fmt, mime_type);
    doc.append_child(signed_data_obj_props, data_obj_fmt);

    doc.append_child(signed_props, signed_sig_props);
    doc.append_child(signed_props, signed_data_obj_props);
    doc.append_child(qual_props, signed_props);
    doc.append_child(ds_object, qual_props);

    doc.append_child(sig_el, signed_info);
    doc.append_child(sig_el, sig_value);
    doc.append_child(sig_el, key_info);
    doc.append_child(sig_el, ds_object);
    doc.append_child(root_el, sig_el);

    // 2. Compute digests for Reference 0 and Reference 1 in-place on the live DOM
    let ref0_bytes = dereference_and_transform(doc, ref_uri, Some(transforms0), sig_el)?;
    let ref0_digest = backend.digest(digest_alg, &ref0_bytes)?;
    doc.set_text_content(
        dv0,
        &base64::engine::general_purpose::STANDARD.encode(&ref0_digest),
    );

    let ref1_bytes = dereference_and_transform(
        doc,
        &format!("#{signed_props_id}"),
        Some(transforms1),
        sig_el,
    )?;
    let ref1_digest = backend.digest(digest_alg, &ref1_bytes)?;
    doc.set_text_content(
        dv1,
        &base64::engine::general_purpose::STANDARD.encode(&ref1_digest),
    );

    // 3. Canonicalize <ds:SignedInfo> (exc-c14n) and sign
    let excl_mode = C14nMode::Exclusive10 {
        with_comments: false,
        inclusive_prefixes: BTreeSet::new(),
    };
    let signed_info_c14n = canonicalize_subtree(doc, signed_info, &excl_mode, None)?;
    let mut key_for_sign: PrivateKeyMaterial = entry.private_key.clone();
    key_for_sign.sign_alg = effective_sign_alg;
    let raw_sig = backend.sign_data(&key_for_sign, &signed_info_c14n)?;
    doc.set_text_content(
        sig_value,
        &base64::engine::general_purpose::STANDARD.encode(&raw_sig),
    );

    if level == AdesLevel::B {
        return Ok(sig_el);
    }

    // 4. XAdES-T: <xades:SignatureTimeStamp> over exc-c14n(<ds:SignatureValue>)
    let imprint_digest_oid = get_xades_tsp_imprint_digest(&entry.certificate.sign_alg_oid);
    let sig_val_c14n = canonicalize_subtree(doc, sig_value, &excl_mode, None)?;
    let sig_tsp = backend.create_timestamp(&sig_val_c14n, imprint_digest_oid, tsa_policy.oid())?;
    attach_signature_timestamp(doc, sig_el, &sig_tsp.der)?;

    if level == AdesLevel::T {
        return Ok(sig_el);
    }

    // 5. XAdES-LT: <xades:CertificateValues> and <xades:RevocationValues> (CRLValues then OCSPValues)
    let validation_data =
        backend.collect_ades_validation_data(&entry.certificate, &sig_tsp.tsa_certs)?;
    attach_validation_data(doc, sig_el, &validation_data)?;

    if level == AdesLevel::LT {
        return Ok(sig_el);
    }

    // 6. XAdES-LTA: <xades141:ArchiveTimeStamp> over exact NCALayer imprint concatenation
    let archive_imprint = compute_archive_timestamp_imprint_data(doc, sig_el, None)?;
    let archive_tsp =
        backend.create_timestamp(&archive_imprint, imprint_digest_oid, tsa_policy.oid())?;
    attach_archive_timestamp(doc, sig_el, &archive_tsp.der)?;

    Ok(sig_el)
}

pub fn attach_signature_timestamp(
    doc: &mut XmlDocument,
    sig_elem: NodeId,
    tsp_token_der: &[u8],
) -> Result<(), AppError> {
    let usp = ensure_unsigned_signature_properties(doc, sig_elem)?;
    let ts_el = doc.create_element("xades", "SignatureTimeStamp", XADES_NS);
    let c14n_el = doc.create_element("ds", "CanonicalizationMethod", DS_NS);
    doc.set_attr(c14n_el, "", "Algorithm", "", ALGO_C14N_EXCL);
    let encap_el = doc.create_element("xades", "EncapsulatedTimeStamp", XADES_NS);
    doc.set_text_content(
        encap_el,
        &base64::engine::general_purpose::STANDARD.encode(tsp_token_der),
    );
    doc.append_child(ts_el, c14n_el);
    doc.append_child(ts_el, encap_el);
    doc.append_child(usp, ts_el);
    Ok(())
}

pub fn attach_validation_data(
    doc: &mut XmlDocument,
    sig_elem: NodeId,
    data: &AdesValidationData,
) -> Result<(), AppError> {
    let usp = ensure_unsigned_signature_properties(doc, sig_elem)?;

    let cert_values = doc.create_element("xades", "CertificateValues", XADES_NS);
    for cert in &data.certificates {
        let encap = doc.create_element("xades", "EncapsulatedX509Certificate", XADES_NS);
        doc.set_text_content(
            encap,
            &base64::engine::general_purpose::STANDARD.encode(&cert.der),
        );
        doc.append_child(cert_values, encap);
    }
    doc.append_child(usp, cert_values);

    let rev_values = doc.create_element("xades", "RevocationValues", XADES_NS);
    if !data.crls_der.is_empty() {
        let crl_values = doc.create_element("xades", "CRLValues", XADES_NS);
        for crl in &data.crls_der {
            let encap = doc.create_element("xades", "EncapsulatedCRLValue", XADES_NS);
            doc.set_text_content(
                encap,
                &base64::engine::general_purpose::STANDARD.encode(crl),
            );
            doc.append_child(crl_values, encap);
        }
        doc.append_child(rev_values, crl_values);
    }
    if !data.ocsps_der.is_empty() {
        let ocsp_values = doc.create_element("xades", "OCSPValues", XADES_NS);
        for ocsp in &data.ocsps_der {
            let encap = doc.create_element("xades", "EncapsulatedOCSPValue", XADES_NS);
            doc.set_text_content(
                encap,
                &base64::engine::general_purpose::STANDARD.encode(ocsp),
            );
            doc.append_child(ocsp_values, encap);
        }
        doc.append_child(rev_values, ocsp_values);
    }
    doc.append_child(usp, rev_values);
    Ok(())
}

pub fn attach_archive_timestamp(
    doc: &mut XmlDocument,
    sig_elem: NodeId,
    tsp_token_der: &[u8],
) -> Result<(), AppError> {
    let usp = ensure_unsigned_signature_properties(doc, sig_elem)?;
    let archive_el = doc.create_element("xades141", "ArchiveTimeStamp", XADES141_NS);
    doc.add_ns_decl(archive_el, "xades141", XADES141_NS);

    let c14n_el = doc.create_element("ds", "CanonicalizationMethod", DS_NS);
    doc.set_attr(c14n_el, "", "Algorithm", "", ALGO_C14N_EXCL);
    let encap_el = doc.create_element("xades", "EncapsulatedTimeStamp", XADES_NS);
    doc.set_text_content(
        encap_el,
        &base64::engine::general_purpose::STANDARD.encode(tsp_token_der),
    );
    doc.append_child(archive_el, c14n_el);
    doc.append_child(archive_el, encap_el);
    doc.append_child(usp, archive_el);
    Ok(())
}

fn ensure_unsigned_signature_properties(
    doc: &mut XmlDocument,
    sig_elem: NodeId,
) -> Result<NodeId, AppError> {
    let qual_props = *doc
        .find_elements_ns(sig_elem, XADES_NS, "QualifyingProperties")
        .first()
        .ok_or_else(|| AppError::server("Missing xades:QualifyingProperties"))?;

    let unsigned_props = if let Some(&up) = doc
        .child_elements_ns(qual_props, XADES_NS, "UnsignedProperties")
        .first()
    {
        up
    } else {
        let up = doc.create_element("xades", "UnsignedProperties", XADES_NS);
        doc.append_child(qual_props, up);
        up
    };

    let usp = if let Some(&u) = doc
        .child_elements_ns(unsigned_props, XADES_NS, "UnsignedSignatureProperties")
        .first()
    {
        u
    } else {
        let u = doc.create_element("xades", "UnsignedSignatureProperties", XADES_NS);
        doc.append_child(unsigned_props, u);
        u
    };

    Ok(usp)
}

/// Computes the exact `xades141:ArchiveTimeStamp` message-imprint input bytes, matching
/// `XadesSignatureWrapper.getArchiveTimeStampImprintData()` (and NCALayer `XadesSignatureService`) 1-to-1:
///
/// 1. For each `<ds:Reference>` in `<ds:SignedInfo>`: transformed bytes (`getContentsAfterTransformation`).
/// 2. `exc-c14n(<ds:SignedInfo>)`.
/// 3. `exc-c14n(<ds:SignatureValue>)`.
/// 4. `exc-c14n(<ds:KeyInfo>)` (if present as direct child of `<ds:Signature>`).
/// 5. For each element child of `<xades:UnsignedSignatureProperties>` (strictly preceding `stop_before_usp_child`,
///    if specified): `exc-c14n(child)`.
/// 6. For each `<ds:Object>` in `<ds:Signature>` NOT containing `<xades:QualifyingProperties>`:
///    `exc-c14n(object)`.
pub fn compute_archive_timestamp_imprint_data(
    doc: &XmlDocument,
    sig_elem: NodeId,
    stop_before_usp_child: Option<NodeId>,
) -> Result<Vec<u8>, AppError> {
    let excl_mode = C14nMode::Exclusive10 {
        with_comments: false,
        inclusive_prefixes: BTreeSet::new(),
    };
    let mut out = Vec::with_capacity(4096);

    let signed_info = *doc
        .child_elements_ns(sig_elem, DS_NS, "SignedInfo")
        .first()
        .ok_or_else(|| AppError::client("Missing ds:SignedInfo in XAdES signature"))?;

    // 1. All ds:Reference transformed octets in document order
    for ref_el in doc.child_elements_ns(signed_info, DS_NS, "Reference") {
        let uri = doc.get_attr(ref_el, "URI").unwrap_or("");
        let transforms_el = doc
            .child_elements_ns(ref_el, DS_NS, "Transforms")
            .into_iter()
            .next();
        let ref_bytes = dereference_and_transform(doc, uri, transforms_el, sig_elem)?;
        out.extend_from_slice(&ref_bytes);
    }

    // 2. exc-c14n(ds:SignedInfo)
    out.extend_from_slice(&canonicalize_subtree(doc, signed_info, &excl_mode, None)?);

    // 3. exc-c14n(ds:SignatureValue)
    let sig_value = *doc
        .child_elements_ns(sig_elem, DS_NS, "SignatureValue")
        .first()
        .ok_or_else(|| AppError::client("Missing ds:SignatureValue in XAdES signature"))?;
    out.extend_from_slice(&canonicalize_subtree(doc, sig_value, &excl_mode, None)?);

    // 4. exc-c14n(ds:KeyInfo) if present as direct child of ds:Signature
    if let Some(&key_info) = doc.child_elements_ns(sig_elem, DS_NS, "KeyInfo").first() {
        out.extend_from_slice(&canonicalize_subtree(doc, key_info, &excl_mode, None)?);
    }

    // 5. Each element child of xades:UnsignedSignatureProperties (up to stop_before_usp_child)
    if let Some(&usp) = doc
        .find_elements_ns(sig_elem, XADES_NS, "UnsignedSignatureProperties")
        .first()
    {
        for &cid in &doc.node(usp).children {
            if doc.node(cid).detached {
                continue;
            }
            if Some(cid) == stop_before_usp_child {
                break;
            }
            if doc.is_element(cid) {
                out.extend_from_slice(&canonicalize_subtree(doc, cid, &excl_mode, None)?);
            }
        }
    }

    // 6. Any ds:Object without xades:QualifyingProperties
    for obj_el in doc.find_elements_ns(sig_elem, DS_NS, "Object") {
        if doc
            .find_elements_ns(obj_el, XADES_NS, "QualifyingProperties")
            .is_empty()
        {
            out.extend_from_slice(&canonicalize_subtree(doc, obj_el, &excl_mode, None)?);
        }
    }

    Ok(out)
}

/// Convenience helper extracting the `ArchiveTimeStamp` imprint input bytes for the first
/// `<xades141:ArchiveTimeStamp>` (or for a new `ArchiveTimeStamp` if none is attached yet) in `xml`.
pub fn archive_timestamp_imprint_data_from_xml(xml: &str) -> Result<Vec<u8>, AppError> {
    let doc = XmlDocument::parse(xml)?;
    let root = doc
        .document_element()
        .ok_or_else(|| AppError::client("Missing root element"))?;
    let sig_elem = *doc
        .find_elements_ns(root, DS_NS, "Signature")
        .first()
        .ok_or_else(|| AppError::client("Missing ds:Signature"))?;
    let first_archive_ts = doc
        .find_elements_ns(sig_elem, XADES141_NS, "ArchiveTimeStamp")
        .into_iter()
        .next();
    compute_archive_timestamp_imprint_data(&doc, sig_elem, first_archive_ts)
}

/// Verifies all XMLDSig / XAdES signatures in `xml` (`XmlService.verify` parity).
/// Accepts an explicit `validation_time` (`DateTime<Utc>`) per ADR-003.
pub fn xml_verify(
    xml: &str,
    check_ocsp: bool,
    check_crl: bool,
    validation_time: DateTime<Utc>,
    backend: &dyn XmlBackend,
) -> Result<XmlVerifyResult, AppError> {
    let mut doc = read_xml_document(xml, false)?;
    let root_el = doc
        .document_element()
        .ok_or_else(|| AppError::client("XML document has no root element"))?;

    let mut sig_elems = doc.find_elements_ns(root_el, DS_NS, "Signature");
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

    let mut all_valid = true;
    let mut signers_info = Vec::with_capacity(sig_elems.len());
    let mut ades_level = None;
    let mut last_sig_timestamp: Option<ParsedTspToken> = None;
    let mut last_report = None;
    let mut last_best_time = None;

    // Pop from the last signature backwards (exact order of `XmlService.verify`) so multi-signer
    // enveloped signatures verify against the exact document state each signer signed.
    while let Some(sig_el) = sig_elems.pop() {
        let cert = extract_x509_cert_from_signature(&doc, sig_el, backend);

        let has_sig_ts_elem = !doc
            .find_elements_ns(sig_el, XADES_NS, "SignatureTimeStamp")
            .is_empty();
        let verified_ts = verified_xades_signature_timestamp(&doc, sig_el, backend);
        let best_sig_time = verified_ts
            .as_ref()
            .map(|t| t.info.gen_time)
            .unwrap_or(validation_time);

        let has_cert_values = !doc
            .find_elements_ns(sig_el, XADES_NS, "CertificateValues")
            .is_empty();
        let has_archive_ts = !doc
            .find_elements_ns(sig_el, XADES141_NS, "ArchiveTimeStamp")
            .is_empty();

        ades_level = Some(detect_ades_level(
            verified_ts.is_some(),
            has_cert_values,
            has_archive_ts,
        ));

        let mut crypto_ok = false;
        let mut cert_validation = SignerCertValidation {
            issuer_present: false,
            issuer_date_valid: false,
            revocations: Vec::new(),
            online_ocsp_outcomes: Vec::new(),
            online_crl_outcome: None,
        };

        if let Some(ref signer_cert) = cert {
            cert_validation =
                backend.validate_signer_cert(signer_cert, best_sig_time, check_ocsp, check_crl)?;
            crypto_ok = verify_xmldsig_signature_with_cert(&doc, sig_el, signer_cert, backend)?;
        }

        let (embedded_crls, embedded_ocsps) = extract_xades_revocation(&doc, sig_el);
        let revocation = match cert.as_ref() {
            None => ncanode_pki::RevocationOutcome::Missing,
            Some(signer_cert) => check_xades_revocation(
                signer_cert,
                best_sig_time,
                &embedded_crls,
                &embedded_ocsps,
                &cert_validation,
                check_ocsp,
                check_crl,
            ),
        };

        let cert_digest_ok = xades_cert_digest_valid(&doc, sig_el, cert.as_ref(), backend);
        let report = grade_ades_signature(
            cert.as_ref(),
            crypto_ok,
            cert_digest_ok,
            has_sig_ts_elem,
            verified_ts.is_some(),
            cert_validation.issuer_present && cert_validation.issuer_date_valid,
            best_sig_time,
            revocation,
        );

        if !report.is_valid() {
            all_valid = false;
        }

        if let Some(ref signer_cert) = cert {
            signers_info.push(cert_validation.to_certificate_info(
                signer_cert,
                best_sig_time,
                check_ocsp,
                check_crl,
            ));
        }

        last_sig_timestamp = verified_ts;
        last_report = Some(report);
        last_best_time = Some(best_sig_time);

        doc.remove_node(sig_el);
    }

    Ok(XmlVerifyResult {
        valid: all_valid,
        signers: signers_info,
        ades_level,
        signature_timestamp: last_sig_timestamp.map(|t| t.info),
        best_signature_time: last_best_time,
        ades_status: last_report.as_ref().map(|r| r.status),
        ades_sub_indication: last_report.and_then(|r| r.sub_indication),
    })
}

/// Checks `<xades:SigningCertificateV2>//<xades:CertDigest>` against `signer_cert.der`.
/// Returns `true` if no `<xades:CertDigest>` element exists (`XmlService.xadesCertDigestValid` parity).
pub fn xades_cert_digest_valid(
    doc: &XmlDocument,
    sig_elem: NodeId,
    signer_cert: Option<&ParsedCert>,
    backend: &dyn XmlBackend,
) -> bool {
    let Some(cert) = signer_cert else {
        return true;
    };
    let cert_digests = doc.find_elements_ns(sig_elem, XADES_NS, "CertDigest");
    let Some(&cd_el) = cert_digests.first() else {
        return true;
    };

    let Some(&dm_el) = doc.find_elements_ns(cd_el, DS_NS, "DigestMethod").first() else {
        return false;
    };
    let Some(alg_uri) = doc.get_attr(dm_el, "Algorithm") else {
        return false;
    };
    let Ok(digest_alg) = digest_alg_from_xml_uri(alg_uri) else {
        return false;
    };

    let Some(&dv_el) = doc.find_elements_ns(cd_el, DS_NS, "DigestValue").first() else {
        return false;
    };
    let b64: String = doc
        .text_content(dv_el)
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    let Ok(expected) = base64::engine::general_purpose::STANDARD.decode(b64) else {
        return false;
    };
    let Ok(actual) = backend.digest(digest_alg, &cert.der) else {
        return false;
    };
    expected == actual
}

/// Extracts and verifies `<xades:SignatureTimeStamp>` over `exc-c14n(<ds:SignatureValue>)`.
pub fn verified_xades_signature_timestamp(
    doc: &XmlDocument,
    sig_elem: NodeId,
    backend: &dyn XmlBackend,
) -> Option<ParsedTspToken> {
    let ts_el = *doc
        .find_elements_ns(sig_elem, XADES_NS, "SignatureTimeStamp")
        .first()?;
    let encap_el = *doc
        .find_elements_ns(ts_el, XADES_NS, "EncapsulatedTimeStamp")
        .first()?;
    let b64: String = doc
        .text_content(encap_el)
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    let token_der = base64::engine::general_purpose::STANDARD.decode(b64).ok()?;

    let sig_val_el = *doc
        .child_elements_ns(sig_elem, DS_NS, "SignatureValue")
        .first()?;
    let excl_mode = C14nMode::Exclusive10 {
        with_comments: false,
        inclusive_prefixes: BTreeSet::new(),
    };
    let sig_val_c14n = canonicalize_subtree(doc, sig_val_el, &excl_mode, None).ok()?;
    backend
        .verify_timestamp(&token_der, &sig_val_c14n)
        .ok()
        .flatten()
}

/// Extracts DER-encoded CRLs (`xades:EncapsulatedCRLValue`) and OCSPs (`xades:EncapsulatedOCSPValue`)
/// embedded in a `<ds:Signature>`.
pub fn extract_xades_revocation(
    doc: &XmlDocument,
    sig_elem: NodeId,
) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
    let mut crls = Vec::new();
    let mut ocsps = Vec::new();

    for crl_el in doc.find_elements_ns(sig_elem, XADES_NS, "EncapsulatedCRLValue") {
        let b64: String = doc
            .text_content(crl_el)
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect();
        if let Ok(der) = base64::engine::general_purpose::STANDARD.decode(b64) {
            crls.push(der);
        }
    }

    for ocsp_el in doc.find_elements_ns(sig_elem, XADES_NS, "EncapsulatedOCSPValue") {
        let b64: String = doc
            .text_content(ocsp_el)
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect();
        if let Ok(der) = base64::engine::general_purpose::STANDARD.decode(b64) {
            ocsps.push(der);
        }
    }

    (crls, ocsps)
}
