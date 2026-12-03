//! XML Canonicalization (C14N 1.0/1.1 & Exclusive C14N), XMLDSig, XAdES (B/T/LT/LTA), and SOAP WSSE.
//!
//! Pure-Rust implementation of Java NCANode's `DocumentWrapper`, `XMLSignatureWrapper`,
//! `XadesSignatureWrapper`, `XmlService`, and `WsseService`.

pub mod alg;
pub mod backend;
pub mod c14n;
pub mod dom;
pub mod wsse;
pub mod xades;
pub mod xmldsig;

pub use alg::{
    DS_NS, SIGNED_PROPERTIES_TYPE, URI_DIGEST_GOST95, URI_DIGEST_GOST2015_256,
    URI_DIGEST_GOST2015_512, URI_DIGEST_SHA1_MORE, URI_DIGEST_SHA256, URI_SIGN_GOST2004,
    URI_SIGN_GOST2015_256, URI_SIGN_GOST2015_512, URI_SIGN_RSA_SHA1, URI_SIGN_RSA_SHA256, XADES_NS,
    XADES141_NS, XmlSignMethodUris, digest_alg_from_xml_uri, get_digest_jca_name_by_xml_uri,
    get_hashing_algorithm_by_oid, get_sign_method_by_oid, get_xades_tsp_imprint_digest,
    resolve_sign_method_and_alg, sign_alg_oid_from_xml_uri,
};
pub use backend::{
    DefaultXmlBackend, SignerCertValidation, XmlBackend, check_xades_revocation,
    encode_issuer_serial_v2, grade_ades_signature,
};
pub use c14n::{
    ALGO_C14N_10, ALGO_C14N_10_WITH_COMMENTS, ALGO_C14N_11, ALGO_C14N_11_WITH_COMMENTS,
    ALGO_C14N_EXCL, ALGO_C14N_EXCL_WITH_COMMENTS, ALGO_ENVELOPED_SIGNATURE, C14nMode,
    canonicalize_document, canonicalize_exclusive, canonicalize_exclusive_with_prefixes,
    canonicalize_subtree, canonicalize_xml, dereference_and_transform,
};
pub use dom::{ElementData, NodeId, NodeKind, NsDecl, XmlAttr, XmlDocument};
pub use wsse::{
    SOAP11_NS, SOAP12_NS, WSSE_BASE64_BINARY, WSSE_NS, WSSE_X509_V3, WsseSignOptions,
    WsseTokenMode, wsse_sign, wsse_verify,
};
pub use xades::{
    XmlSignOptions, XmlVerifyResult, archive_timestamp_imprint_data_from_xml,
    attach_archive_timestamp, attach_signature_timestamp, attach_validation_data,
    compute_archive_timestamp_imprint_data, extract_xades_revocation, prepare_xml,
    read_xml_document, remove_whitespace_xml, sign_enveloped_xades,
    verified_xades_signature_timestamp, xades_cert_digest_valid, xml_sign, xml_verify,
};
pub use xmldsig::{
    extract_x509_cert_from_signature, sign_enveloped_xmldsig, verify_single_reference,
    verify_xmldsig_signature_with_cert,
};
