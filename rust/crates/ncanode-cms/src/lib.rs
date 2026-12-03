//! CMS `SignedData` (RFC 5652) and CAdES `B / T / LT / LTA` (ETSI EN 319 122)
//! ASN.1 DER/BER parser, builder, signing, co-signing, extension, extraction, and verification.

pub mod asn1;
pub mod cms_types;
pub mod oids;
pub mod service;
pub mod x509_support;

pub use cms_types::{
    AlgorithmIdentifier, AtsHashIndexV3, BuiltSignedAttributes, CertificateChoice, CmsAttribute,
    CmsSignedData, CmsSigner, EncapsulatedContentInfo, EssCertIdV2, RevocationInfoChoice,
    SignerIdentifier, build_signing_certificate_v2_attr, embed_hash_index_in_tst,
    extract_ats_hash_index_v3_from_tst, extract_signing_certificate_v2,
    signing_certificate_v2_hash_matches,
};
pub use oids::{
    ades_tsp_imprint_digest_oid, cms_signature_alg_oid, digest_oid_by_sign_oid,
    hashing_algorithm_name_by_oid, resolve_verify_sign_alg_oid, sig_alg_omits_null_params,
    tsp_hash_oid_by_sign_oid, tsp_imprint_digest_for_policy,
};
pub use service::{
    CertChainAndRevocation, CmsCreateParams, CmsCryptoProvider, CmsExtendParams, CmsPkiProvider,
    CmsSignBytesOptions, CmsSignerInfo, CmsVerifyResult, DefaultCmsCrypto,
    DetailedSignerVerification, ExternalAdesContext, OfflineCmsPki, OnlineRevocationState,
    apply_cades_level, cms_add_signers, cms_extend, cms_extract, cms_sign, cms_verify,
    evaluate_revocation, extract_cms_data, extract_signers_and_tsa_certs, find_issuer_in_certs,
    grade_ades_signature, sign_cms_bytes, verify_cms_detailed, verify_cms_signer_crypto,
    verify_tsp_token_with_crypto,
};
pub use x509_support::{
    check_embedded_crl, check_embedded_ocsp, compute_digest_by_oid, ensure_full_ocsp_response,
    parse_cert_der, parse_tsp_token_der, verify_signature_default,
};

#[cfg(test)]
mod tests;
