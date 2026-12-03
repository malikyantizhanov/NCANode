//! PKCS#7 / CMS `ContentInfo` (`id-signedData`) & `SignedData` ASN.1 DER parser, builder,
//! `SigningCertificateV2` (ESS v2), and CAdES-LTA `ATSHashIndex-v3` / `archiveTimestampV3`.

use chrono::{DateTime, Utc};
use ncanode_kalkan::ParsedCert;
use ncanode_types::AppError;

use crate::asn1::{
    TAG_INTEGER, TAG_OCTET_STRING, TAG_SEQUENCE, TAG_SET, Tlv, canonical_serial_bytes,
    decode_octet_string_tlv, decode_oid_tlv, decode_time_tlv, decode_u32,
    encode_algorithm_identifier, encode_cms_time, encode_der_set_sorted, encode_explicit_tagged,
    encode_implicit_constructed, encode_implicit_set_sorted, encode_integer_u32,
    encode_octet_string, encode_oid, encode_positive_integer_bytes, encode_sequence_parts,
    encode_tlv, parse_all_tlvs, read_tlv, read_top_tlv_allow_zero_padding,
};
use crate::oids::{
    OID_ATS_HASH_INDEX_V3, OID_CONTENT_TYPE, OID_DIGEST_SHA256, OID_ETS_ARCHIVE_TIMESTAMP_V3,
    OID_ID_DATA, OID_ID_SIGNED_DATA, OID_MESSAGE_DIGEST, OID_RI_OCSP_RESPONSE,
    OID_SIGNATURE_TIME_STAMP_TOKEN, OID_SIGNING_CERTIFICATE_V2, OID_SIGNING_TIME,
    sig_alg_omits_null_params,
};
use crate::x509_support::ensure_full_ocsp_response;

/// X.509 / CMS `AlgorithmIdentifier`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlgorithmIdentifier {
    pub oid: String,
    pub params_der: Option<Vec<u8>>,
}

impl AlgorithmIdentifier {
    pub fn with_null(oid: impl Into<String>) -> Self {
        Self {
            oid: oid.into(),
            params_der: Some(vec![0x05, 0x00]),
        }
    }

    pub fn without_params(oid: impl Into<String>) -> Self {
        Self {
            oid: oid.into(),
            params_der: None,
        }
    }

    pub fn for_signature(sig_oid: impl Into<String>) -> Self {
        let oid = sig_oid.into();
        if sig_alg_omits_null_params(&oid) {
            Self::without_params(oid)
        } else {
            Self::with_null(oid)
        }
    }

    pub fn from_tlv(tlv: Tlv<'_>) -> Result<Self, AppError> {
        if tlv.tag != TAG_SEQUENCE {
            return Err(AppError::client("AlgorithmIdentifier must be a SEQUENCE"));
        }
        let parts = parse_all_tlvs(tlv.value)?;
        if parts.is_empty() || parts.len() > 2 {
            return Err(AppError::client(
                "Invalid AlgorithmIdentifier element count",
            ));
        }
        let oid = decode_oid_tlv(parts[0])?;
        let params_der = if parts.len() == 2 {
            Some(parts[1].to_der_bytes()?)
        } else {
            None
        };
        Ok(Self { oid, params_der })
    }

    pub fn to_der(&self) -> Result<Vec<u8>, AppError> {
        let oid_der = encode_oid(&self.oid)?;
        match &self.params_der {
            Some(p) => Ok(encode_sequence_parts(&[oid_der, p.clone()])),
            None => Ok(encode_sequence_parts(&[oid_der])),
        }
    }
}

/// CMS `EncapsulatedContentInfo`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncapsulatedContentInfo {
    pub e_content_type: String,
    pub e_content_type_der: Vec<u8>,
    /// `Some(bytes)` for attached CMS, `None` for detached CMS.
    pub e_content: Option<Vec<u8>>,
}

impl EncapsulatedContentInfo {
    pub fn new_data(attached_content: Option<Vec<u8>>) -> Result<Self, AppError> {
        Ok(Self {
            e_content_type: OID_ID_DATA.to_string(),
            e_content_type_der: encode_oid(OID_ID_DATA)?,
            e_content: attached_content,
        })
    }

    pub fn is_detached(&self) -> bool {
        self.e_content.is_none()
    }

    pub fn from_tlv(tlv: Tlv<'_>) -> Result<Self, AppError> {
        if tlv.tag != TAG_SEQUENCE {
            return Err(AppError::client(
                "EncapsulatedContentInfo must be a SEQUENCE",
            ));
        }
        let parts = parse_all_tlvs(tlv.value)?;
        if parts.is_empty() || parts.len() > 2 {
            return Err(AppError::client(
                "Invalid EncapsulatedContentInfo element count",
            ));
        }
        let e_content_type = decode_oid_tlv(parts[0])?;
        let e_content_type_der = parts[0].to_der_bytes()?;
        let e_content = if parts.len() == 2 {
            let tagged = parts[1];
            if !tagged.is_context_specific() || tagged.tag_number() != 0 {
                return Err(AppError::client(
                    "EncapsulatedContentInfo eContent must be [0] EXPLICIT",
                ));
            }
            if tagged.value.is_empty() {
                None
            } else {
                let (oct_tlv, _) = read_tlv(tagged.value)?;
                Some(decode_octet_string_tlv(oct_tlv)?)
            }
        } else {
            None
        };
        Ok(Self {
            e_content_type,
            e_content_type_der,
            e_content,
        })
    }

    pub fn to_der(&self) -> Result<Vec<u8>, AppError> {
        let oid_der = if self.e_content_type_der.is_empty() {
            encode_oid(&self.e_content_type)?
        } else {
            self.e_content_type_der.clone()
        };
        match &self.e_content {
            Some(bytes) => {
                let oct = encode_octet_string(bytes);
                let exp0 = encode_explicit_tagged(0, &oct);
                Ok(encode_sequence_parts(&[oid_der, exp0]))
            }
            None => Ok(encode_sequence_parts(&[oid_der])),
        }
    }
}

/// Element of `SignedData.certificates` (`CertificateChoices`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CertificateChoice {
    /// Standard X.509 `Certificate` DER (`SEQUENCE`).
    X509(Vec<u8>),
    /// Tagged choice (`[1]`, `[2]`, `[3]`).
    Tagged { tag_no: u8, raw_der: Vec<u8> },
}

impl CertificateChoice {
    pub fn from_tlv(tlv: Tlv<'_>) -> Result<Self, AppError> {
        let der = tlv.to_der_bytes()?;
        if tlv.is_context_specific() {
            Ok(Self::Tagged {
                tag_no: tlv.tag_number(),
                raw_der: der,
            })
        } else if tlv.tag == TAG_SEQUENCE {
            Ok(Self::X509(der))
        } else {
            Err(AppError::client(format!(
                "Unexpected tag 0x{:02X} in CertificateSet",
                tlv.tag
            )))
        }
    }

    pub fn as_der(&self) -> &[u8] {
        match self {
            Self::X509(d) => d,
            Self::Tagged { raw_der, .. } => raw_der,
        }
    }
}

/// Element of `SignedData.crls` (`RevocationInfoChoices`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RevocationInfoChoice {
    /// Standard X.509 `CertificateList` (CRL) DER (`SEQUENCE`).
    Crl(Vec<u8>),
    /// `[1] IMPLICIT OtherRevocationInfoFormat` with `id-ri-ocsp-response` (`1.3.6.1.5.5.7.16.2`).
    OcspResponse {
        raw_choice_der: Vec<u8>,
        ocsp_response_der: Vec<u8>,
    },
    /// Other `[tag]` revocation info format.
    Other { tag_no: u8, raw_der: Vec<u8> },
}

impl RevocationInfoChoice {
    pub fn from_tlv(tlv: Tlv<'_>) -> Result<Self, AppError> {
        let raw_der = tlv.to_der_bytes()?;
        if tlv.tag == TAG_SEQUENCE {
            return Ok(Self::Crl(raw_der));
        }
        if tlv.is_context_specific() && tlv.tag_number() == 1 {
            let children = parse_all_tlvs(tlv.value)?;
            if children.len() == 2
                && let Ok(oid) = decode_oid_tlv(children[0])
                && oid == OID_RI_OCSP_RESPONSE
            {
                return Ok(Self::OcspResponse {
                    raw_choice_der: raw_der,
                    ocsp_response_der: children[1].to_der_bytes()?,
                });
            }
            return Ok(Self::Other { tag_no: 1, raw_der });
        }
        if tlv.is_context_specific() {
            return Ok(Self::Other {
                tag_no: tlv.tag_number(),
                raw_der,
            });
        }
        Err(AppError::client(format!(
            "Unexpected tag 0x{:02X} in RevocationInfoChoices",
            tlv.tag
        )))
    }

    /// Builds a `[1] IMPLICIT OtherRevocationInfoFormat` choice wrapping `ocsp_der`
    /// (converting bare `BasicOCSPResponse` into full `OCSPResponse` if needed).
    pub fn from_ocsp_der(ocsp_der: &[u8]) -> Result<Self, AppError> {
        let full_ocsp = ensure_full_ocsp_response(ocsp_der)?;
        let oid_der = encode_oid(OID_RI_OCSP_RESPONSE)?;
        let raw_choice_der = encode_implicit_constructed(1, &[oid_der, full_ocsp.clone()]);
        Ok(Self::OcspResponse {
            raw_choice_der,
            ocsp_response_der: full_ocsp,
        })
    }

    pub fn as_der(&self) -> &[u8] {
        match self {
            Self::Crl(d) => d,
            Self::OcspResponse { raw_choice_der, .. } => raw_choice_der,
            Self::Other { raw_der, .. } => raw_der,
        }
    }

    pub fn is_tagged(&self) -> bool {
        !matches!(self, Self::Crl(_))
    }
}

/// CMS `SignerIdentifier` (`CHOICE { issuerAndSerialNumber, [0] subjectKeyIdentifier }`).
#[derive(Debug, Clone)]
pub enum SignerIdentifier {
    IssuerAndSerialNumber {
        issuer_dn_der: Vec<u8>,
        serial_bytes: Vec<u8>,
        raw_der: Vec<u8>,
    },
    SubjectKeyIdentifier {
        ski: Vec<u8>,
        raw_der: Vec<u8>,
    },
}

impl PartialEq for SignerIdentifier {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (
                Self::IssuerAndSerialNumber {
                    issuer_dn_der: i1,
                    serial_bytes: s1,
                    ..
                },
                Self::IssuerAndSerialNumber {
                    issuer_dn_der: i2,
                    serial_bytes: s2,
                    ..
                },
            ) => i1 == i2 && s1 == s2,
            (
                Self::SubjectKeyIdentifier { ski: k1, .. },
                Self::SubjectKeyIdentifier { ski: k2, .. },
            ) => k1 == k2,
            _ => false,
        }
    }
}

impl Eq for SignerIdentifier {}

impl SignerIdentifier {
    pub fn from_cert(cert: &ParsedCert) -> Self {
        let serial_der = encode_positive_integer_bytes(&cert.serial_bytes);
        let raw_der = encode_sequence_parts(&[cert.issuer_dn_der.clone(), serial_der]);
        Self::IssuerAndSerialNumber {
            issuer_dn_der: cert.issuer_dn_der.clone(),
            serial_bytes: canonical_serial_bytes(&cert.serial_bytes),
            raw_der,
        }
    }

    pub fn from_ski(ski: Vec<u8>) -> Self {
        let raw_der = encode_tlv(0x80, &ski);
        Self::SubjectKeyIdentifier { ski, raw_der }
    }

    pub fn from_tlv(tlv: Tlv<'_>) -> Result<Self, AppError> {
        if tlv.tag == TAG_SEQUENCE {
            let parts = parse_all_tlvs(tlv.value)?;
            if parts.len() != 2 || parts[1].tag != TAG_INTEGER {
                return Err(AppError::client("Invalid IssuerAndSerialNumber"));
            }
            let issuer_dn_der = parts[0].to_der_bytes()?;
            let serial_bytes = canonical_serial_bytes(parts[1].value);
            return Ok(Self::IssuerAndSerialNumber {
                issuer_dn_der,
                serial_bytes,
                raw_der: tlv.to_der_bytes()?,
            });
        }
        if tlv.is_context_specific() && tlv.tag_number() == 0 {
            let ski = if tlv.is_constructed() {
                let (inner, _) = read_tlv(tlv.value)?;
                decode_octet_string_tlv(inner)?
            } else {
                tlv.value.to_vec()
            };
            return Ok(Self::SubjectKeyIdentifier {
                ski,
                raw_der: tlv.to_der_bytes()?,
            });
        }
        Err(AppError::client(format!(
            "Invalid SignerIdentifier tag 0x{:02X}",
            tlv.tag
        )))
    }

    pub fn signer_version(&self) -> u32 {
        match self {
            Self::IssuerAndSerialNumber { .. } => 1,
            Self::SubjectKeyIdentifier { .. } => 3,
        }
    }

    pub fn matches_cert(&self, cert: &ParsedCert) -> bool {
        match self {
            Self::IssuerAndSerialNumber {
                issuer_dn_der,
                serial_bytes,
                ..
            } => {
                cert.issuer_dn_der == *issuer_dn_der
                    && canonical_serial_bytes(&cert.serial_bytes) == *serial_bytes
            }
            Self::SubjectKeyIdentifier { ski, .. } => {
                cert.subject_key_id.as_deref() == Some(ski.as_slice())
            }
        }
    }

    pub fn to_der(&self) -> Vec<u8> {
        match self {
            Self::IssuerAndSerialNumber { raw_der, .. }
            | Self::SubjectKeyIdentifier { raw_der, .. } => raw_der.clone(),
        }
    }
}

/// CMS `Attribute ::= SEQUENCE { attrType OBJECT IDENTIFIER, attrValues SET OF AttributeValue }`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CmsAttribute {
    pub attr_type: String,
    pub attr_type_der: Vec<u8>,
    pub values_der: Vec<Vec<u8>>,
    pub raw_der: Option<Vec<u8>>,
}

impl CmsAttribute {
    pub fn new_single(oid: &str, value_der: Vec<u8>) -> Result<Self, AppError> {
        let attr_type_der = encode_oid(oid)?;
        let set_der = encode_tlv(TAG_SET, &value_der);
        let raw_der = encode_sequence_parts(&[attr_type_der.clone(), set_der]);
        Ok(Self {
            attr_type: oid.to_string(),
            attr_type_der,
            values_der: vec![value_der],
            raw_der: Some(raw_der),
        })
    }

    pub fn new_multi(oid: &str, values_der: Vec<Vec<u8>>) -> Result<Self, AppError> {
        let attr_type_der = encode_oid(oid)?;
        let set_der = encode_der_set_sorted(values_der.clone());
        let raw_der = encode_sequence_parts(&[attr_type_der.clone(), set_der]);
        Ok(Self {
            attr_type: oid.to_string(),
            attr_type_der,
            values_der,
            raw_der: Some(raw_der),
        })
    }

    pub fn from_tlv(tlv: Tlv<'_>) -> Result<Self, AppError> {
        if tlv.tag != TAG_SEQUENCE {
            return Err(AppError::client("CMS Attribute must be a SEQUENCE"));
        }
        let parts = parse_all_tlvs(tlv.value)?;
        if parts.len() != 2 || parts[1].tag != TAG_SET {
            return Err(AppError::client("CMS Attribute must contain (OID, SET)"));
        }
        let attr_type = decode_oid_tlv(parts[0])?;
        let attr_type_der = parts[0].to_der_bytes()?;
        let mut values_der = Vec::new();
        for v in parse_all_tlvs(parts[1].value)? {
            values_der.push(v.to_der_bytes()?);
        }
        Ok(Self {
            attr_type,
            attr_type_der,
            values_der,
            raw_der: Some(tlv.to_der_bytes()?),
        })
    }

    pub fn to_der(&self) -> Result<Vec<u8>, AppError> {
        if let Some(raw) = &self.raw_der {
            return Ok(raw.clone());
        }
        let oid_der = if self.attr_type_der.is_empty() {
            encode_oid(&self.attr_type)?
        } else {
            self.attr_type_der.clone()
        };
        let set_der = encode_der_set_sorted(self.values_der.clone());
        Ok(encode_sequence_parts(&[oid_der, set_der]))
    }

    pub fn first_value_der(&self) -> Option<&[u8]> {
        self.values_der.first().map(Vec::as_slice)
    }
}

/// Parsed ESS `ESSCertIDv2` from `id-aa-signingCertificateV2`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EssCertIdV2 {
    pub hash_alg_oid: String,
    pub cert_hash: Vec<u8>,
    pub issuer_serial_der: Option<Vec<u8>>,
}

/// Builds the mandatory CAdES-B / PAdES-B `id-aa-signingCertificateV2` signed attribute
/// with SHA-256 hash of `cert_der` (omitting default SHA-256 `AlgorithmIdentifier` per RFC 5035 / Kalkan).
pub fn build_signing_certificate_v2_attr(cert_der: &[u8]) -> Result<CmsAttribute, AppError> {
    use sha2::Digest as _;
    let cert_hash = sha2::Sha256::digest(cert_der);
    let ess_cert_id_v2 = encode_sequence_parts(&[encode_octet_string(&cert_hash)]);
    let certs_seq = encode_sequence_parts(&[ess_cert_id_v2]);
    let signing_cert_v2 = encode_sequence_parts(&[certs_seq]);
    CmsAttribute::new_single(OID_SIGNING_CERTIFICATE_V2, signing_cert_v2)
}

/// Extracts the first `ESSCertIDv2` from `id-aa-signingCertificateV2` if the attribute is present.
pub fn extract_signing_certificate_v2(signer: &CmsSigner) -> Result<Option<EssCertIdV2>, AppError> {
    let Some(attr) = signer.signed_attr(OID_SIGNING_CERTIFICATE_V2) else {
        return Ok(None);
    };
    let val = attr
        .first_value_der()
        .ok_or_else(|| AppError::client("Empty SigningCertificateV2 attribute"))?;
    let (sc_seq, _) = read_tlv(val)?;
    if sc_seq.tag != TAG_SEQUENCE {
        return Err(AppError::client("SigningCertificateV2 must be a SEQUENCE"));
    }
    let sc_parts = parse_all_tlvs(sc_seq.value)?;
    if sc_parts.is_empty() || sc_parts[0].tag != TAG_SEQUENCE {
        return Err(AppError::client(
            "SigningCertificateV2.certs must be a SEQUENCE",
        ));
    }
    let certs = parse_all_tlvs(sc_parts[0].value)?;
    if certs.is_empty() || certs[0].tag != TAG_SEQUENCE {
        return Err(AppError::client("SigningCertificateV2.certs is empty"));
    }
    let ess_parts = parse_all_tlvs(certs[0].value)?;
    if ess_parts.is_empty() || ess_parts.len() > 3 {
        return Err(AppError::client("Invalid ESSCertIDv2 element count"));
    }

    let mut idx = 0usize;
    let hash_alg_oid = if ess_parts[0].tag == TAG_OCTET_STRING {
        OID_DIGEST_SHA256.to_string()
    } else {
        let alg = AlgorithmIdentifier::from_tlv(ess_parts[0])?;
        idx += 1;
        alg.oid
    };

    if idx >= ess_parts.len() {
        return Err(AppError::client("ESSCertIDv2 missing certHash"));
    }
    let cert_hash = decode_octet_string_tlv(ess_parts[idx])?;
    idx += 1;

    let issuer_serial_der = if idx < ess_parts.len() {
        Some(ess_parts[idx].to_der_bytes()?)
    } else {
        None
    };

    Ok(Some(EssCertIdV2 {
        hash_alg_oid,
        cert_hash,
        issuer_serial_der,
    }))
}

/// Matches `KalkanUtil.signingCertificateV2HashMatches`: returns `true` if `id-aa-signingCertificateV2`
/// is absent OR its `certHash` matches `digest(cert_der)`. Returns `false` on malformed attribute or mismatch.
pub fn signing_certificate_v2_hash_matches<F>(
    signer: &CmsSigner,
    cert_der: &[u8],
    mut digest_fn: F,
) -> bool
where
    F: FnMut(&str, &[u8]) -> Result<Vec<u8>, AppError>,
{
    match extract_signing_certificate_v2(signer) {
        Ok(None) => true,
        Ok(Some(ess)) => match digest_fn(&ess.hash_alg_oid, cert_der) {
            Ok(actual) => actual == ess.cert_hash,
            Err(_) => false,
        },
        Err(_) => false,
    }
}

/// Parsed ETSI EN 319 122-1 `ATSHashIndex-v3` (`0.4.0.19122.1.5`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AtsHashIndexV3 {
    pub hash_ind_algorithm: AlgorithmIdentifier,
    pub certificates_hash_index: Vec<Vec<u8>>,
    pub crls_hash_index: Vec<Vec<u8>>,
    pub unsigned_attrs_hash_index: Vec<Vec<u8>>,
    pub sequence_der: Vec<u8>,
}

impl AtsHashIndexV3 {
    pub fn from_der(der: &[u8]) -> Result<Self, AppError> {
        let (seq, _) = read_tlv(der)?;
        if seq.tag != TAG_SEQUENCE {
            return Err(AppError::client("ATSHashIndex-v3 must be a SEQUENCE"));
        }
        let parts = parse_all_tlvs(seq.value)?;
        let mut idx = 0usize;
        let hash_ind_algorithm = if parts.len() == 4 {
            let alg = AlgorithmIdentifier::from_tlv(parts[0])?;
            idx = 1;
            alg
        } else if parts.len() == 3 {
            // Default SHA-256 per ETSI EN 319 122-1 if omitted
            AlgorithmIdentifier::with_null(OID_DIGEST_SHA256)
        } else {
            return Err(AppError::client("Invalid ATSHashIndex-v3 element count"));
        };

        let parse_hash_seq = |tlv: Tlv<'_>| -> Result<Vec<Vec<u8>>, AppError> {
            if tlv.tag != TAG_SEQUENCE {
                return Err(AppError::client(
                    "ATSHashIndex-v3 hash list must be SEQUENCE",
                ));
            }
            let mut list = Vec::new();
            for item in parse_all_tlvs(tlv.value)? {
                list.push(decode_octet_string_tlv(item)?);
            }
            Ok(list)
        };

        let certificates_hash_index = parse_hash_seq(parts[idx])?;
        let crls_hash_index = parse_hash_seq(parts[idx + 1])?;
        let unsigned_attrs_hash_index = parse_hash_seq(parts[idx + 2])?;

        Ok(Self {
            hash_ind_algorithm,
            certificates_hash_index,
            crls_hash_index,
            unsigned_attrs_hash_index,
            sequence_der: seq.to_der_bytes()?,
        })
    }
}

/// CMS `SignerInfo`.
#[derive(Debug, Clone)]
pub struct CmsSigner {
    pub version: u32,
    pub sid: SignerIdentifier,
    pub digest_algorithm: AlgorithmIdentifier,
    pub signed_attrs: Option<Vec<CmsAttribute>>,
    /// Exact inner bytes of `[0] IMPLICIT SignedAttributes` so re-encoding as `0x31` (`SET OF`)
    /// preserves exact attribute ordering from the wire.
    pub signed_attrs_raw_inner: Option<Vec<u8>>,
    pub signature_algorithm: AlgorithmIdentifier,
    pub signature: Vec<u8>,
    pub unsigned_attrs: Option<Vec<CmsAttribute>>,
    /// Raw DER encodings of `SignerInfo` elements preceding `[1] unsignedAttrs`, when parsed from DER.
    raw_pre_unsigned_elements: Option<Vec<Vec<u8>>>,
}

/// Output of [`CmsSigner::build_signed_attributes`].
#[derive(Debug, Clone)]
pub struct BuiltSignedAttributes {
    pub attrs: Vec<CmsAttribute>,
    pub raw_inner: Vec<u8>,
    pub set_0x31_der: Vec<u8>,
}

impl CmsSigner {
    /// Constructs standard CMS / CAdES-B signed attributes (`contentType`, optional `signingTime`,
    /// `messageDigest`, and optional `id-aa-signingCertificateV2`).
    pub fn build_signed_attributes(
        content_type_oid: &str,
        message_digest: &[u8],
        signing_time: Option<DateTime<Utc>>,
        signer_cert_der_for_cades: Option<&[u8]>,
    ) -> Result<BuiltSignedAttributes, AppError> {
        let mut attrs = Vec::with_capacity(4);
        attrs.push(CmsAttribute::new_single(
            OID_CONTENT_TYPE,
            encode_oid(content_type_oid)?,
        )?);
        if let Some(dt) = signing_time {
            attrs.push(CmsAttribute::new_single(
                OID_SIGNING_TIME,
                encode_cms_time(dt),
            )?);
        }
        attrs.push(CmsAttribute::new_single(
            OID_MESSAGE_DIGEST,
            encode_octet_string(message_digest),
        )?);
        if let Some(cert_der) = signer_cert_der_for_cades {
            attrs.push(build_signing_certificate_v2_attr(cert_der)?);
        }

        let mut encoded_attrs: Vec<Vec<u8>> = Vec::with_capacity(attrs.len());
        for a in &attrs {
            encoded_attrs.push(a.to_der()?);
        }
        // X.690 §11.6 DER SET OF sorting (matches Kalkan `DERSet`)
        encoded_attrs.sort();

        // Keep `attrs` in the same sorted order
        let mut sorted_attrs = Vec::with_capacity(encoded_attrs.len());
        for enc in &encoded_attrs {
            let (tlv, _) = read_tlv(enc)?;
            sorted_attrs.push(CmsAttribute::from_tlv(tlv)?);
        }

        let mut inner = Vec::new();
        for enc in &encoded_attrs {
            inner.extend_from_slice(enc);
        }
        let set_0x31 = encode_tlv(TAG_SET, &inner);
        Ok(BuiltSignedAttributes {
            attrs: sorted_attrs,
            raw_inner: inner,
            set_0x31_der: set_0x31,
        })
    }

    pub fn new(
        sid: SignerIdentifier,
        digest_algorithm: AlgorithmIdentifier,
        signed_attrs: Option<(Vec<CmsAttribute>, Vec<u8>)>,
        signature_algorithm: AlgorithmIdentifier,
        signature: Vec<u8>,
        unsigned_attrs: Option<Vec<CmsAttribute>>,
    ) -> Self {
        let version = sid.signer_version();
        let (sa_vec, sa_inner) = match signed_attrs {
            Some((v, inner)) => (Some(v), Some(inner)),
            None => (None, None),
        };
        Self {
            version,
            sid,
            digest_algorithm,
            signed_attrs: sa_vec,
            signed_attrs_raw_inner: sa_inner,
            signature_algorithm,
            signature,
            unsigned_attrs,
            raw_pre_unsigned_elements: None,
        }
    }

    pub fn from_tlv(tlv: Tlv<'_>) -> Result<Self, AppError> {
        if tlv.tag != TAG_SEQUENCE {
            return Err(AppError::client("SignerInfo must be a SEQUENCE"));
        }
        let parts = parse_all_tlvs(tlv.value)?;
        if parts.len() < 5 {
            return Err(AppError::client("SignerInfo has fewer than 5 elements"));
        }

        let mut pre_unsigned = Vec::new();
        let mut idx = 0usize;

        let version = decode_u32(parts[idx])?;
        pre_unsigned.push(parts[idx].to_der_bytes()?);
        idx += 1;

        let sid = SignerIdentifier::from_tlv(parts[idx])?;
        pre_unsigned.push(parts[idx].to_der_bytes()?);
        idx += 1;

        let digest_algorithm = AlgorithmIdentifier::from_tlv(parts[idx])?;
        pre_unsigned.push(parts[idx].to_der_bytes()?);
        idx += 1;

        let (signed_attrs, signed_attrs_raw_inner) = if idx < parts.len()
            && parts[idx].is_context_specific()
            && parts[idx].tag_number() == 0
        {
            let sa_tlv = parts[idx];
            let sa_der = sa_tlv.to_der_bytes()?;
            pre_unsigned.push(sa_der.clone());
            let (norm_tlv, _) = read_tlv(&sa_der)?;
            let mut attrs = Vec::new();
            for a_tlv in parse_all_tlvs(norm_tlv.value)? {
                attrs.push(CmsAttribute::from_tlv(a_tlv)?);
            }
            idx += 1;
            (Some(attrs), Some(norm_tlv.value.to_vec()))
        } else {
            (None, None)
        };

        if parts.len() < idx + 2 {
            return Err(AppError::client(
                "SignerInfo missing signatureAlgorithm or signature",
            ));
        }

        let signature_algorithm = AlgorithmIdentifier::from_tlv(parts[idx])?;
        pre_unsigned.push(parts[idx].to_der_bytes()?);
        idx += 1;

        let signature = decode_octet_string_tlv(parts[idx])?;
        pre_unsigned.push(parts[idx].to_der_bytes()?);
        idx += 1;

        let unsigned_attrs = if idx < parts.len() {
            let ua_tlv = parts[idx];
            if !ua_tlv.is_context_specific() || ua_tlv.tag_number() != 1 {
                return Err(AppError::client(
                    "SignerInfo trailing element must be [1] IMPLICIT UnsignedAttributes",
                ));
            }
            let mut attrs = Vec::new();
            for a_tlv in parse_all_tlvs(ua_tlv.value)? {
                attrs.push(CmsAttribute::from_tlv(a_tlv)?);
            }
            Some(attrs)
        } else {
            None
        };

        Ok(Self {
            version,
            sid,
            digest_algorithm,
            signed_attrs,
            signed_attrs_raw_inner,
            signature_algorithm,
            signature,
            unsigned_attrs,
            raw_pre_unsigned_elements: Some(pre_unsigned),
        })
    }

    /// Re-encodes `[0] IMPLICIT SignedAttributes` (`0xA0`) as `SET OF Attribute` (`0x31`)
    /// per RFC 5652 §5.4 for cryptographic signature verification.
    pub fn encoded_signed_attrs_set(&self) -> Result<Option<Vec<u8>>, AppError> {
        if let Some(inner) = &self.signed_attrs_raw_inner {
            return Ok(Some(encode_tlv(TAG_SET, inner)));
        }
        let Some(attrs) = &self.signed_attrs else {
            return Ok(None);
        };
        let mut items = Vec::with_capacity(attrs.len());
        for a in attrs {
            items.push(a.to_der()?);
        }
        Ok(Some(encode_der_set_sorted(items)))
    }

    /// Returns the DER encodings of all `SignerInfo` fields except `[1] unsignedAttrs`,
    /// used in `CadesSignatureWrapper.archiveTimestampInput`.
    pub fn pre_unsigned_elements_der(&self) -> Result<Vec<Vec<u8>>, AppError> {
        if let Some(raw) = &self.raw_pre_unsigned_elements {
            return Ok(raw.clone());
        }
        let mut elems = Vec::with_capacity(6);
        elems.push(encode_integer_u32(self.version));
        elems.push(self.sid.to_der());
        elems.push(self.digest_algorithm.to_der()?);
        if let Some(inner) = &self.signed_attrs_raw_inner {
            elems.push(encode_tlv(0xA0, inner));
        } else if let Some(attrs) = &self.signed_attrs {
            let mut items = Vec::with_capacity(attrs.len());
            for a in attrs {
                items.push(a.to_der()?);
            }
            elems.push(encode_implicit_set_sorted(0, items));
        }
        elems.push(self.signature_algorithm.to_der()?);
        elems.push(encode_octet_string(&self.signature));
        Ok(elems)
    }

    pub fn to_der(&self) -> Result<Vec<u8>, AppError> {
        let mut elems = self.pre_unsigned_elements_der()?;
        if let Some(unsigned) = &self.unsigned_attrs
            && !unsigned.is_empty()
        {
            let mut items = Vec::with_capacity(unsigned.len());
            for a in unsigned {
                items.push(a.to_der()?);
            }
            elems.push(encode_implicit_set_sorted(1, items));
        }
        Ok(encode_sequence_parts(&elems))
    }

    pub fn signed_attr(&self, oid: &str) -> Option<&CmsAttribute> {
        self.signed_attrs
            .as_ref()?
            .iter()
            .find(|a| a.attr_type == oid)
    }

    pub fn unsigned_attr(&self, oid: &str) -> Option<&CmsAttribute> {
        self.unsigned_attrs
            .as_ref()?
            .iter()
            .find(|a| a.attr_type == oid)
    }

    pub fn content_type_attr(&self) -> Result<Option<String>, AppError> {
        let Some(attr) = self.signed_attr(OID_CONTENT_TYPE) else {
            return Ok(None);
        };
        let val = attr
            .first_value_der()
            .ok_or_else(|| AppError::client("Empty contentType signed attribute"))?;
        let (tlv, _) = read_tlv(val)?;
        Ok(Some(decode_oid_tlv(tlv)?))
    }

    pub fn message_digest_attr(&self) -> Result<Option<Vec<u8>>, AppError> {
        let Some(attr) = self.signed_attr(OID_MESSAGE_DIGEST) else {
            return Ok(None);
        };
        let val = attr
            .first_value_der()
            .ok_or_else(|| AppError::client("Empty messageDigest signed attribute"))?;
        let (tlv, _) = read_tlv(val)?;
        Ok(Some(decode_octet_string_tlv(tlv)?))
    }

    pub fn signing_time(&self) -> Result<Option<DateTime<Utc>>, AppError> {
        let Some(attr) = self.signed_attr(OID_SIGNING_TIME) else {
            return Ok(None);
        };
        let val = attr
            .first_value_der()
            .ok_or_else(|| AppError::client("Empty signingTime signed attribute"))?;
        let (tlv, _) = read_tlv(val)?;
        Ok(Some(decode_time_tlv(tlv)?))
    }

    pub fn signature_timestamp_der(&self) -> Option<&[u8]> {
        self.unsigned_attr(OID_SIGNATURE_TIME_STAMP_TOKEN)?
            .first_value_der()
    }

    pub fn has_signature_timestamp(&self) -> bool {
        self.signature_timestamp_der().is_some()
    }

    pub fn archive_timestamp_v3_ders(&self) -> Vec<&[u8]> {
        let Some(unsigned) = &self.unsigned_attrs else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for attr in unsigned {
            if attr.attr_type == OID_ETS_ARCHIVE_TIMESTAMP_V3 {
                for v in &attr.values_der {
                    out.push(v.as_slice());
                }
            }
        }
        out
    }

    pub fn has_archive_timestamp_v3(&self) -> bool {
        !self.archive_timestamp_v3_ders().is_empty()
    }

    /// Replaces any existing unsigned attribute of the same OID, or adds it (matching `CadesSignatureWrapper.mergeUnsignedAttribute`).
    pub fn set_or_replace_unsigned_attr(&mut self, attr: CmsAttribute) {
        let list = self.unsigned_attrs.get_or_insert_with(Vec::new);
        if let Some(existing) = list.iter_mut().find(|a| a.attr_type == attr.attr_type) {
            *existing = attr;
        } else {
            list.push(attr);
        }
    }

    /// Appends a separate `Attribute` entry to `unsignedAttrs` (matching `CadesSignatureWrapper.addSeparateUnsignedAttribute`).
    pub fn append_unsigned_attr(&mut self, attr: CmsAttribute) {
        self.unsigned_attrs.get_or_insert_with(Vec::new).push(attr);
    }

    /// Returns unsigned attributes sorted in canonical DER `SET OF` order (as written into `[1] IMPLICIT`).
    pub fn sorted_unsigned_attrs(&self) -> Result<Vec<CmsAttribute>, AppError> {
        let Some(unsigned) = &self.unsigned_attrs else {
            return Ok(Vec::new());
        };
        let mut pairs: Vec<(Vec<u8>, CmsAttribute)> = Vec::with_capacity(unsigned.len());
        for a in unsigned {
            pairs.push((a.to_der()?, a.clone()));
        }
        pairs.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(pairs.into_iter().map(|(_, a)| a).collect())
    }
}

/// Full PKCS#7 / CMS `SignedData` wrapped in `ContentInfo` (`id-signedData = 1.2.840.113549.1.7.2`).
#[derive(Debug, Clone)]
pub struct CmsSignedData {
    pub version: u32,
    pub digest_algorithms: Vec<AlgorithmIdentifier>,
    pub encap_content_info: EncapsulatedContentInfo,
    pub certificates: Vec<CertificateChoice>,
    pub crls: Vec<RevocationInfoChoice>,
    pub signer_infos: Vec<CmsSigner>,
}

impl CmsSignedData {
    /// Parses a DER/BER-encoded CMS `ContentInfo` (`id-signedData`).
    /// Trailing `0x00` padding bytes (such as in PDF `/Contents`) are permitted; non-zero trailing garbage is rejected.
    pub fn from_der(bytes: &[u8]) -> Result<Self, AppError> {
        let ci_tlv = read_top_tlv_allow_zero_padding(bytes)?;
        if ci_tlv.tag != TAG_SEQUENCE {
            return Err(AppError::client("CMS ContentInfo must be a SEQUENCE"));
        }
        let ci_parts = parse_all_tlvs(ci_tlv.value)?;
        if ci_parts.len() != 2 {
            return Err(AppError::client("CMS ContentInfo must have 2 elements"));
        }
        let content_type = decode_oid_tlv(ci_parts[0])?;
        if content_type != OID_ID_SIGNED_DATA {
            return Err(AppError::client(format!(
                "Expected CMS id-signedData ({OID_ID_SIGNED_DATA}), found {content_type}"
            )));
        }
        let exp0 = ci_parts[1];
        if !exp0.is_context_specific() || exp0.tag_number() != 0 {
            return Err(AppError::client(
                "CMS ContentInfo content must be [0] EXPLICIT",
            ));
        }
        let (sd_tlv, _) = read_tlv(exp0.value)?;
        Self::from_signed_data_tlv(sd_tlv)
    }

    pub fn from_signed_data_tlv(sd_tlv: Tlv<'_>) -> Result<Self, AppError> {
        if sd_tlv.tag != TAG_SEQUENCE {
            return Err(AppError::client("CMS SignedData must be a SEQUENCE"));
        }
        let parts = parse_all_tlvs(sd_tlv.value)?;
        if parts.len() < 4 {
            return Err(AppError::client("CMS SignedData has fewer than 4 elements"));
        }

        let version = decode_u32(parts[0])?;

        if parts[1].tag != TAG_SET {
            return Err(AppError::client(
                "SignedData.digestAlgorithms must be a SET",
            ));
        }
        let mut digest_algorithms = Vec::new();
        for alg_tlv in parse_all_tlvs(parts[1].value)? {
            digest_algorithms.push(AlgorithmIdentifier::from_tlv(alg_tlv)?);
        }

        let encap_content_info = EncapsulatedContentInfo::from_tlv(parts[2])?;

        let mut certificates = Vec::new();
        let mut crls = Vec::new();
        let mut signer_infos_tlv: Option<Tlv<'_>> = None;

        for elem in &parts[3..] {
            if elem.is_context_specific() {
                match elem.tag_number() {
                    0 => {
                        for c_tlv in parse_all_tlvs(elem.value)? {
                            certificates.push(CertificateChoice::from_tlv(c_tlv)?);
                        }
                    }
                    1 => {
                        for r_tlv in parse_all_tlvs(elem.value)? {
                            crls.push(RevocationInfoChoice::from_tlv(r_tlv)?);
                        }
                    }
                    other => {
                        return Err(AppError::client(format!(
                            "Unknown tagged field [{other}] in CMS SignedData"
                        )));
                    }
                }
            } else if elem.tag == TAG_SET {
                signer_infos_tlv = Some(*elem);
            } else {
                return Err(AppError::client(format!(
                    "Unexpected tag 0x{:02X} in CMS SignedData",
                    elem.tag
                )));
            }
        }

        let si_set = signer_infos_tlv
            .ok_or_else(|| AppError::client("CMS SignedData missing signerInfos SET"))?;
        let mut signer_infos = Vec::new();
        for s_tlv in parse_all_tlvs(si_set.value)? {
            signer_infos.push(CmsSigner::from_tlv(s_tlv)?);
        }

        Ok(Self {
            version,
            digest_algorithms,
            encap_content_info,
            certificates,
            crls,
            signer_infos,
        })
    }

    /// Computes RFC 5652 §5.1 / Kalkan `SignedData.calculateVersion`.
    pub fn calculate_version(&self) -> u32 {
        let mut other_cert = false;
        let mut v2_attr_cert = false;
        let mut v1_attr_cert = false;
        for c in &self.certificates {
            if let CertificateChoice::Tagged { tag_no, .. } = c {
                match tag_no {
                    1 => v1_attr_cert = true,
                    2 => v2_attr_cert = true,
                    3 => other_cert = true,
                    _ => {}
                }
            }
        }
        if other_cert {
            return 5;
        }
        if self.crls.iter().any(RevocationInfoChoice::is_tagged) {
            return 5;
        }
        if v2_attr_cert {
            return 4;
        }
        if v1_attr_cert
            || self.encap_content_info.e_content_type != OID_ID_DATA
            || self.signer_infos.iter().any(|s| s.version == 3)
        {
            return 3;
        }
        1
    }

    pub fn recalculate_version(&mut self) {
        self.version = self.calculate_version();
    }

    /// Ensures every signer's `digest_algorithm` is present in `self.digest_algorithms`.
    pub fn sync_digest_algorithms(&mut self) {
        for signer in &self.signer_infos {
            if !self
                .digest_algorithms
                .iter()
                .any(|d| d.oid == signer.digest_algorithm.oid)
            {
                self.digest_algorithms.push(signer.digest_algorithm.clone());
            }
        }
    }

    /// Encodes the full `ContentInfo(id-signedData, SignedData)` in canonical definite-length DER.
    pub fn to_der(&self) -> Result<Vec<u8>, AppError> {
        let version_der = encode_integer_u32(self.calculate_version());

        let mut dig_algs = Vec::with_capacity(self.digest_algorithms.len());
        for d in &self.digest_algorithms {
            dig_algs.push(d.to_der()?);
        }
        let digest_algs_der = encode_der_set_sorted(dig_algs);
        let encap_der = self.encap_content_info.to_der()?;

        let mut sd_parts = Vec::with_capacity(6);
        sd_parts.push(version_der);
        sd_parts.push(digest_algs_der);
        sd_parts.push(encap_der);

        if !self.certificates.is_empty() {
            let cert_ders: Vec<Vec<u8>> = self
                .certificates
                .iter()
                .map(|c| c.as_der().to_vec())
                .collect();
            sd_parts.push(encode_implicit_constructed(0, &cert_ders));
        }

        if !self.crls.is_empty() {
            let crl_ders: Vec<Vec<u8>> = self.crls.iter().map(|r| r.as_der().to_vec()).collect();
            sd_parts.push(encode_implicit_constructed(1, &crl_ders));
        }

        let mut si_ders = Vec::with_capacity(self.signer_infos.len());
        for s in &self.signer_infos {
            si_ders.push(s.to_der()?);
        }
        sd_parts.push(encode_der_set_sorted(si_ders));

        let signed_data_der = encode_sequence_parts(&sd_parts);
        let content_type_der = encode_oid(OID_ID_SIGNED_DATA)?;
        let exp0 = encode_explicit_tagged(0, &signed_data_der);
        Ok(encode_sequence_parts(&[content_type_der, exp0]))
    }

    pub fn x509_certificates_der(&self) -> impl Iterator<Item = &[u8]> {
        self.certificates.iter().filter_map(|c| match c {
            CertificateChoice::X509(der) => Some(der.as_slice()),
            CertificateChoice::Tagged { .. } => None,
        })
    }

    pub fn embedded_crls_der(&self) -> Vec<Vec<u8>> {
        self.crls
            .iter()
            .filter_map(|r| match r {
                RevocationInfoChoice::Crl(der) => Some(der.clone()),
                _ => None,
            })
            .collect()
    }

    pub fn embedded_ocsps_der(&self) -> Vec<Vec<u8>> {
        self.crls
            .iter()
            .filter_map(|r| match r {
                RevocationInfoChoice::OcspResponse {
                    ocsp_response_der, ..
                } => Some(ocsp_response_der.clone()),
                _ => None,
            })
            .collect()
    }

    pub fn revocation_info_count(&self) -> usize {
        self.crls.len()
    }

    /// Adds an X.509 certificate DER to `self.certificates` if not already present (byte-distinct).
    pub fn add_certificate_distinct(&mut self, cert_der: Vec<u8>) {
        if !self
            .certificates
            .iter()
            .any(|c| c.as_der() == cert_der.as_slice())
        {
            self.certificates.push(CertificateChoice::X509(cert_der));
        }
    }

    /// CAdES-LT: replaces `SignedData.certificates` (when `cert_ders` is non-empty) and embeds
    /// `crls_der` (`CertificateList`) and `ocsps_der` (`[1] OtherRevocationInfoFormat` with full `OCSPResponse`)
    /// into `SignedData.crls` (sorted in `DERSet` order), matching `CadesSignatureWrapper.embedValidationData`.
    pub fn embed_validation_data(
        &mut self,
        cert_ders: &[Vec<u8>],
        crls_der: &[Vec<u8>],
        ocsps_der: &[Vec<u8>],
    ) -> Result<(), AppError> {
        if !cert_ders.is_empty() {
            let mut distinct_certs = Vec::with_capacity(cert_ders.len());
            for c in cert_ders {
                if !distinct_certs
                    .iter()
                    .any(|existing: &CertificateChoice| existing.as_der() == c.as_slice())
                {
                    distinct_certs.push(CertificateChoice::X509(c.clone()));
                }
            }
            self.certificates = distinct_certs;
        }

        if crls_der.is_empty() && ocsps_der.is_empty() {
            self.recalculate_version();
            return Ok(());
        }

        let mut choices = self.crls.clone();
        for crl in crls_der {
            let (tlv, _) = read_tlv(crl)?;
            let norm = tlv.to_der_bytes()?;
            if !choices.iter().any(|c| c.as_der() == norm.as_slice()) {
                choices.push(RevocationInfoChoice::Crl(norm));
            }
        }
        for ocsp in ocsps_der {
            let choice = RevocationInfoChoice::from_ocsp_der(ocsp)?;
            if !choices.iter().any(|c| c.as_der() == choice.as_der()) {
                choices.push(choice);
            }
        }

        // Match `new DERSet(revocationInfos)` X.690 sorting in `CadesSignatureWrapper`
        choices.sort_by(|a, b| a.as_der().cmp(b.as_der()));
        self.crls = choices;
        self.recalculate_version();
        Ok(())
    }

    /// Builds ETSI EN 319 122-1 §5.5.2 `id-aa-ATSHashIndex-v3` (`0.4.0.19122.1.5`) for `signer_index`,
    /// matching `CadesSignatureWrapper.buildAtsHashIndex` 1-to-1.
    pub fn build_ats_hash_index_v3<F>(
        &self,
        signer_index: usize,
        digest_oid: &str,
        mut digest_fn: F,
    ) -> Result<(CmsAttribute, AtsHashIndexV3), AppError>
    where
        F: FnMut(&str, &[u8]) -> Result<Vec<u8>, AppError>,
    {
        let signer = self
            .signer_infos
            .get(signer_index)
            .ok_or_else(|| AppError::server("Signer index out of range for ATSHashIndex-v3"))?;

        let alg_der = encode_algorithm_identifier(digest_oid, true)?;

        let mut cert_hashes = Vec::with_capacity(self.certificates.len());
        let mut cert_hash_tlvs = Vec::with_capacity(self.certificates.len());
        for cert_choice in &self.certificates {
            let h = digest_fn(digest_oid, cert_choice.as_der())?;
            cert_hash_tlvs.push(encode_octet_string(&h));
            cert_hashes.push(h);
        }

        let mut crl_hashes = Vec::with_capacity(self.crls.len());
        let mut crl_hash_tlvs = Vec::with_capacity(self.crls.len());
        for crl_choice in &self.crls {
            let h = digest_fn(digest_oid, crl_choice.as_der())?;
            crl_hash_tlvs.push(encode_octet_string(&h));
            crl_hashes.push(h);
        }

        let mut uns_hashes = Vec::new();
        let mut uns_hash_tlvs = Vec::new();
        for attr in signer.sorted_unsigned_attrs()? {
            let type_der = if attr.attr_type_der.is_empty() {
                encode_oid(&attr.attr_type)?
            } else {
                attr.attr_type_der.clone()
            };
            for val_der in &attr.values_der {
                let mut concat = Vec::with_capacity(type_der.len() + val_der.len());
                concat.extend_from_slice(&type_der);
                concat.extend_from_slice(val_der);
                let h = digest_fn(digest_oid, &concat)?;
                uns_hash_tlvs.push(encode_octet_string(&h));
                uns_hashes.push(h);
            }
        }

        let index_seq_der = encode_sequence_parts(&[
            alg_der,
            encode_sequence_parts(&cert_hash_tlvs),
            encode_sequence_parts(&crl_hash_tlvs),
            encode_sequence_parts(&uns_hash_tlvs),
        ]);

        let parsed = AtsHashIndexV3 {
            hash_ind_algorithm: AlgorithmIdentifier::with_null(digest_oid),
            certificates_hash_index: cert_hashes,
            crls_hash_index: crl_hashes,
            unsigned_attrs_hash_index: uns_hashes,
            sequence_der: index_seq_der.clone(),
        };
        let attr = CmsAttribute::new_single(OID_ATS_HASH_INDEX_V3, index_seq_der)?;
        Ok((attr, parsed))
    }

    /// Computes ETSI EN 319 122-1 §5.5.3 `archive-time-stamp-v3` message-imprint input bytes
    /// matching `CadesSignatureWrapper.archiveTimestampInput` 1-to-1:
    /// `DER(eContentType) || digest(content_or_empty) || SignerInfo_fields_without_unsignedAttrs || DER(ATSHashIndexv3)`.
    /// Note: for detached CMS (`e_content.is_none()`), hashes empty bytes `b""` just like NCALayer & `CadesSignatureWrapper`!
    pub fn archive_timestamp_input<F>(
        &self,
        signer_index: usize,
        digest_oid: &str,
        ats_hash_index_seq_der: &[u8],
        mut digest_fn: F,
    ) -> Result<Vec<u8>, AppError>
    where
        F: FnMut(&str, &[u8]) -> Result<Vec<u8>, AppError>,
    {
        let signer = self
            .signer_infos
            .get(signer_index)
            .ok_or_else(|| AppError::server("Signer index out of range for archive timestamp"))?;

        let mut out = Vec::new();
        let e_ct_der = if self.encap_content_info.e_content_type_der.is_empty() {
            encode_oid(&self.encap_content_info.e_content_type)?
        } else {
            self.encap_content_info.e_content_type_der.clone()
        };
        out.extend_from_slice(&e_ct_der);

        let content_bytes: &[u8] = self.encap_content_info.e_content.as_deref().unwrap_or(b"");
        let content_digest = digest_fn(digest_oid, content_bytes)?;
        out.extend_from_slice(&content_digest);

        for elem in signer.pre_unsigned_elements_der()? {
            out.extend_from_slice(&elem);
        }

        out.extend_from_slice(ats_hash_index_seq_der);
        Ok(out)
    }

    /// CAdES-LTA: builds `ATSHashIndex-v3`, computes `archiveTimestampInput`, invokes `timestamper(imprint_input, digest_oid)`
    /// to obtain a DER `TimeStampToken`, embeds `ATSHashIndex-v3` into the TSA signer's unsigned attributes,
    /// and appends `id-aa-ets-archiveTimestampV3` (`0.4.0.1733.2.4`) to every signer in `self.signer_infos`.
    pub fn add_archive_timestamps<D, T>(
        &mut self,
        digest_oid: &str,
        mut digest_fn: D,
        mut timestamper: T,
    ) -> Result<(), AppError>
    where
        D: FnMut(&str, &[u8]) -> Result<Vec<u8>, AppError>,
        T: FnMut(&[u8], &str) -> Result<Vec<u8>, AppError>,
    {
        let signer_count = self.signer_infos.len();
        for idx in 0..signer_count {
            let (hash_index_attr, hash_index) =
                self.build_ats_hash_index_v3(idx, digest_oid, &mut digest_fn)?;
            let imprint_input = self.archive_timestamp_input(
                idx,
                digest_oid,
                &hash_index.sequence_der,
                &mut digest_fn,
            )?;
            let tst_der = timestamper(&imprint_input, digest_oid)?;
            let tst_with_index_der = embed_hash_index_in_tst(&tst_der, hash_index_attr)?;
            let archive_attr =
                CmsAttribute::new_single(OID_ETS_ARCHIVE_TIMESTAMP_V3, tst_with_index_der)?;
            self.signer_infos[idx].append_unsigned_attr(archive_attr);
        }
        self.recalculate_version();
        Ok(())
    }
}

/// Embeds `id-aa-ATSHashIndex-v3` into the first TSA `SignerInfo`'s unsigned attributes inside a DER `TimeStampToken`,
/// matching `CadesSignatureWrapper.embedHashIndex`.
pub fn embed_hash_index_in_tst(
    tst_token_der: &[u8],
    hash_index_attr: CmsAttribute,
) -> Result<Vec<u8>, AppError> {
    let mut tst_cms = CmsSignedData::from_der(tst_token_der)
        .map_err(|e| AppError::server(format!("Invalid TimeStampToken CMS: {e}")))?;
    let ts_signer = tst_cms
        .signer_infos
        .first_mut()
        .ok_or_else(|| AppError::server("TimeStampToken contains no SignerInfo"))?;
    ts_signer.set_or_replace_unsigned_attr(hash_index_attr);
    tst_cms.to_der()
}

/// Extracts `ATSHashIndex-v3` from a DER `TimeStampToken` (inside `id-aa-ets-archiveTimestampV3`).
pub fn extract_ats_hash_index_v3_from_tst(
    tst_token_der: &[u8],
) -> Result<Option<AtsHashIndexV3>, AppError> {
    let tst_cms = CmsSignedData::from_der(tst_token_der)?;
    let Some(ts_signer) = tst_cms.signer_infos.first() else {
        return Ok(None);
    };
    let Some(attr) = ts_signer.unsigned_attr(OID_ATS_HASH_INDEX_V3) else {
        return Ok(None);
    };
    let Some(val_der) = attr.first_value_der() else {
        return Ok(None);
    };
    Ok(Some(AtsHashIndexV3::from_der(val_der)?))
}
