//! X.509 certificate, RFC 3161 TSTInfo, embedded CRL/OCSP, and fallback digest/signature helpers.

use chrono::{DateTime, Utc};
use ncanode_kalkan::ParsedCert;
use ncanode_pki::{ParsedTspToken, RevocationOutcome};
use ncanode_types::{
    AppError, CertificateKeyUsage, CertificateKeyUser, CertificateSubject, TspInfo,
};

use crate::asn1::{
    TAG_BIT_STRING, TAG_BOOLEAN, TAG_ENUMERATED, TAG_INTEGER, TAG_SEQUENCE, TAG_SET, Tlv,
    canonical_serial_bytes, decode_asn1_string, decode_bit_string_bytes, decode_octet_string_tlv,
    decode_oid_tlv, decode_time_tlv, decode_u32, encode_enumerated, encode_explicit_tagged,
    encode_octet_string, encode_oid, encode_sequence_parts, parse_all_tlvs, read_tlv,
    read_top_tlv_allow_zero_padding, serial_bytes_to_hex,
};
use crate::cms_types::CmsSignedData;
use crate::oids::{
    OID_DIGEST_GOST3411_2015_256, OID_DIGEST_GOST3411_2015_512, OID_DIGEST_MD5, OID_DIGEST_SHA1,
    OID_DIGEST_SHA224, OID_DIGEST_SHA256, OID_DIGEST_SHA384, OID_DIGEST_SHA512,
    OID_DIGEST_STREEBOG_256_TC26, OID_DIGEST_STREEBOG_512_TC26, OID_ECDSA_WITH_SHA256,
    OID_ECDSA_WITH_SHA384, OID_ECDSA_WITH_SHA512, OID_ID_CT_TST_INFO, OID_PKIX_OCSP_BASIC,
    OID_SHA1_WITH_RSA, OID_SHA256_WITH_RSA, OID_SHA384_WITH_RSA, OID_SHA512_WITH_RSA,
    hashing_algorithm_name_by_oid,
};

fn is_pending_stub(err: &AppError) -> bool {
    err.to_string().contains("pending implementation")
}

/// Computes a digest by OID, delegating to `ncanode_kalkan::digest_by_oid` when wired and
/// falling back to pure-Rust SHA-1/SHA-2/MD5/Streebog implementations.
pub fn compute_digest_by_oid(oid: &str, data: &[u8]) -> Result<Vec<u8>, AppError> {
    match ncanode_kalkan::digest_by_oid(oid, data) {
        Ok(bytes) => return Ok(bytes),
        Err(e) if !is_pending_stub(&e) => return Err(e),
        Err(_) => {}
    }

    use sha2::Digest as _;
    match oid {
        OID_DIGEST_MD5 | "MD5" => Ok(md5::Md5::digest(data).to_vec()),
        OID_DIGEST_SHA1 | "SHA-1" | "SHA1" => Ok(sha1::Sha1::digest(data).to_vec()),
        OID_DIGEST_SHA224 | "SHA-224" | "SHA224" => Ok(sha2::Sha224::digest(data).to_vec()),
        OID_DIGEST_SHA256 | "SHA-256" | "SHA256" => Ok(sha2::Sha256::digest(data).to_vec()),
        OID_DIGEST_SHA384 | "SHA-384" | "SHA384" => Ok(sha2::Sha384::digest(data).to_vec()),
        OID_DIGEST_SHA512 | "SHA-512" | "SHA512" => Ok(sha2::Sha512::digest(data).to_vec()),
        OID_DIGEST_GOST3411_2015_256 | OID_DIGEST_STREEBOG_256_TC26 | "GOST3411-2015-256" => {
            Ok(streebog::Streebog256::digest(data).to_vec())
        }
        OID_DIGEST_GOST3411_2015_512 | OID_DIGEST_STREEBOG_512_TC26 | "GOST3411-2015-512" => {
            Ok(streebog::Streebog512::digest(data).to_vec())
        }
        other => Err(AppError::server(format!(
            "Unsupported digest algorithm OID: {other}"
        ))),
    }
}

/// Verifies an asymmetric signature over `data`, delegating to `ncanode_kalkan::verify_data`
/// when wired and falling back to pure-Rust RSA PKCS#1 v1.5 and NIST ECDSA verification.
pub fn verify_signature_default(
    spki_der: &[u8],
    sign_alg_oid: &str,
    data: &[u8],
    signature: &[u8],
) -> Result<bool, AppError> {
    match ncanode_kalkan::verify_data(spki_der, sign_alg_oid, data, signature) {
        Ok(ok) => return Ok(ok),
        Err(e) if !is_pending_stub(&e) => return Err(e),
        Err(_) => {}
    }

    match sign_alg_oid {
        OID_SHA1_WITH_RSA => verify_rsa::<sha1::Sha1>(spki_der, data, signature),
        OID_SHA256_WITH_RSA => verify_rsa::<sha2::Sha256>(spki_der, data, signature),
        OID_SHA384_WITH_RSA => verify_rsa::<sha2::Sha384>(spki_der, data, signature),
        OID_SHA512_WITH_RSA => verify_rsa::<sha2::Sha512>(spki_der, data, signature),
        OID_ECDSA_WITH_SHA256 => verify_ecdsa_p256(spki_der, data, signature),
        OID_ECDSA_WITH_SHA384 => verify_ecdsa_p384(spki_der, data, signature),
        OID_ECDSA_WITH_SHA512 => verify_ecdsa_p521(spki_der, data, signature),
        other => Err(AppError::server(format!(
            "Signature algorithm {other} requires Kalkan crypto provider"
        ))),
    }
}

fn verify_rsa<D>(spki_der: &[u8], data: &[u8], signature: &[u8]) -> Result<bool, AppError>
where
    D: sha2::Digest + der::oid::AssociatedOid,
{
    use rsa::pkcs1v15::{Signature, VerifyingKey};
    use rsa::pkcs8::DecodePublicKey as _;
    use rsa::signature::Verifier as _;

    let pub_key = rsa::RsaPublicKey::from_public_key_der(spki_der)
        .map_err(|e| AppError::client(format!("Invalid RSA SubjectPublicKeyInfo: {e}")))?;
    let verifying_key = VerifyingKey::<D>::new(pub_key);
    let Ok(sig) = Signature::try_from(signature) else {
        return Ok(false);
    };
    Ok(verifying_key.verify(data, &sig).is_ok())
}

fn verify_ecdsa_p256(spki_der: &[u8], data: &[u8], signature: &[u8]) -> Result<bool, AppError> {
    use p256::ecdsa::{Signature, VerifyingKey, signature::Verifier as _};
    use p256::pkcs8::DecodePublicKey as _;

    let vk = VerifyingKey::from_public_key_der(spki_der)
        .map_err(|e| AppError::client(format!("Invalid P-256 public key: {e}")))?;
    let sig = Signature::from_der(signature).or_else(|_| Signature::from_slice(signature));
    let Ok(sig) = sig else {
        return Ok(false);
    };
    Ok(vk.verify(data, &sig).is_ok())
}

fn verify_ecdsa_p384(spki_der: &[u8], data: &[u8], signature: &[u8]) -> Result<bool, AppError> {
    use p384::ecdsa::{Signature, VerifyingKey, signature::Verifier as _};
    use p384::pkcs8::DecodePublicKey as _;

    let vk = VerifyingKey::from_public_key_der(spki_der)
        .map_err(|e| AppError::client(format!("Invalid P-384 public key: {e}")))?;
    let sig = Signature::from_der(signature).or_else(|_| Signature::from_slice(signature));
    let Ok(sig) = sig else {
        return Ok(false);
    };
    Ok(vk.verify(data, &sig).is_ok())
}

fn verify_ecdsa_p521(spki_der: &[u8], data: &[u8], signature: &[u8]) -> Result<bool, AppError> {
    use p521::ecdsa::{Signature, VerifyingKey, signature::Verifier as _};

    let (spki_seq, _) = read_tlv(spki_der)?;
    let parts = parse_all_tlvs(spki_seq.value)?;
    if parts.len() != 2 {
        return Err(AppError::client("Invalid P-521 SubjectPublicKeyInfo"));
    }
    let sec1_bytes = decode_bit_string_bytes(parts[1])?;
    let vk = VerifyingKey::from_sec1_bytes(&sec1_bytes)
        .map_err(|e| AppError::client(format!("Invalid P-521 public key: {e}")))?;
    let sig = Signature::from_der(signature).or_else(|_| Signature::from_slice(signature));
    let Ok(sig) = sig else {
        return Ok(false);
    };
    Ok(vk.verify(data, &sig).is_ok())
}

/// Parses an X.509 DER (or PEM) certificate into `ParsedCert`, delegating to `ncanode_kalkan`
/// when available and falling back to an internal ASN.1 X.509 parser.
pub fn parse_cert_der(der: &[u8]) -> Result<ParsedCert, AppError> {
    if der.starts_with(b"-----BEGIN") {
        match ncanode_kalkan::parse_x509_pem_or_der(der) {
            Ok(cert) => return Ok(cert),
            Err(e) if !is_pending_stub(&e) => return Err(e),
            Err(_) => {}
        }
        let s = std::str::from_utf8(der)
            .map_err(|_| AppError::client("Invalid UTF-8 in PEM certificate"))?;
        let b64: String = s
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with("-----"))
            .collect();
        use base64::Engine as _;
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(b64)
            .map_err(|e| AppError::client(format!("Invalid Base64 in PEM certificate: {e}")))?;
        return parse_cert_der(&decoded);
    }

    match ncanode_kalkan::parse_x509_der(der) {
        Ok(cert) => return Ok(cert),
        Err(e) if !is_pending_stub(&e) => return Err(e),
        Err(_) => {}
    }

    let cert_tlv = read_top_tlv_allow_zero_padding(der)?;
    if cert_tlv.tag != TAG_SEQUENCE {
        return Err(AppError::client("X.509 certificate must be a SEQUENCE"));
    }
    let top = parse_all_tlvs(cert_tlv.value)?;
    if top.len() != 3 {
        return Err(AppError::client(
            "X.509 certificate SEQUENCE must have 3 elements",
        ));
    }

    let tbs_tlv = top[0];
    if tbs_tlv.tag != TAG_SEQUENCE {
        return Err(AppError::client("TBSCertificate must be a SEQUENCE"));
    }
    let sig_alg_seq = parse_all_tlvs(top[1].value)?;
    if sig_alg_seq.is_empty() {
        return Err(AppError::client("Empty X.509 signatureAlgorithm"));
    }
    let sign_alg_oid = decode_oid_tlv(sig_alg_seq[0])?;
    let sign_alg_name = sign_alg_display_name(&sign_alg_oid);
    let signature_bytes = decode_bit_string_bytes(top[2])?;

    let tbs_items = parse_all_tlvs(tbs_tlv.value)?;
    let mut idx = 0usize;
    if idx < tbs_items.len()
        && tbs_items[idx].is_context_specific()
        && tbs_items[idx].tag_number() == 0
    {
        idx += 1; // explicit [0] version
    }
    if tbs_items.len() < idx + 6 {
        return Err(AppError::client("TBSCertificate missing mandatory fields"));
    }

    let serial_tlv = tbs_items[idx];
    if serial_tlv.tag != TAG_INTEGER {
        return Err(AppError::client(
            "TBSCertificate serialNumber must be INTEGER",
        ));
    }
    let serial_bytes = canonical_serial_bytes(serial_tlv.value);
    let serial_hex = serial_bytes_to_hex(serial_tlv.value);
    idx += 1;

    idx += 1; // signature AlgorithmIdentifier inside TBSCertificate

    let issuer_tlv = tbs_items[idx];
    let issuer_dn_der = issuer_tlv.to_der_bytes()?;
    let issuer = parse_x500_name(issuer_tlv)?;
    idx += 1;

    let validity_items = parse_all_tlvs(tbs_items[idx].value)?;
    if validity_items.len() != 2 {
        return Err(AppError::client(
            "TBSCertificate Validity must have 2 elements",
        ));
    }
    let not_before = decode_time_tlv(validity_items[0])?;
    let not_after = decode_time_tlv(validity_items[1])?;
    idx += 1;

    let subject_tlv = tbs_items[idx];
    let subject_dn_der = subject_tlv.to_der_bytes()?;
    let subject = parse_x500_name(subject_tlv)?;
    idx += 1;

    let spki_der = tbs_items[idx].to_der_bytes()?;
    idx += 1;

    let mut key_usage = CertificateKeyUsage::UNKNOWN;
    let mut key_users = Vec::new();
    let mut crl_urls = Vec::new();
    let mut subject_key_id = None;
    let mut authority_key_id = None;

    for rem in &tbs_items[idx..] {
        if rem.is_context_specific() && rem.tag_number() == 3 {
            let (exts_seq, _) = read_tlv(rem.value)?;
            for ext_tlv in parse_all_tlvs(exts_seq.value)? {
                let ext_parts = parse_all_tlvs(ext_tlv.value)?;
                if ext_parts.len() < 2 {
                    continue;
                }
                let ext_oid = decode_oid_tlv(ext_parts[0])?;
                let val_tlv = if ext_parts[1].tag == TAG_BOOLEAN {
                    if ext_parts.len() < 3 {
                        continue;
                    }
                    ext_parts[2]
                } else {
                    ext_parts[1]
                };
                let ext_octets = decode_octet_string_tlv(val_tlv)?;
                match ext_oid.as_str() {
                    "2.5.29.15" => {
                        if let Ok((ku_tlv, _)) = read_tlv(&ext_octets)
                            && ku_tlv.tag == TAG_BIT_STRING
                            && ku_tlv.value.len() >= 2
                        {
                            let b0 = ku_tlv.value[1];
                            let digital_signature = (b0 & 0x80) != 0;
                            let non_repudiation = (b0 & 0x40) != 0;
                            let key_encipherment = (b0 & 0x20) != 0;
                            if digital_signature && non_repudiation {
                                key_usage = CertificateKeyUsage::SIGN;
                            } else if digital_signature || key_encipherment {
                                key_usage = CertificateKeyUsage::AUTH;
                            }
                        }
                    }
                    "2.5.29.37" => {
                        if let Ok((eku_seq, _)) = read_tlv(&ext_octets)
                            && let Ok(oids) = parse_all_tlvs(eku_seq.value)
                        {
                            for oid_tlv in oids {
                                if let Ok(oid_s) = decode_oid_tlv(oid_tlv)
                                    && let Some(ku) = CertificateKeyUser::from_oid(&oid_s)
                                    && !key_users.contains(&ku)
                                {
                                    key_users.push(ku);
                                }
                            }
                        }
                    }
                    "2.5.29.14" => {
                        if let Ok((ski_tlv, _)) = read_tlv(&ext_octets)
                            && let Ok(ski) = decode_octet_string_tlv(ski_tlv)
                        {
                            subject_key_id = Some(ski);
                        }
                    }
                    "2.5.29.35" => {
                        if let Ok((aki_seq, _)) = read_tlv(&ext_octets)
                            && let Ok(aki_fields) = parse_all_tlvs(aki_seq.value)
                        {
                            for f in aki_fields {
                                if f.is_context_specific() && f.tag_number() == 0 {
                                    authority_key_id = Some(f.value.to_vec());
                                }
                            }
                        }
                    }
                    "2.5.29.31" => {
                        extract_cdp_urls(&ext_octets, &mut crl_urls);
                    }
                    _ => {}
                }
            }
        }
    }

    Ok(ParsedCert {
        der: cert_tlv.to_der_bytes()?,
        tbs_der: tbs_tlv.to_der_bytes()?,
        serial_bytes,
        serial_hex,
        sign_alg_oid,
        sign_alg_name,
        not_before,
        not_after,
        subject_dn_der,
        issuer_dn_der,
        subject,
        issuer,
        key_usage,
        key_users,
        spki_der,
        signature_bytes,
        crl_urls,
        subject_key_id,
        authority_key_id,
    })
}

fn sign_alg_display_name(oid: &str) -> String {
    match oid {
        OID_SHA1_WITH_RSA => "SHA1withRSA".to_string(),
        OID_SHA256_WITH_RSA => "SHA256withRSA".to_string(),
        OID_SHA384_WITH_RSA => "SHA384withRSA".to_string(),
        OID_SHA512_WITH_RSA => "SHA512withRSA".to_string(),
        OID_ECDSA_WITH_SHA256 => "SHA256withECDSA".to_string(),
        OID_ECDSA_WITH_SHA384 => "SHA384withECDSA".to_string(),
        OID_ECDSA_WITH_SHA512 => "SHA512withECDSA".to_string(),
        "1.2.398.3.10.1.1.1.2" => "ECGOST34310".to_string(),
        "1.2.398.3.10.1.1.2.3.1" => "ECGOST3410-2015-256".to_string(),
        "1.2.398.3.10.1.1.2.3.2" => "ECGOST3410-2015-512".to_string(),
        other => other.to_string(),
    }
}

fn extract_cdp_urls(ext_octets: &[u8], urls: &mut Vec<String>) {
    let Ok((seq, _)) = read_tlv(ext_octets) else {
        return;
    };
    let Ok(dps) = parse_all_tlvs(seq.value) else {
        return;
    };
    for dp in dps {
        let Ok(dp_fields) = parse_all_tlvs(dp.value) else {
            continue;
        };
        for f in dp_fields {
            if f.is_context_specific() && f.tag_number() == 0 {
                let Ok(dpn_choices) = parse_all_tlvs(f.value) else {
                    continue;
                };
                for dpn in dpn_choices {
                    if dpn.is_context_specific() && dpn.tag_number() == 0 {
                        let Ok(gen_names) = parse_all_tlvs(dpn.value) else {
                            continue;
                        };
                        for gn in gen_names {
                            if gn.is_context_specific() && gn.tag_number() == 6 {
                                let url = String::from_utf8_lossy(gn.value).into_owned();
                                if !url.is_empty() {
                                    urls.push(url);
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

fn parse_x500_name(name_tlv: Tlv<'_>) -> Result<CertificateSubject, AppError> {
    let mut subj = CertificateSubject::default();
    let mut rdn_strings = Vec::new();

    for rdn_set in parse_all_tlvs(name_tlv.value)? {
        if rdn_set.tag != TAG_SET {
            continue;
        }
        for atv in parse_all_tlvs(rdn_set.value)? {
            if atv.tag != TAG_SEQUENCE {
                continue;
            }
            let parts = parse_all_tlvs(atv.value)?;
            if parts.len() != 2 {
                continue;
            }
            let oid = decode_oid_tlv(parts[0])?;
            let val = decode_asn1_string(parts[1])?;
            let attr_label = match oid.as_str() {
                "2.5.4.3" => {
                    subj.common_name = Some(val.clone());
                    "CN"
                }
                "2.5.4.4" => {
                    subj.sur_name = Some(val.clone());
                    "SURNAME"
                }
                "2.5.4.5" => {
                    if let Some(rest) = val.strip_prefix("BIN") {
                        subj.bin = Some(rest.to_string());
                    } else if let Some(rest) = val.strip_prefix("IIN") {
                        subj.iin = Some(rest.to_string());
                    } else {
                        subj.iin = Some(val.clone());
                    }
                    "SERIALNUMBER"
                }
                "2.5.4.6" => {
                    subj.country = Some(val.clone());
                    "C"
                }
                "2.5.4.7" => {
                    subj.locality = Some(val.clone());
                    "L"
                }
                "2.5.4.8" => {
                    subj.state = Some(val.clone());
                    "ST"
                }
                "2.5.4.10" => {
                    subj.organization = Some(val.clone());
                    "O"
                }
                "2.5.4.11" => {
                    let bin = val.strip_prefix("BIN").unwrap_or(&val).to_string();
                    subj.bin = Some(bin);
                    "OU"
                }
                "2.5.4.42" => {
                    subj.last_name = Some(val.clone());
                    "G"
                }
                "1.2.840.113549.1.9.1" => {
                    subj.email = Some(val.clone());
                    "EMAILADDRESS"
                }
                _ => &oid,
            };
            rdn_strings.push(format!("{attr_label}={val}"));
        }
    }

    rdn_strings.reverse();
    subj.dn = Some(rdn_strings.join(", "));
    Ok(subj)
}

/// Parses a DER RFC 3161 `TimeStampToken` (CMS `ContentInfo` wrapping `TSTInfo`),
/// delegating to `ncanode_pki::parse_tsp_token` when wired and falling back to an internal parser.
pub fn parse_tsp_token_der(der: &[u8]) -> Result<ParsedTspToken, AppError> {
    match ncanode_pki::parse_tsp_token(der) {
        Ok(tok) => return Ok(tok),
        Err(e) if !is_pending_stub(&e) => return Err(e),
        Err(_) => {}
    }

    let cms = CmsSignedData::from_der(der)?;
    if cms.encap_content_info.e_content_type != OID_ID_CT_TST_INFO {
        return Err(AppError::client(format!(
            "Invalid TimeStampToken content type: {}",
            cms.encap_content_info.e_content_type
        )));
    }
    let tst_bytes = cms
        .encap_content_info
        .e_content
        .as_deref()
        .ok_or_else(|| AppError::client("TimeStampToken has no encapsulated TSTInfo"))?;

    let (tst_seq, _) = read_tlv(tst_bytes)?;
    if tst_seq.tag != TAG_SEQUENCE {
        return Err(AppError::client("TSTInfo must be a SEQUENCE"));
    }
    let fields = parse_all_tlvs(tst_seq.value)?;
    if fields.len() < 5 {
        return Err(AppError::client("TSTInfo missing mandatory fields"));
    }

    let _version = decode_u32(fields[0])?;
    let policy = decode_oid_tlv(fields[1])?;

    let imprint_fields = parse_all_tlvs(fields[2].value)?;
    if imprint_fields.len() != 2 {
        return Err(AppError::client("MessageImprint must have 2 elements"));
    }
    let alg_fields = parse_all_tlvs(imprint_fields[0].value)?;
    if alg_fields.is_empty() {
        return Err(AppError::client("Empty MessageImprint hashAlgorithm"));
    }
    let imprint_alg_oid = decode_oid_tlv(alg_fields[0])?;
    let imprint_digest = decode_octet_string_tlv(imprint_fields[1])?;

    if fields[3].tag != TAG_INTEGER {
        return Err(AppError::client("TSTInfo serialNumber must be INTEGER"));
    }
    // Match `Hex.encode(info.getSerialNumber().toByteArray())` 1-to-1!
    let serial_number = hex::encode(fields[3].value);
    let gen_time = decode_time_tlv(fields[4])?;

    let mut tsa: Option<String> = None;
    for extra in &fields[5..] {
        if extra.is_context_specific() && extra.tag_number() == 0 {
            // [0] EXPLICIT GeneralName (usually [4] directoryName Name)
            if let Ok((gn, _)) = read_tlv(extra.value) {
                if gn.is_context_specific() && gn.tag_number() == 4 {
                    if let Ok((name_seq, _)) = read_tlv(gn.value)
                        && let Ok(subj) = parse_x500_name(name_seq)
                    {
                        tsa = subj.dn;
                    }
                } else if let Ok(s) = decode_asn1_string(gn) {
                    tsa = Some(s);
                }
            }
        }
    }

    let mut tsa_certs = Vec::new();
    for cert_der in cms.x509_certificates_der() {
        if let Ok(parsed) = parse_cert_der(cert_der) {
            tsa_certs.push(parsed);
        }
    }

    let info = TspInfo {
        serial_number,
        gen_time,
        policy,
        tsa,
        tsp_hash_algorithm: hashing_algorithm_name_by_oid(&imprint_alg_oid).map(str::to_string),
        hash: hex::encode(&imprint_digest),
    };

    Ok(ParsedTspToken {
        der: der.to_vec(),
        info,
        imprint_alg_oid,
        imprint_digest,
        tsa_certs,
    })
}

/// Ensures an OCSP response is encoded as a full `OCSPResponse` (`SEQUENCE { responseStatus, [0] ResponseBytes }`),
/// wrapping bare `BasicOCSPResponse` into `OCSPResponse{successful(0), ...}` just like `CadesSignatureWrapper.fullOcspResponse`.
pub fn ensure_full_ocsp_response(der: &[u8]) -> Result<Vec<u8>, AppError> {
    let tlv = read_top_tlv_allow_zero_padding(der)?;
    if tlv.tag != TAG_SEQUENCE {
        return Err(AppError::server("OCSP response must be an ASN.1 SEQUENCE"));
    }
    let children = parse_all_tlvs(tlv.value)?;
    if !children.is_empty() && children[0].tag == TAG_ENUMERATED {
        return tlv.to_der_bytes();
    }

    // Wrap bare BasicOCSPResponse into OCSPResponse { successful(0), [0] ResponseBytes { id-pkix-ocsp-basic, OCTET STRING } }
    let basic_der = tlv.to_der_bytes()?;
    let resp_bytes_seq = encode_sequence_parts(&[
        encode_oid(OID_PKIX_OCSP_BASIC)?,
        encode_octet_string(&basic_der),
    ]);
    Ok(encode_sequence_parts(&[
        encode_enumerated(0),
        encode_explicit_tagged(0, &resp_bytes_seq),
    ]))
}

/// Checks an embedded DER `OCSPResponse` (or `BasicOCSPResponse`) for `cert_serial_bytes` against `best_signature_time`,
/// matching `AdesVerificationService.fromEmbeddedOcsp`.
pub fn check_embedded_ocsp(
    ocsp_der: &[u8],
    cert_serial_bytes: &[u8],
    best_signature_time: DateTime<Utc>,
) -> Option<RevocationOutcome> {
    let want_serial = canonical_serial_bytes(cert_serial_bytes);
    let top = read_top_tlv_allow_zero_padding(ocsp_der).ok()?;
    if top.tag != TAG_SEQUENCE {
        return None;
    }
    let top_items = parse_all_tlvs(top.value).ok()?;
    if top_items.is_empty() {
        return None;
    }

    let basic_bytes: Vec<u8> = if top_items[0].tag == TAG_ENUMERATED {
        let status = decode_u32(top_items[0]).ok()?;
        if status != 0 || top_items.len() < 2 {
            return None;
        }
        let tagged = top_items[1];
        if !tagged.is_context_specific() || tagged.tag_number() != 0 {
            return None;
        }
        let (resp_bytes_seq, _) = read_tlv(tagged.value).ok()?;
        let rb_items = parse_all_tlvs(resp_bytes_seq.value).ok()?;
        if rb_items.len() < 2 {
            return None;
        }
        decode_octet_string_tlv(rb_items[1]).ok()?
    } else {
        top.to_der_bytes().ok()?
    };

    let (basic_seq, _) = read_tlv(&basic_bytes).ok()?;
    let basic_items = parse_all_tlvs(basic_seq.value).ok()?;
    if basic_items.is_empty() {
        return None;
    }

    // ResponseData ::= SEQUENCE { [0] version OPTIONAL, responderID CHOICE, producedAt GeneralizedTime, responses SEQUENCE OF SingleResponse, ... }
    let rd_items = parse_all_tlvs(basic_items[0].value).ok()?;
    let mut idx = 0usize;
    if idx < rd_items.len()
        && rd_items[idx].is_context_specific()
        && rd_items[idx].tag_number() == 0
    {
        // Note: responderID can be [1] byName or [2] byKey; [0] is version!
        idx += 1;
    }
    if rd_items.len() < idx + 3 {
        return None;
    }
    let responses_seq = rd_items[idx + 2];
    let single_resps = parse_all_tlvs(responses_seq.value).ok()?;

    for single in single_resps {
        let s_items = parse_all_tlvs(single.value).ok()?;
        if s_items.len() < 2 {
            continue;
        }
        // CertID ::= SEQUENCE { hashAlgorithm, issuerNameHash, issuerKeyHash, serialNumber INTEGER }
        let cert_id_items = parse_all_tlvs(s_items[0].value).ok()?;
        if cert_id_items.len() < 4 || cert_id_items[3].tag != TAG_INTEGER {
            continue;
        }
        if canonical_serial_bytes(cert_id_items[3].value) != want_serial {
            continue;
        }

        let cert_status = s_items[1];
        if cert_status.tag == 0x80 {
            // [0] IMPLICIT NULL -> good
            return Some(RevocationOutcome::Good);
        }
        if cert_status.is_context_specific() && cert_status.tag_number() == 1 {
            // [1] IMPLICIT RevokedInfo { revocationTime GeneralizedTime, revocationReason [0] EXPLICIT CRLReason OPTIONAL }
            let rev_items = parse_all_tlvs(cert_status.value).ok()?;
            if let Some(first) = rev_items.first()
                && let Ok(rev_time) = decode_time_tlv(*first)
            {
                return Some(if rev_time > best_signature_time {
                    RevocationOutcome::RevokedAfterSigning
                } else {
                    RevocationOutcome::RevokedBeforeSigning
                });
            }
            return Some(RevocationOutcome::RevokedBeforeSigning);
        }
        return Some(RevocationOutcome::Unknown);
    }

    None
}

/// Checks an embedded DER X.509 CRL (`CertificateList`) for `(signer_issuer_dn_der, cert_serial_bytes)`
/// against `best_signature_time`, matching `AdesVerificationService.checkRevocation`.
pub fn check_embedded_crl(
    crl_der: &[u8],
    signer_issuer_dn_der: &[u8],
    cert_serial_bytes: &[u8],
    best_signature_time: DateTime<Utc>,
) -> Option<RevocationOutcome> {
    let want_serial = canonical_serial_bytes(cert_serial_bytes);
    let top = read_top_tlv_allow_zero_padding(crl_der).ok()?;
    if top.tag != TAG_SEQUENCE {
        return None;
    }
    let top_items = parse_all_tlvs(top.value).ok()?;
    if top_items.is_empty() || top_items[0].tag != TAG_SEQUENCE {
        return None;
    }

    let tbs_items = parse_all_tlvs(top_items[0].value).ok()?;
    let mut idx = 0usize;
    if idx < tbs_items.len() && tbs_items[idx].tag == TAG_INTEGER {
        idx += 1; // optional version INTEGER
    }
    if tbs_items.len() < idx + 3 {
        return None;
    }
    idx += 1; // signature AlgorithmIdentifier
    let crl_issuer_der = tbs_items[idx].to_der_bytes().ok()?;
    idx += 1; // issuer Name
    idx += 1; // thisUpdate Time

    if idx < tbs_items.len() && (tbs_items[idx].tag == 0x17 || tbs_items[idx].tag == 0x18) {
        idx += 1; // optional nextUpdate Time
    }

    let mut matched_crl_issuer = crl_issuer_der == signer_issuer_dn_der;
    let mut found_outcome: Option<RevocationOutcome> = None;

    if idx < tbs_items.len() && tbs_items[idx].tag == TAG_SEQUENCE {
        let entries = parse_all_tlvs(tbs_items[idx].value).ok()?;
        let mut current_issuer = crl_issuer_der;
        for entry in entries {
            let e_items = parse_all_tlvs(entry.value).ok()?;
            if e_items.len() < 2 || e_items[0].tag != TAG_INTEGER {
                continue;
            }
            if e_items.len() >= 3 && e_items[2].tag == TAG_SEQUENCE {
                // Check indirect CRL entry extension 2.5.29.29 (certificateIssuer)
                if let Some(new_issuer) = extract_cert_issuer_ext(e_items[2]) {
                    current_issuer = new_issuer;
                    if current_issuer == signer_issuer_dn_der {
                        matched_crl_issuer = true;
                    }
                }
            }
            if current_issuer == signer_issuer_dn_der
                && canonical_serial_bytes(e_items[0].value) == want_serial
            {
                let rev_date = decode_time_tlv(e_items[1]).ok();
                found_outcome = Some(match rev_date {
                    Some(dt) if dt > best_signature_time => RevocationOutcome::RevokedAfterSigning,
                    _ => RevocationOutcome::RevokedBeforeSigning,
                });
            }
        }
    }

    if let Some(outcome) = found_outcome {
        Some(outcome)
    } else if matched_crl_issuer {
        Some(RevocationOutcome::Good)
    } else {
        None
    }
}

fn extract_cert_issuer_ext(exts_seq: Tlv<'_>) -> Option<Vec<u8>> {
    let exts = parse_all_tlvs(exts_seq.value).ok()?;
    for ext in exts {
        let parts = parse_all_tlvs(ext.value).ok()?;
        if parts.len() < 2 {
            continue;
        }
        let oid = decode_oid_tlv(parts[0]).ok()?;
        if oid != "2.5.29.29" {
            continue;
        }
        let val_tlv = if parts[1].tag == TAG_BOOLEAN {
            *parts.get(2)?
        } else {
            parts[1]
        };
        let octets = decode_octet_string_tlv(val_tlv).ok()?;
        let (gns, _) = read_tlv(&octets).ok()?;
        for gn in parse_all_tlvs(gns.value).ok()? {
            if gn.is_context_specific() && gn.tag_number() == 4 {
                let (dir_name, _) = read_tlv(gn.value).ok()?;
                return dir_name.to_der_bytes().ok();
            }
        }
    }
    None
}
