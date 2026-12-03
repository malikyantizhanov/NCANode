//! Pure-Rust X.509 DER & PEM certificate parser matching `CertificateWrapper.java`
//! and Java `X500Principal` / `LdapName` distinguished name formatting.

use base64::Engine as _;
use ncanode_types::{AppError, CertificateKeyUsage, CertificateKeyUser, CertificateSubject};
use num_bigint::BigUint;

use crate::ParsedCert;
use crate::asn1::{self, Asn1Elem, strip_leading_zeros};
use crate::oid::sig_alg_name_from_oid;

const EXT_SUBJECT_KEY_ID: &str = "2.5.29.14";
const EXT_KEY_USAGE: &str = "2.5.29.15";
const EXT_CRL_DIST_POINTS: &str = "2.5.29.31";
const EXT_AUTHORITY_KEY_ID: &str = "2.5.29.35";
const EXT_EXTENDED_KEY_USAGE: &str = "2.5.29.37";

/// Parses a Base64-encoded X.509 certificate (either Base64 of DER or Base64 of PEM,
/// matching `CertificateWrapper.fromBase64`).
pub fn parse_x509_base64(encoded_cert: &str) -> Result<ParsedCert, AppError> {
    let cleaned: String = encoded_cert
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    if cleaned.is_empty() {
        return Err(AppError::client("Empty Base64 certificate"));
    }
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(&cleaned)
        .map_err(|_| AppError::client("Invalid Base64 certificate"))?;
    parse_x509_pem_or_der(&decoded)
}

/// Parses an X.509 certificate from either PEM (`-----BEGIN CERTIFICATE-----`) or DER bytes.
pub fn parse_x509_pem_or_der(bytes: &[u8]) -> Result<ParsedCert, AppError> {
    if bytes.is_empty() {
        return Err(AppError::client("Empty certificate input"));
    }
    if let Ok(text) = std::str::from_utf8(bytes) {
        let trimmed = text.trim();
        if let Some(pem_der) = extract_pem_cert_bytes(trimmed)? {
            return parse_x509_der(&pem_der);
        }
    }
    parse_x509_der(bytes)
}

fn extract_pem_cert_bytes(text: &str) -> Result<Option<Vec<u8>>, AppError> {
    let Some(begin_pos) = text.find("-----BEGIN") else {
        return Ok(None);
    };
    let after_begin = &text[begin_pos + 10..];
    let Some(header_end) = after_begin.find("-----") else {
        return Err(AppError::client("Malformed PEM BEGIN header"));
    };
    let body_start = &after_begin[header_end + 5..];
    let Some(end_pos) = body_start.find("-----END") else {
        return Err(AppError::client("Missing PEM END footer"));
    };
    let b64: String = body_start[..end_pos]
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    if b64.is_empty() {
        return Err(AppError::client("Empty PEM certificate body"));
    }
    let der = base64::engine::general_purpose::STANDARD
        .decode(&b64)
        .map_err(|_| AppError::client("Invalid Base64 inside PEM certificate"))?;
    Ok(Some(der))
}

/// Parses an X.509 DER `Certificate` into `ParsedCert`.
pub fn parse_x509_der(der: &[u8]) -> Result<ParsedCert, AppError> {
    let cert_elem = asn1::parse_single(der)
        .map_err(|e| AppError::client(format!("Invalid X.509 DER certificate: {e}")))?;
    if cert_elem.tag != 0x30 {
        return Err(AppError::client(
            "X.509 certificate must be an ASN.1 SEQUENCE",
        ));
    }
    let cert_parts = cert_elem
        .children()
        .map_err(|e| AppError::client(format!("Invalid X.509 Certificate sequence: {e}")))?;
    if cert_parts.len() != 3 {
        return Err(AppError::client(
            "X.509 Certificate must contain 3 elements",
        ));
    }

    let tbs_elem = &cert_parts[0];
    if tbs_elem.tag != 0x30 {
        return Err(AppError::client("Invalid TBSCertificate tag"));
    }
    let tbs_der = tbs_elem.full.to_vec();
    let tbs_items = tbs_elem
        .children()
        .map_err(|e| AppError::client(format!("Invalid TBSCertificate sequence: {e}")))?;

    let mut idx = 0usize;
    if idx < tbs_items.len() && tbs_items[idx].tag == 0xa0 {
        // [0] EXPLICIT Version
        idx += 1;
    }
    if tbs_items.len() < idx + 6 {
        return Err(AppError::client("Truncated TBSCertificate"));
    }

    // 1. serialNumber
    let serial_raw = tbs_items[idx]
        .as_integer_bytes()
        .map_err(|e| AppError::client(format!("Invalid X.509 serialNumber: {e}")))?;
    let is_neg = (serial_raw[0] & 0x80) != 0;
    let serial_stripped = strip_leading_zeros(serial_raw);
    let serial_bytes = serial_stripped.to_vec();
    let serial_hex = if is_neg {
        // Fallback for non-compliant negative serial numbers matching BigInteger.toString(16)
        let n = num_bigint::BigInt::from_signed_bytes_be(serial_raw);
        n.to_str_radix(16)
    } else {
        BigUint::from_bytes_be(serial_stripped).to_str_radix(16)
    };
    idx += 1;

    // 2. tbs signature AlgorithmIdentifier (skip; outer signatureAlgorithm is authoritative for getSigAlgOID)
    if tbs_items[idx].tag != 0x30 {
        return Err(AppError::client(
            "Invalid TBSCertificate signature AlgorithmIdentifier",
        ));
    }
    idx += 1;

    // 3. issuer Name
    let issuer_elem = &tbs_items[idx];
    if issuer_elem.tag != 0x30 {
        return Err(AppError::client("Invalid X.509 issuer Name"));
    }
    let issuer_dn_der = issuer_elem.full.to_vec();
    let issuer = parse_x500_name(issuer_elem)?;
    idx += 1;

    // 4. validity
    let validity_items = tbs_items[idx]
        .children()
        .map_err(|e| AppError::client(format!("Invalid X.509 Validity: {e}")))?;
    if validity_items.len() != 2 {
        return Err(AppError::client(
            "X.509 Validity must have notBefore and notAfter",
        ));
    }
    let not_before = validity_items[0]
        .as_time()
        .map_err(|e| AppError::client(format!("Invalid X.509 notBefore: {e}")))?;
    let not_after = validity_items[1]
        .as_time()
        .map_err(|e| AppError::client(format!("Invalid X.509 notAfter: {e}")))?;
    idx += 1;

    // 5. subject Name
    let subject_elem = &tbs_items[idx];
    if subject_elem.tag != 0x30 {
        return Err(AppError::client("Invalid X.509 subject Name"));
    }
    let subject_dn_der = subject_elem.full.to_vec();
    let subject = parse_x500_name(subject_elem)?;
    idx += 1;

    // 6. subjectPublicKeyInfo
    let spki_elem = &tbs_items[idx];
    if spki_elem.tag != 0x30 {
        return Err(AppError::client("Invalid X.509 SubjectPublicKeyInfo"));
    }
    let spki_der = spki_elem.full.to_vec();
    idx += 1;

    // 7. optional extensions [3] EXPLICIT
    let mut key_usage = CertificateKeyUsage::UNKNOWN;
    let mut key_users = Vec::new();
    let mut crl_urls = Vec::new();
    let mut subject_key_id = None;
    let mut authority_key_id = None;

    for extra in &tbs_items[idx..] {
        if extra.tag == 0xa3 {
            let ext_wrapper = extra
                .children()
                .map_err(|e| AppError::client(format!("Invalid X.509 [3] extensions: {e}")))?;
            if let Some(exts_seq) = ext_wrapper.first()
                && exts_seq.tag == 0x30
            {
                let exts = exts_seq
                    .children()
                    .map_err(|e| AppError::client(format!("Invalid Extensions sequence: {e}")))?;
                for ext in exts {
                    parse_single_extension(
                        &ext,
                        &mut key_usage,
                        &mut key_users,
                        &mut crl_urls,
                        &mut subject_key_id,
                        &mut authority_key_id,
                    );
                }
            }
        }
    }

    // Outer signatureAlgorithm
    let sig_alg_items = cert_parts[1]
        .children()
        .map_err(|e| AppError::client(format!("Invalid X.509 signatureAlgorithm: {e}")))?;
    if sig_alg_items.is_empty() {
        return Err(AppError::client("Empty X.509 signatureAlgorithm"));
    }
    let sign_alg_oid = sig_alg_items[0]
        .as_oid()
        .map_err(|e| AppError::client(format!("Invalid X.509 signature OID: {e}")))?;
    let sign_alg_name = sig_alg_name_from_oid(&sign_alg_oid);

    // Outer signatureValue BIT STRING
    let (_, sig_bytes) = cert_parts[2]
        .as_bit_string()
        .map_err(|e| AppError::client(format!("Invalid X.509 signatureValue: {e}")))?;

    Ok(ParsedCert {
        der: cert_elem.full.to_vec(),
        tbs_der,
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
        signature_bytes: sig_bytes.to_vec(),
        crl_urls,
        subject_key_id,
        authority_key_id,
    })
}

fn parse_single_extension(
    ext: &Asn1Elem<'_>,
    key_usage: &mut CertificateKeyUsage,
    key_users: &mut Vec<CertificateKeyUser>,
    crl_urls: &mut Vec<String>,
    subject_key_id: &mut Option<Vec<u8>>,
    authority_key_id: &mut Option<Vec<u8>>,
) {
    let Ok(items) = ext.children() else {
        return;
    };
    if items.len() < 2 {
        return;
    }
    let Ok(oid) = items[0].as_oid() else {
        return;
    };
    let val_elem = &items[items.len() - 1];
    let Ok(ext_octets) = val_elem.as_octet_bytes() else {
        return;
    };

    match oid.as_str() {
        EXT_KEY_USAGE => {
            if let Ok(bs_elem) = asn1::parse_single(&ext_octets)
                && let Ok((unused, bytes)) = bs_elem.as_bit_string()
            {
                let total_bits = bytes.len() * 8 - (unused as usize);
                let get_bit = |b: usize| -> bool {
                    if b >= total_bits {
                        return false;
                    }
                    (bytes[b / 8] & (0x80 >> (b % 8))) != 0
                };
                let b0 = get_bit(0);
                let b1 = get_bit(1);
                let b2 = get_bit(2);
                *key_usage = if b0 && b1 {
                    CertificateKeyUsage::SIGN
                } else if b0 && b2 {
                    CertificateKeyUsage::AUTH
                } else {
                    CertificateKeyUsage::UNKNOWN
                };
            }
        }
        EXT_EXTENDED_KEY_USAGE => {
            if let Ok(seq) = asn1::parse_single(&ext_octets)
                && let Ok(oids_list) = seq.children()
            {
                for oid_elem in oids_list {
                    if let Ok(eku_oid) = oid_elem.as_oid()
                        && let Some(ku) = CertificateKeyUser::from_oid(&eku_oid)
                        && !key_users.contains(&ku)
                    {
                        key_users.push(ku);
                    }
                }
            }
        }
        EXT_CRL_DIST_POINTS => {
            if let Ok(seq) = asn1::parse_single(&ext_octets)
                && let Ok(dps) = seq.children()
            {
                for dp in dps {
                    let Ok(dp_fields) = dp.children() else {
                        continue;
                    };
                    for field in dp_fields {
                        // distributionPoint [0] EXPLICIT DistributionPointName
                        if field.tag == 0xa0
                            && let Ok(dpn_list) = field.children()
                        {
                            for dpn in dpn_list {
                                // fullName [0] IMPLICIT GeneralNames
                                if dpn.tag == 0xa0
                                    && let Ok(gen_names) = dpn.children()
                                {
                                    for gn in gen_names {
                                        // uniformResourceIdentifier [6] IMPLICIT IA5String
                                        if gn.tag == 0x86
                                            && let Ok(uri) = std::str::from_utf8(gn.value)
                                        {
                                            let trimmed = uri.trim();
                                            if (trimmed.starts_with("http://")
                                                || trimmed.starts_with("https://"))
                                                && trimmed.len() > 8
                                            {
                                                crl_urls.push(trimmed.to_string());
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        EXT_SUBJECT_KEY_ID => {
            if let Ok(oct) = asn1::parse_single(&ext_octets)
                && let Ok(id_bytes) = oct.as_octet_bytes()
            {
                *subject_key_id = Some(id_bytes);
            }
        }
        EXT_AUTHORITY_KEY_ID => {
            if let Ok(seq) = asn1::parse_single(&ext_octets)
                && let Ok(fields) = seq.children()
            {
                for field in fields {
                    // keyIdentifier [0] IMPLICIT KeyIdentifier
                    if field.tag == 0x80 {
                        *authority_key_id = Some(field.value.to_vec());
                        break;
                    }
                }
            }
        }
        _ => {}
    }
}

/// Maps an attribute OID to Java `X500Principal.toString()` (`sun.security.x509.AVAKeyword`) keyword.
fn x500_oid_keyword(oid: &str) -> Option<&'static str> {
    match oid {
        "2.5.4.3" => Some("CN"),
        "2.5.4.4" => Some("SURNAME"),
        "2.5.4.5" => Some("SERIALNUMBER"),
        "2.5.4.6" => Some("C"),
        "2.5.4.7" => Some("L"),
        "2.5.4.8" => Some("ST"),
        "2.5.4.9" => Some("STREET"),
        "2.5.4.10" => Some("O"),
        "2.5.4.11" => Some("OU"),
        "2.5.4.12" => Some("T"),
        "2.5.4.42" => Some("GIVENNAME"),
        "2.5.4.43" => Some("INITIALS"),
        "2.5.4.44" => Some("GENERATION"),
        "2.5.4.46" => Some("DNQ"),
        "1.2.840.113549.1.9.1" => Some("EMAILADDRESS"),
        "0.9.2342.19200300.100.1.1" => Some("UID"),
        "0.9.2342.19200300.100.1.25" => Some("DC"),
        "1.3.6.1.4.1.42.2.11.2.1" => Some("IP"),
        _ => None,
    }
}

/// Quotes an attribute value according to JDK `sun.security.x509.AVA.toKeywordValueString` (RFC 1779).
fn format_ava_value(val: &str) -> String {
    if val.is_empty() {
        return String::new();
    }
    let needs_quote = val.starts_with(' ')
        || val.starts_with('\n')
        || val.starts_with('\t')
        || val.starts_with('#')
        || val.ends_with(' ')
        || val.ends_with('\n')
        || val.ends_with('\t')
        || val.contains("  ")
        || val
            .chars()
            .any(|c| matches!(c, ',' | '+' | '=' | '"' | '\\' | '<' | '>' | ';'));

    if !needs_quote {
        return val.to_string();
    }
    let mut out = String::with_capacity(val.len() + 4);
    out.push('"');
    for ch in val.chars() {
        if ch == '"' || ch == '\\' {
            out.push('\\');
        }
        out.push(ch);
    }
    out.push('"');
    out
}

/// Formats an X.509 `Name` DER into a string matching Java `X500Principal.toString()`,
/// and populates `CertificateSubject` matching `CertificateWrapper.createCertificateSubjectFromDn`.
pub fn parse_x500_name_der(name_der: &[u8]) -> Result<CertificateSubject, AppError> {
    let elem = asn1::parse_single(name_der)
        .map_err(|e| AppError::client(format!("Invalid X.500 Name DER: {e}")))?;
    parse_x500_name(&elem)
}

fn parse_x500_name(name_elem: &Asn1Elem<'_>) -> Result<CertificateSubject, AppError> {
    let rdns = name_elem
        .children()
        .map_err(|e| AppError::client(format!("Invalid X.500 Name sequence: {e}")))?;

    // Each RDN is a SET OF AttributeTypeAndValue (SEQUENCE { type OID, value ANY }).
    let mut rdn_strings = Vec::with_capacity(rdns.len());
    // Ordered list of (keyword, unescaped_value) in ASN.1 RDN order (same order as LdapName.getRdns()).
    let mut ordered_avas: Vec<(String, String)> = Vec::with_capacity(rdns.len());

    for rdn in &rdns {
        let avas = rdn
            .children()
            .map_err(|e| AppError::client(format!("Invalid X.500 RDN set: {e}")))?;
        let mut ava_parts = Vec::with_capacity(avas.len());
        for ava in avas {
            let kv = ava
                .children()
                .map_err(|e| AppError::client(format!("Invalid X.500 AVA sequence: {e}")))?;
            if kv.len() != 2 {
                return Err(AppError::client("X.500 AVA must have type and value"));
            }
            let oid = kv[0]
                .as_oid()
                .map_err(|e| AppError::client(format!("Invalid X.500 AVA OID: {e}")))?;
            let keyword = match x500_oid_keyword(&oid) {
                Some(kw) => kw.to_string(),
                None => format!("OID.{oid}"),
            };
            let (raw_val, formatted_val) = match kv[1].as_string() {
                Ok(s) => {
                    let fv = format_ava_value(&s);
                    (s, fv)
                }
                Err(_) => {
                    let hex_der = format!("#{}", hex::encode(kv[1].full));
                    (hex_der.clone(), hex_der)
                }
            };
            ava_parts.push(format!("{keyword}={formatted_val}"));
            ordered_avas.push((keyword, raw_val));
        }
        rdn_strings.push(ava_parts.join(" + "));
    }

    // X500Principal.toString() outputs RDNs in reverse order joined by ", "
    rdn_strings.reverse();
    let dn = rdn_strings.join(", ");

    Ok(build_subject_from_avas(&ordered_avas, dn))
}

fn build_subject_from_avas(avas: &[(String, String)], dn: String) -> CertificateSubject {
    let mut subj = CertificateSubject::default();
    for (kw, val) in avas {
        if kw.eq_ignore_ascii_case("CN") {
            subj.common_name = Some(val.clone());
        } else if kw.eq_ignore_ascii_case("SURNAME") {
            subj.sur_name = Some(val.clone());
        } else if kw.eq_ignore_ascii_case("SERIALNUMBER") {
            if let Some(bin) = val.strip_prefix("BIN") {
                subj.bin = Some(bin.to_string());
            } else {
                let iin = val.strip_prefix("IIN").unwrap_or(val);
                subj.iin = Some(iin.to_string());
            }
        } else if kw.eq_ignore_ascii_case("C") {
            subj.country = Some(val.clone());
        } else if kw.eq_ignore_ascii_case("L") {
            subj.locality = Some(val.clone());
        } else if kw.eq_ignore_ascii_case("S") {
            subj.state = Some(val.clone());
        } else if kw.eq_ignore_ascii_case("E") || kw.eq_ignore_ascii_case("EMAILADDRESS") {
            subj.email = Some(val.clone());
        } else if kw.eq_ignore_ascii_case("O") {
            subj.organization = Some(val.clone());
        } else if kw.eq_ignore_ascii_case("OU") {
            let bin = val.strip_prefix("BIN").unwrap_or(val);
            subj.bin = Some(bin.to_string());
        } else if kw.eq_ignore_ascii_case("G") {
            subj.last_name = Some(val.clone());
        }
    }
    subj.dn = Some(dn);
    subj
}

/// Parses an RFC 1779 / RFC 2253 distinguished name string into `CertificateSubject`
/// matching `CertificateWrapper.createCertificateSubjectFromDn(String dn)`.
pub fn parse_certificate_subject_from_dn(dn: &str) -> Option<CertificateSubject> {
    let mut rdns = split_dn_components(dn, ',')?;
    // LdapName.getRdns() iterates from right-most RDN to left-most RDN.
    rdns.reverse();
    let mut avas = Vec::with_capacity(rdns.len());
    for rdn in rdns {
        for part in split_dn_components(&rdn, '+')? {
            let (raw_k, raw_v) = part.split_once('=')?;
            let k = raw_k.trim().to_string();
            if k.is_empty() {
                return None;
            }
            let v = unescape_dn_value(raw_v.trim())?;
            avas.push((k, v));
        }
    }
    Some(build_subject_from_avas(&avas, dn.to_string()))
}

fn split_dn_components(s: &str, sep: char) -> Option<Vec<String>> {
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut escaped = false;
    for ch in s.chars() {
        if escaped {
            cur.push(ch);
            escaped = false;
            continue;
        }
        if ch == '\\' {
            cur.push(ch);
            escaped = true;
            continue;
        }
        if ch == '"' {
            in_quotes = !in_quotes;
            cur.push(ch);
            continue;
        }
        if ch == sep && !in_quotes {
            parts.push(cur.trim().to_string());
            cur.clear();
        } else {
            cur.push(ch);
        }
    }
    if in_quotes || escaped {
        return None;
    }
    if !cur.trim().is_empty() {
        parts.push(cur.trim().to_string());
    }
    Some(parts)
}

fn unescape_dn_value(v: &str) -> Option<String> {
    let inner = if v.starts_with('"') && v.ends_with('"') && v.len() >= 2 {
        &v[1..v.len() - 1]
    } else {
        v
    };
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            let next = chars.next()?;
            out.push(next);
        } else {
            out.push(ch);
        }
    }
    Some(out)
}
