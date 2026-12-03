use chrono::{DateTime, NaiveDate, NaiveDateTime, NaiveTime, Utc};
use ncanode_kalkan::{ParsedCert, PrivateKeyMaterial};
use ncanode_pki::{ParsedTspToken, RevocationOutcome};
use ncanode_types::{
    AppError, CertificateGender, CertificateKeyUsage, CertificateKeyUser, CertificateSubject,
    TspInfo,
};
use num_bigint::BigUint;
use num_integer::Integer as _;
use num_traits::{One as _, Zero as _};
use rsa::pkcs8::{DecodePrivateKey as _, DecodePublicKey as _};
use rsa::signature::{SignatureEncoding as _, Signer as _, Verifier as _};
use sha2::Digest as _;

#[derive(Clone, Copy)]
pub(crate) struct Tlv<'a> {
    pub tag: u8,
    pub value: &'a [u8],
    pub full: &'a [u8],
}

pub(crate) fn read_tlv(input: &[u8]) -> Result<(Tlv<'_>, &[u8]), AppError> {
    if input.len() < 2 {
        return Err(AppError::client("Truncated ASN.1 DER element"));
    }
    let tag = input[0];
    let b1 = input[1];
    let (hdr_len, val_len) = if (b1 & 0x80) == 0 {
        (2usize, b1 as usize)
    } else {
        let n = (b1 & 0x7f) as usize;
        if n == 0 || n > 4 || input.len() < 2 + n {
            return Err(AppError::client("Invalid ASN.1 DER length"));
        }
        let mut len = 0usize;
        for &b in &input[2..2 + n] {
            len = (len << 8) | (b as usize);
        }
        (2 + n, len)
    };
    let end = hdr_len
        .checked_add(val_len)
        .ok_or_else(|| AppError::client("ASN.1 DER length overflow"))?;
    if input.len() < end {
        return Err(AppError::client("Truncated ASN.1 DER value"));
    }
    Ok((
        Tlv {
            tag,
            value: &input[hdr_len..end],
            full: &input[..end],
        },
        &input[end..],
    ))
}

pub(crate) fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let len = content.len();
    let mut out = Vec::with_capacity(6 + len);
    out.push(tag);
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(len as u8);
    } else if len <= 0xffff {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push((len & 0xff) as u8);
    } else if len <= 0xff_ffff {
        out.push(0x83);
        out.push((len >> 16) as u8);
        out.push(((len >> 8) & 0xff) as u8);
        out.push((len & 0xff) as u8);
    } else {
        out.push(0x84);
        out.push((len >> 24) as u8);
        out.push(((len >> 16) & 0xff) as u8);
        out.push(((len >> 8) & 0xff) as u8);
        out.push((len & 0xff) as u8);
    }
    out.extend_from_slice(content);
    out
}

pub(crate) fn encode_oid_tlv(oid: &str) -> Result<Vec<u8>, AppError> {
    let arcs: Vec<u128> = oid
        .split('.')
        .map(|s| {
            s.parse::<u128>()
                .map_err(|_| AppError::client(format!("Invalid OID string: {oid}")))
        })
        .collect::<Result<Vec<_>, _>>()?;
    if arcs.len() < 2 {
        return Err(AppError::client(format!("OID too short: {oid}")));
    }
    let first = (arcs[0] * 40 + arcs[1]) as u8;
    let mut body = vec![first];
    for &arc in &arcs[2..] {
        if arc == 0 {
            body.push(0);
            continue;
        }
        let mut stack = Vec::new();
        let mut v = arc;
        while v > 0 {
            stack.push((v & 0x7f) as u8);
            v >>= 7;
        }
        for (i, b) in stack.iter().rev().enumerate() {
            if i + 1 < stack.len() {
                body.push(b | 0x80);
            } else {
                body.push(*b);
            }
        }
    }
    Ok(der_tlv(0x06, &body))
}

pub(crate) fn decode_oid(bytes: &[u8]) -> Result<String, AppError> {
    if bytes.is_empty() {
        return Err(AppError::client("Empty OID"));
    }
    let first = bytes[0];
    let (a0, a1) = if first < 40 {
        (0u64, first as u64)
    } else if first < 80 {
        (1u64, (first - 40) as u64)
    } else {
        (2u64, (first - 80) as u64)
    };
    let mut out = format!("{a0}.{a1}");
    let mut val = 0u128;
    let mut in_arc = false;
    for &b in &bytes[1..] {
        val = (val << 7) | ((b & 0x7f) as u128);
        in_arc = true;
        if (b & 0x80) == 0 {
            out.push('.');
            out.push_str(&val.to_string());
            val = 0;
            in_arc = false;
        }
    }
    if in_arc {
        return Err(AppError::client("Malformed OID"));
    }
    Ok(out)
}

/// Trims trailing zero-padding from a PDF `/Contents` buffer by reading the outer DER TLV.
pub fn trim_der_envelope(padded: &[u8]) -> Result<&[u8], AppError> {
    let (tlv, _) = read_tlv(padded)?;
    Ok(tlv.full)
}

pub(crate) fn parse_asn1_time(tlv: Tlv<'_>) -> Result<DateTime<Utc>, AppError> {
    let s = std::str::from_utf8(tlv.value)
        .map_err(|_| AppError::client("Invalid ASN.1 time string"))?;
    let s = s.strip_suffix('Z').unwrap_or(s);
    let s = s.split('.').next().unwrap_or(s);
    match tlv.tag {
        0x17 => {
            if s.len() < 10 {
                return Err(AppError::client("Invalid UTCTime"));
            }
            let yy: i32 = s[0..2]
                .parse()
                .map_err(|_| AppError::client("Invalid UTCTime year"))?;
            let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            let month: u32 = s[2..4]
                .parse()
                .map_err(|_| AppError::client("Invalid UTCTime month"))?;
            let day: u32 = s[4..6]
                .parse()
                .map_err(|_| AppError::client("Invalid UTCTime day"))?;
            let hour: u32 = s[6..8]
                .parse()
                .map_err(|_| AppError::client("Invalid UTCTime hour"))?;
            let min: u32 = s[8..10]
                .parse()
                .map_err(|_| AppError::client("Invalid UTCTime minute"))?;
            let sec: u32 = if s.len() >= 12 {
                s[10..12]
                    .parse()
                    .map_err(|_| AppError::client("Invalid UTCTime sec"))?
            } else {
                0
            };
            let d = NaiveDate::from_ymd_opt(year, month, day)
                .ok_or_else(|| AppError::client("Invalid UTCTime date"))?;
            let t = NaiveTime::from_hms_opt(hour, min, sec)
                .ok_or_else(|| AppError::client("Invalid UTCTime hms"))?;
            Ok(NaiveDateTime::new(d, t).and_utc())
        }
        0x18 => {
            if s.len() < 12 {
                return Err(AppError::client("Invalid GeneralizedTime"));
            }
            let year: i32 = s[0..4]
                .parse()
                .map_err(|_| AppError::client("Invalid GeneralizedTime year"))?;
            let month: u32 = s[4..6]
                .parse()
                .map_err(|_| AppError::client("Invalid GeneralizedTime month"))?;
            let day: u32 = s[6..8]
                .parse()
                .map_err(|_| AppError::client("Invalid GeneralizedTime day"))?;
            let hour: u32 = s[8..10]
                .parse()
                .map_err(|_| AppError::client("Invalid GeneralizedTime hour"))?;
            let min: u32 = s[10..12]
                .parse()
                .map_err(|_| AppError::client("Invalid GeneralizedTime min"))?;
            let sec: u32 = if s.len() >= 14 {
                s[12..14]
                    .parse()
                    .map_err(|_| AppError::client("Invalid GeneralizedTime sec"))?
            } else {
                0
            };
            let d = NaiveDate::from_ymd_opt(year, month, day)
                .ok_or_else(|| AppError::client("Invalid GeneralizedTime date"))?;
            let t = NaiveTime::from_hms_opt(hour, min, sec)
                .ok_or_else(|| AppError::client("Invalid GeneralizedTime hms"))?;
            Ok(NaiveDateTime::new(d, t).and_utc())
        }
        _ => Err(AppError::client("Unexpected ASN.1 time tag")),
    }
}

fn encode_asn1_utc_or_gen_time(dt: DateTime<Utc>) -> Vec<u8> {
    let y = dt.format("%Y").to_string().parse::<i32>().unwrap_or(2026);
    if (1950..=2049).contains(&y) {
        let s = dt.format("%y%m%d%H%M%SZ").to_string();
        der_tlv(0x17, s.as_bytes())
    } else {
        let s = dt.format("%Y%m%d%H%M%SZ").to_string();
        der_tlv(0x18, s.as_bytes())
    }
}

fn decode_asn1_string(tlv: Tlv<'_>) -> String {
    if tlv.tag == 0x1e {
        let units: Vec<u16> = tlv
            .value
            .as_chunks::<2>()
            .0
            .iter()
            .copied()
            .map(u16::from_be_bytes)
            .collect();
        String::from_utf16_lossy(&units)
    } else {
        String::from_utf8_lossy(tlv.value).into_owned()
    }
}

fn format_serial_hex(serial_bytes: &[u8]) -> String {
    let trimmed = match serial_bytes.iter().position(|&b| b != 0) {
        Some(idx) => &serial_bytes[idx..],
        None => &[0u8],
    };
    let mut s = String::with_capacity(trimmed.len() * 2);
    for (i, &b) in trimmed.iter().enumerate() {
        if i == 0 {
            s.push_str(&format!("{b:x}"));
        } else {
            s.push_str(&format!("{b:02x}"));
        }
    }
    s
}

fn normalize_serial(serial_bytes: &[u8]) -> &[u8] {
    match serial_bytes.iter().position(|&b| b != 0) {
        Some(idx) => &serial_bytes[idx..],
        None => &[0u8],
    }
}

fn sign_alg_name_from_oid(oid: &str) -> String {
    match oid {
        "1.2.840.113549.1.1.5" => "SHA1withRSA".to_string(),
        "1.2.840.113549.1.1.11" => "SHA256withRSA".to_string(),
        "1.2.840.113549.1.1.12" => "SHA384withRSA".to_string(),
        "1.2.840.113549.1.1.13" => "SHA512withRSA".to_string(),
        "1.2.840.10045.4.3.2" => "SHA256withECDSA".to_string(),
        "1.2.840.10045.4.3.3" => "SHA384withECDSA".to_string(),
        "1.2.840.10045.4.3.4" => "SHA512withECDSA".to_string(),
        "1.2.398.3.10.1.1.1.2" => "ECGOST34310".to_string(),
        "1.2.398.3.10.1.1.2.3.1" => "ECGOST3410-2015-256".to_string(),
        "1.2.398.3.10.1.1.2.3.2" => "ECGOST3410-2015-512".to_string(),
        other => other.to_string(),
    }
}

/// Maps `TspInfo.tspHashAlgorithm` matching `KalkanUtil.getHashingAlgorithmByOID`.
pub fn hashing_algorithm_name_by_oid(oid: &str) -> Option<String> {
    match oid {
        "1.2.840.113549.2.5" => Some("MD5".to_string()),
        "1.3.14.3.2.26" => Some("SHA1".to_string()),
        "2.16.840.1.101.3.4.2.4" => Some("SHA224".to_string()),
        "2.16.840.1.101.3.4.2.1" => Some("SHA256".to_string()),
        "2.16.840.1.101.3.4.2.2" => Some("SHA384".to_string()),
        "2.16.840.1.101.3.4.2.3" => Some("SHA512".to_string()),
        "1.2.643.2.2.9" => Some("GOST34311".to_string()),
        "1.2.398.3.10.1.3.1" => Some("GOST34311GT".to_string()),
        _ => None,
    }
}

/// Maps signer signature OID -> CMS digest OID matching `Util.getDigestAlgorithmOidBYSignAlgorithmOid`.
pub fn digest_oid_for_sign_alg_oid(sign_oid: &str) -> &'static str {
    match sign_oid {
        "1.2.840.113549.1.1.5" => "1.3.14.3.2.26",
        "1.2.840.113549.1.1.11" | "1.2.840.10045.4.3.2" => "2.16.840.1.101.3.4.2.1",
        "1.2.840.113549.1.1.12" | "1.2.840.10045.4.3.3" => "2.16.840.1.101.3.4.2.2",
        "1.2.840.113549.1.1.13" | "1.2.840.10045.4.3.4" => "2.16.840.1.101.3.4.2.3",
        "1.2.398.3.10.1.1.2.3.1" => "1.2.398.3.10.1.3.2",
        "1.2.398.3.10.1.1.2.3.2" => "1.2.398.3.10.1.3.3",
        _ => "1.2.398.3.10.1.3.1",
    }
}

/// Maps signer cert signature OID -> TSP imprint digest OID matching `KalkanUtil.getTspHashAlgorithmByOid` / XAdES.
pub fn tsp_imprint_oid_for_signer(sign_oid: &str, tsa_policy_oid: &str) -> &'static str {
    match sign_oid {
        "1.2.840.113549.1.1.5" => "1.3.14.3.2.26",
        "1.2.840.113549.1.1.11" | "1.2.840.10045.4.3.2" => "2.16.840.1.101.3.4.2.1",
        "1.2.398.3.10.1.1.2.3.1" => "1.2.398.3.10.1.3.2",
        "1.2.398.3.10.1.1.2.3.2" => "1.2.398.3.10.1.3.3",
        _ => tsp_imprint_oid_for_policy(tsa_policy_oid),
    }
}

/// Maps TSA policy OID -> TSP imprint digest OID matching `KalkanUtil.getTspImprintDigestForPolicy`.
pub fn tsp_imprint_oid_for_policy(tsa_policy_oid: &str) -> &'static str {
    if tsa_policy_oid == "1.2.398.3.3.2.6.4" {
        "1.2.398.3.10.1.3.3"
    } else {
        "1.2.398.3.10.1.3.1"
    }
}

/// Computes cryptographic digest by OID or name, delegating to `ncanode_kalkan` first and falling
/// back to pure-Rust SHA / MD5 / KZ Streebog (reversed byte order matching Kalkan).
pub fn compute_digest_by_oid(oid_or_name: &str, data: &[u8]) -> Result<Vec<u8>, AppError> {
    match ncanode_kalkan::digest_by_oid(oid_or_name, data) {
        Ok(d) => return Ok(d),
        Err(e) if !e.to_string().contains("pending implementation") => return Err(e),
        Err(_) => {}
    }

    match oid_or_name {
        "1.2.840.113549.2.5" | "MD5" => Ok(md5::Md5::digest(data).to_vec()),
        "1.3.14.3.2.26" | "SHA-1" | "SHA1" => Ok(sha1::Sha1::digest(data).to_vec()),
        "2.16.840.1.101.3.4.2.4" | "SHA-224" | "SHA224" => Ok(sha2::Sha224::digest(data).to_vec()),
        "2.16.840.1.101.3.4.2.1" | "SHA-256" | "SHA256" => Ok(sha2::Sha256::digest(data).to_vec()),
        "2.16.840.1.101.3.4.2.2" | "SHA-384" | "SHA384" => Ok(sha2::Sha384::digest(data).to_vec()),
        "2.16.840.1.101.3.4.2.3" | "SHA-512" | "SHA512" => Ok(sha2::Sha512::digest(data).to_vec()),
        "1.2.398.3.10.1.3.2" | "GOST3411-2015-256" => {
            Ok(streebog::Streebog256::digest(data).to_vec())
        }
        "1.2.398.3.10.1.3.3" | "GOST3411-2015-512" => {
            Ok(streebog::Streebog512::digest(data).to_vec())
        }
        other => Err(AppError::server(format!(
            "Unsupported digest OID in standalone mode: {other}"
        ))),
    }
}

fn parse_name_subject(name_value: &[u8]) -> CertificateSubject {
    let mut subj = CertificateSubject::default();
    let mut rdn_parts = Vec::new();
    let mut rem = name_value;
    while let Ok((rdn_set, next_rem)) = read_tlv(rem) {
        rem = next_rem;
        if rdn_set.tag != 0x31 {
            continue;
        }
        let mut set_rem = rdn_set.value;
        while let Ok((ava, next_set)) = read_tlv(set_rem) {
            set_rem = next_set;
            if ava.tag != 0x30 {
                continue;
            }
            if let Ok((oid_tlv, val_rem)) = read_tlv(ava.value)
                && oid_tlv.tag == 0x06
                && let Ok(oid) = decode_oid(oid_tlv.value)
                && let Ok((val_tlv, _)) = read_tlv(val_rem)
            {
                let text = decode_asn1_string(val_tlv);
                let label = match oid.as_str() {
                    "2.5.4.3" => {
                        subj.common_name = Some(text.clone());
                        "CN"
                    }
                    "2.5.4.4" => {
                        subj.sur_name = Some(text.clone());
                        "SURNAME"
                    }
                    "2.5.4.5" => {
                        if let Some(rest) = text.strip_prefix("BIN") {
                            subj.bin = Some(rest.to_string());
                        } else if let Some(rest) = text.strip_prefix("IIN") {
                            subj.iin = Some(rest.to_string());
                        } else {
                            subj.iin = Some(text.clone());
                        }
                        "SERIALNUMBER"
                    }
                    "2.5.4.6" => {
                        subj.country = Some(text.clone());
                        "C"
                    }
                    "2.5.4.7" => {
                        subj.locality = Some(text.clone());
                        "L"
                    }
                    "2.5.4.8" => {
                        subj.state = Some(text.clone());
                        "ST"
                    }
                    "2.5.4.10" => {
                        subj.organization = Some(text.clone());
                        "O"
                    }
                    "2.5.4.11" => {
                        subj.bin = Some(text.strip_prefix("BIN").unwrap_or(&text).to_string());
                        "OU"
                    }
                    "2.5.4.42" => {
                        subj.last_name = Some(text.clone());
                        "G"
                    }
                    "1.2.840.113549.1.9.1" => {
                        subj.email = Some(text.clone());
                        "EMAILADDRESS"
                    }
                    "1.3.6.1.5.5.7.9.3" => {
                        let up = text.to_ascii_uppercase();
                        if up == "M" {
                            subj.gender = Some(CertificateGender::MALE);
                        } else if up == "F" {
                            subj.gender = Some(CertificateGender::FEMALE);
                        }
                        "GENDER"
                    }
                    _ => "",
                };
                if label.is_empty() {
                    rdn_parts.push(format!("{oid}={text}"));
                } else {
                    rdn_parts.push(format!("{label}={text}"));
                }
            }
        }
    }
    rdn_parts.reverse();
    subj.dn = Some(rdn_parts.join(", "));
    subj
}

#[allow(clippy::type_complexity)]
fn parse_cert_extensions(
    ext_seq_bytes: &[u8],
) -> (
    CertificateKeyUsage,
    Vec<CertificateKeyUser>,
    Vec<String>,
    Option<Vec<u8>>,
    Option<Vec<u8>>,
) {
    let mut key_usage = CertificateKeyUsage::UNKNOWN;
    let mut key_users = Vec::new();
    let mut crl_urls = Vec::new();
    let mut ski = None;
    let mut aki = None;

    let Ok((seq, _)) = read_tlv(ext_seq_bytes) else {
        return (key_usage, key_users, crl_urls, ski, aki);
    };
    if seq.tag != 0x30 {
        return (key_usage, key_users, crl_urls, ski, aki);
    }

    let mut rem = seq.value;
    while let Ok((ext, next_rem)) = read_tlv(rem) {
        rem = next_rem;
        if ext.tag != 0x30 {
            continue;
        }
        let Ok((oid_tlv, ext_rem)) = read_tlv(ext.value) else {
            continue;
        };
        if oid_tlv.tag != 0x06 {
            continue;
        }
        let Ok(oid) = decode_oid(oid_tlv.value) else {
            continue;
        };
        let Ok((mut next_tlv, after_next)) = read_tlv(ext_rem) else {
            continue;
        };
        if next_tlv.tag == 0x01 {
            let Ok((oct_tlv, _)) = read_tlv(after_next) else {
                continue;
            };
            next_tlv = oct_tlv;
        }
        if next_tlv.tag != 0x04 {
            continue;
        }
        let ext_val = next_tlv.value;
        match oid.as_str() {
            "2.5.29.15" => {
                if let Ok((bs, _)) = read_tlv(ext_val)
                    && bs.tag == 0x03
                    && bs.value.len() >= 2
                {
                    let b0 = bs.value[1];
                    let dig_sig = (b0 & 0x80) != 0;
                    let non_rep = (b0 & 0x40) != 0;
                    let key_enc = (b0 & 0x20) != 0;
                    let key_agr = (b0 & 0x08) != 0;
                    if non_rep || (dig_sig && !key_enc && !key_agr) {
                        key_usage = CertificateKeyUsage::SIGN;
                    } else if dig_sig || key_enc || key_agr {
                        key_usage = CertificateKeyUsage::AUTH;
                    }
                }
            }
            "2.5.29.37" => {
                if let Ok((eku_seq, _)) = read_tlv(ext_val)
                    && eku_seq.tag == 0x30
                {
                    let mut eku_rem = eku_seq.value;
                    while let Ok((kp, next_kp)) = read_tlv(eku_rem) {
                        eku_rem = next_kp;
                        if kp.tag == 0x06
                            && let Ok(kp_oid) = decode_oid(kp.value)
                            && let Some(ku) = CertificateKeyUser::from_oid(&kp_oid)
                            && !key_users.contains(&ku)
                        {
                            key_users.push(ku);
                        }
                    }
                }
            }
            "2.5.29.14" => {
                if let Ok((oct, _)) = read_tlv(ext_val)
                    && oct.tag == 0x04
                {
                    ski = Some(oct.value.to_vec());
                }
            }
            "2.5.29.35" => {
                if let Ok((aki_seq, _)) = read_tlv(ext_val)
                    && aki_seq.tag == 0x30
                {
                    let mut aki_rem = aki_seq.value;
                    while let Ok((elem, next_aki)) = read_tlv(aki_rem) {
                        aki_rem = next_aki;
                        if elem.tag == 0x80 {
                            aki = Some(elem.value.to_vec());
                            break;
                        }
                    }
                }
            }
            "2.5.29.31" => {
                collect_ia5_uris(ext_val, &mut crl_urls);
            }
            _ => {}
        }
    }
    (key_usage, key_users, crl_urls, ski, aki)
}

fn collect_ia5_uris(bytes: &[u8], out: &mut Vec<String>) {
    let mut rem = bytes;
    while let Ok((tlv, next)) = read_tlv(rem) {
        rem = next;
        if tlv.tag == 0x86 {
            if let Ok(s) = std::str::from_utf8(tlv.value) {
                out.push(s.to_string());
            }
        } else if (tlv.tag & 0x20) != 0 {
            collect_ia5_uris(tlv.value, out);
        }
    }
}

/// Parses DER X.509 certificate, delegating to `ncanode_kalkan::parse_x509_der` first.
pub fn parse_x509_cert_der(der_bytes: &[u8]) -> Result<ParsedCert, AppError> {
    match ncanode_kalkan::parse_x509_der(der_bytes) {
        Ok(c) => return Ok(c),
        Err(e) if !e.to_string().contains("pending implementation") => return Err(e),
        Err(_) => {}
    }

    let (cert_seq, _) = read_tlv(der_bytes)?;
    if cert_seq.tag != 0x30 {
        return Err(AppError::client("Invalid X.509 certificate SEQUENCE"));
    }
    let der = cert_seq.full.to_vec();
    let (tbs_tlv, rem1) = read_tlv(cert_seq.value)?;
    if tbs_tlv.tag != 0x30 {
        return Err(AppError::client("Invalid TBSCertificate SEQUENCE"));
    }
    let (sig_alg_tlv, rem2) = read_tlv(rem1)?;
    let (sig_oid_tlv, _) = read_tlv(sig_alg_tlv.value)?;
    let sign_alg_oid = decode_oid(sig_oid_tlv.value)?;
    let sign_alg_name = sign_alg_name_from_oid(&sign_alg_oid);
    let (sig_val_tlv, _) = read_tlv(rem2)?;
    if sig_val_tlv.tag != 0x03 || sig_val_tlv.value.is_empty() {
        return Err(AppError::client("Invalid certificate signature BIT STRING"));
    }
    let signature_bytes = sig_val_tlv.value[1..].to_vec();

    let (first_tbs, next_tbs) = read_tlv(tbs_tlv.value)?;
    let (serial_tlv, after_serial) = if first_tbs.tag == 0xa0 {
        read_tlv(next_tbs)?
    } else {
        (first_tbs, next_tbs)
    };
    let serial_bytes = serial_tlv.value.to_vec();
    let serial_hex = format_serial_hex(&serial_bytes);
    let (_inner_sig, after_inner_sig) = read_tlv(after_serial)?;
    let (issuer_tlv, after_issuer) = read_tlv(after_inner_sig)?;
    let issuer_dn_der = issuer_tlv.full.to_vec();
    let issuer = parse_name_subject(issuer_tlv.value);

    let (validity_tlv, after_validity) = read_tlv(after_issuer)?;
    let (nb_tlv, val_rem) = read_tlv(validity_tlv.value)?;
    let (na_tlv, _) = read_tlv(val_rem)?;
    let not_before = parse_asn1_time(nb_tlv)?;
    let not_after = parse_asn1_time(na_tlv)?;

    let (subject_tlv, after_subject) = read_tlv(after_validity)?;
    let subject_dn_der = subject_tlv.full.to_vec();
    let subject = parse_name_subject(subject_tlv.value);

    let (spki_tlv, mut tbs_rem) = read_tlv(after_subject)?;
    let spki_der = spki_tlv.full.to_vec();

    let mut key_usage = CertificateKeyUsage::UNKNOWN;
    let mut key_users = Vec::new();
    let mut crl_urls = Vec::new();
    let mut subject_key_id = None;
    let mut authority_key_id = None;
    while let Ok((opt_tlv, next_opt)) = read_tlv(tbs_rem) {
        tbs_rem = next_opt;
        if opt_tlv.tag == 0xa3 {
            (
                key_usage,
                key_users,
                crl_urls,
                subject_key_id,
                authority_key_id,
            ) = parse_cert_extensions(opt_tlv.value);
        }
    }

    Ok(ParsedCert {
        der,
        tbs_der: tbs_tlv.full.to_vec(),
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

#[derive(Debug, Clone)]
pub enum SignerSid {
    IssuerAndSerial {
        issuer_dn_der: Vec<u8>,
        serial_bytes: Vec<u8>,
    },
    SubjectKeyId(Vec<u8>),
}

#[derive(Debug, Clone)]
pub struct ParsedCmsSigner {
    pub sid: SignerSid,
    pub digest_alg_oid: String,
    pub signed_attrs_set_der: Option<Vec<u8>>,
    pub message_digest_attr: Option<Vec<u8>>,
    pub signing_time_attr: Option<DateTime<Utc>>,
    pub signing_cert_v2_hash: Option<(String, Vec<u8>)>,
    pub sig_alg_oid: String,
    pub signature: Vec<u8>,
    pub signature_tsp_token_der: Option<Vec<u8>>,
}

#[derive(Debug, Clone)]
pub struct ParsedCmsSignedData {
    pub encap_content_type: String,
    pub encap_content: Option<Vec<u8>>,
    pub certificates: Vec<ParsedCert>,
    pub crls_der: Vec<Vec<u8>>,
    pub ocsps_der: Vec<Vec<u8>>,
    pub signers: Vec<ParsedCmsSigner>,
}

impl ParsedCmsSignedData {
    pub fn find_signer_cert<'a>(
        signer: &ParsedCmsSigner,
        certs: &'a [ParsedCert],
    ) -> Option<&'a ParsedCert> {
        match &signer.sid {
            SignerSid::IssuerAndSerial {
                issuer_dn_der,
                serial_bytes,
            } => certs.iter().find(|c| {
                c.issuer_dn_der == *issuer_dn_der
                    && normalize_serial(&c.serial_bytes) == normalize_serial(serial_bytes)
            }),
            SignerSid::SubjectKeyId(ski) => certs
                .iter()
                .find(|c| c.subject_key_id.as_deref() == Some(ski.as_slice())),
        }
    }
}

/// Parses a DER-encoded CMS `ContentInfo` (`SignedData`).
pub fn parse_cms_signed_data(cms_der: &[u8]) -> Result<ParsedCmsSignedData, AppError> {
    let cms_trimmed = trim_der_envelope(cms_der)?;
    let (ci_seq, _) = read_tlv(cms_trimmed)?;
    if ci_seq.tag != 0x30 {
        return Err(AppError::client("Invalid CMS ContentInfo SEQUENCE"));
    }
    let (ct_tlv, ci_rem) = read_tlv(ci_seq.value)?;
    if ct_tlv.tag != 0x06 || decode_oid(ct_tlv.value)? != "1.2.840.113549.1.7.2" {
        return Err(AppError::client("CMS ContentInfo is not SignedData"));
    }
    let (ctx0, _) = read_tlv(ci_rem)?;
    if ctx0.tag != 0xa0 {
        return Err(AppError::client("Missing [0] SignedData wrapper"));
    }
    let (sd_seq, _) = read_tlv(ctx0.value)?;
    if sd_seq.tag != 0x30 {
        return Err(AppError::client("Invalid SignedData SEQUENCE"));
    }

    let (_ver, after_ver) = read_tlv(sd_seq.value)?;
    let (_dig_algs, after_dig) = read_tlv(after_ver)?;
    let (encap_tlv, mut rem) = read_tlv(after_dig)?;
    if encap_tlv.tag != 0x30 {
        return Err(AppError::client("Invalid EncapsulatedContentInfo"));
    }
    let (ect_tlv, ect_rem) = read_tlv(encap_tlv.value)?;
    let encap_content_type = decode_oid(ect_tlv.value)?;
    let mut encap_content = None;
    if !ect_rem.is_empty()
        && let Ok((ec_ctx, _)) = read_tlv(ect_rem)
        && ec_ctx.tag == 0xa0
        && let Ok((oct, _)) = read_tlv(ec_ctx.value)
        && oct.tag == 0x04
    {
        encap_content = Some(oct.value.to_vec());
    }

    let mut certificates = Vec::new();
    let mut crls_der = Vec::new();
    let mut ocsps_der = Vec::new();
    let mut signer_infos_tlv = None;

    while !rem.is_empty() {
        let (elem, next_rem) = read_tlv(rem)?;
        rem = next_rem;
        match elem.tag {
            0xa0 => {
                // [0] IMPLICIT CertificateSet
                let mut c_rem = elem.value;
                while let Ok((c_tlv, next_c)) = read_tlv(c_rem) {
                    c_rem = next_c;
                    if c_tlv.tag == 0x30
                        && let Ok(parsed) = parse_x509_cert_der(c_tlv.full)
                    {
                        certificates.push(parsed);
                    }
                }
            }
            0xa1 => {
                // [1] IMPLICIT RevocationInfoChoices
                let mut r_rem = elem.value;
                while let Ok((r_tlv, next_r)) = read_tlv(r_rem) {
                    r_rem = next_r;
                    if r_tlv.tag == 0x30 {
                        crls_der.push(r_tlv.full.to_vec());
                    } else if r_tlv.tag == 0xa1 {
                        // OtherRevocationInfoFormat ::= SEQUENCE { otherRevInfoFormat OID, otherRevInfo ANY }
                        if let Ok((oid_tlv, val_rem)) = read_tlv(r_tlv.value)
                            && oid_tlv.tag == 0x06
                            && decode_oid(oid_tlv.value).ok().as_deref()
                                == Some("1.3.6.1.5.5.7.16.2")
                            && let Ok((any_tlv, _)) = read_tlv(val_rem)
                        {
                            ocsps_der.push(any_tlv.full.to_vec());
                        }
                    }
                }
            }
            0x31 => {
                signer_infos_tlv = Some(elem);
            }
            _ => {}
        }
    }

    let mut signers = Vec::new();
    if let Some(si_set) = signer_infos_tlv {
        let mut si_rem = si_set.value;
        while !si_rem.is_empty() {
            let (si_tlv, next_si) = read_tlv(si_rem)?;
            si_rem = next_si;
            if si_tlv.tag == 0x30 {
                signers.push(parse_signer_info(si_tlv.value)?);
            }
        }
    }

    Ok(ParsedCmsSignedData {
        encap_content_type,
        encap_content,
        certificates,
        crls_der,
        ocsps_der,
        signers,
    })
}

fn parse_signer_info(bytes: &[u8]) -> Result<ParsedCmsSigner, AppError> {
    let (_ver, rem1) = read_tlv(bytes)?;
    let (sid_tlv, rem2) = read_tlv(rem1)?;
    let sid = if sid_tlv.tag == 0x30 {
        let (iss_tlv, s_rem) = read_tlv(sid_tlv.value)?;
        let (ser_tlv, _) = read_tlv(s_rem)?;
        SignerSid::IssuerAndSerial {
            issuer_dn_der: iss_tlv.full.to_vec(),
            serial_bytes: ser_tlv.value.to_vec(),
        }
    } else if sid_tlv.tag == 0x80 {
        SignerSid::SubjectKeyId(sid_tlv.value.to_vec())
    } else {
        return Err(AppError::client("Unsupported SignerIdentifier tag"));
    };

    let (dig_alg_tlv, mut rem) = read_tlv(rem2)?;
    let (dig_oid_tlv, _) = read_tlv(dig_alg_tlv.value)?;
    let digest_alg_oid = decode_oid(dig_oid_tlv.value)?;

    let mut signed_attrs_set_der = None;
    let mut message_digest_attr = None;
    let mut signing_time_attr = None;
    let mut signing_cert_v2_hash = None;

    let (next_tlv, after_next) = read_tlv(rem)?;
    let (sig_alg_tlv, after_sig_alg) = if next_tlv.tag == 0xa0 {
        // Re-encode [0] IMPLICIT SignedAttributes as SET OF (0x31)
        let mut set_bytes = next_tlv.full.to_vec();
        set_bytes[0] = 0x31;
        signed_attrs_set_der = Some(set_bytes);
        parse_signed_attributes(
            next_tlv.value,
            &mut message_digest_attr,
            &mut signing_time_attr,
            &mut signing_cert_v2_hash,
        );
        read_tlv(after_next)?
    } else {
        (next_tlv, after_next)
    };

    let (sig_oid_tlv, _) = read_tlv(sig_alg_tlv.value)?;
    let sig_alg_oid = decode_oid(sig_oid_tlv.value)?;

    let (sig_oct_tlv, after_sig) = read_tlv(after_sig_alg)?;
    if sig_oct_tlv.tag != 0x04 {
        return Err(AppError::client(
            "Invalid SignerInfo signature OCTET STRING",
        ));
    }
    let signature = sig_oct_tlv.value.to_vec();
    rem = after_sig;

    let mut signature_tsp_token_der = None;
    if !rem.is_empty()
        && let Ok((uns_tlv, _)) = read_tlv(rem)
        && uns_tlv.tag == 0xa1
    {
        let mut u_rem = uns_tlv.value;
        while let Ok((attr_tlv, next_u)) = read_tlv(u_rem) {
            u_rem = next_u;
            if attr_tlv.tag != 0x30 {
                continue;
            }
            if let Ok((oid_tlv, vals_rem)) = read_tlv(attr_tlv.value)
                && oid_tlv.tag == 0x06
                && decode_oid(oid_tlv.value).ok().as_deref() == Some("1.2.840.113549.1.9.16.2.14")
                && let Ok((set_tlv, _)) = read_tlv(vals_rem)
                && set_tlv.tag == 0x31
                && let Ok((tok_tlv, _)) = read_tlv(set_tlv.value)
            {
                signature_tsp_token_der = Some(tok_tlv.full.to_vec());
            }
        }
    }

    Ok(ParsedCmsSigner {
        sid,
        digest_alg_oid,
        signed_attrs_set_der,
        message_digest_attr,
        signing_time_attr,
        signing_cert_v2_hash,
        sig_alg_oid,
        signature,
        signature_tsp_token_der,
    })
}

fn parse_signed_attributes(
    attrs_bytes: &[u8],
    message_digest_out: &mut Option<Vec<u8>>,
    signing_time_out: &mut Option<DateTime<Utc>>,
    scv2_out: &mut Option<(String, Vec<u8>)>,
) {
    let mut rem = attrs_bytes;
    while let Ok((attr_tlv, next_rem)) = read_tlv(rem) {
        rem = next_rem;
        if attr_tlv.tag != 0x30 {
            continue;
        }
        let Ok((oid_tlv, vals_rem)) = read_tlv(attr_tlv.value) else {
            continue;
        };
        if oid_tlv.tag != 0x06 {
            continue;
        }
        let Ok(oid) = decode_oid(oid_tlv.value) else {
            continue;
        };
        let Ok((set_tlv, _)) = read_tlv(vals_rem) else {
            continue;
        };
        if set_tlv.tag != 0x31 {
            continue;
        }
        match oid.as_str() {
            "1.2.840.113549.1.9.4" => {
                if let Ok((oct, _)) = read_tlv(set_tlv.value)
                    && oct.tag == 0x04
                {
                    *message_digest_out = Some(oct.value.to_vec());
                }
            }
            "1.2.840.113549.1.9.5" => {
                if let Ok((time_tlv, _)) = read_tlv(set_tlv.value)
                    && let Ok(dt) = parse_asn1_time(time_tlv)
                {
                    *signing_time_out = Some(dt);
                }
            }
            "1.2.840.113549.1.9.16.2.47" => {
                // SigningCertificateV2 ::= SEQUENCE { certs SEQUENCE OF ESSCertIDv2, ... }
                // ESSCertIDv2 ::= SEQUENCE { hashAlgorithm AlgorithmIdentifier DEFAULT sha256, certHash OCTET STRING, ... }
                if let Ok((sc_seq, _)) = read_tlv(set_tlv.value)
                    && sc_seq.tag == 0x30
                    && let Ok((certs_seq, _)) = read_tlv(sc_seq.value)
                    && certs_seq.tag == 0x30
                    && let Ok((ess_seq, _)) = read_tlv(certs_seq.value)
                    && ess_seq.tag == 0x30
                    && let Ok((first_el, rest_el)) = read_tlv(ess_seq.value)
                {
                    if first_el.tag == 0x04 {
                        *scv2_out = Some((
                            "2.16.840.1.101.3.4.2.1".to_string(),
                            first_el.value.to_vec(),
                        ));
                    } else if first_el.tag == 0x30
                        && let Ok((h_oid_tlv, _)) = read_tlv(first_el.value)
                        && h_oid_tlv.tag == 0x06
                        && let Ok(h_oid) = decode_oid(h_oid_tlv.value)
                        && let Ok((hash_oct, _)) = read_tlv(rest_el)
                        && hash_oct.tag == 0x04
                    {
                        *scv2_out = Some((h_oid, hash_oct.value.to_vec()));
                    }
                }
            }
            _ => {}
        }
    }
}

/// Checks `SigningCertificateV2` digest against `cert.der` (returns `true` if attribute absent,
/// matching `KalkanUtil.signingCertificateV2HashMatches`).
pub fn ess_cert_v2_hash_matches(signer: &ParsedCmsSigner, cert: &ParsedCert) -> bool {
    let Some((ref hash_oid, ref expected_hash)) = signer.signing_cert_v2_hash else {
        return true;
    };
    let Ok(actual) = compute_digest_by_oid(hash_oid, &cert.der) else {
        return false;
    };
    &actual == expected_hash
}

/// Normalizes CMS `signatureAlgorithm` OID (which in CMS can be a bare key OID like `rsaEncryption`
/// or `1.2.398.3.10.1.1.2.2`) into a full signature OID using `digest_alg_oid`.
pub fn resolve_cms_sign_alg_oid<'a>(
    sig_alg_oid: &'a str,
    digest_alg_oid: &str,
    cert_sig_alg_oid: &'a str,
) -> &'a str {
    match sig_alg_oid {
        "1.2.840.113549.1.1.1" => match digest_alg_oid {
            "1.3.14.3.2.26" => "1.2.840.113549.1.1.5",
            "2.16.840.1.101.3.4.2.1" => "1.2.840.113549.1.1.11",
            "2.16.840.1.101.3.4.2.2" => "1.2.840.113549.1.1.12",
            "2.16.840.1.101.3.4.2.3" => "1.2.840.113549.1.1.13",
            _ => sig_alg_oid,
        },
        "1.2.398.3.10.1.1.2.2" => match digest_alg_oid {
            "1.2.398.3.10.1.3.2" => "1.2.398.3.10.1.1.2.3.1",
            _ => "1.2.398.3.10.1.1.2.3.2",
        },
        "1.2.398.3.10.1.1.1.1" => "1.2.398.3.10.1.1.1.2",
        "1.2.840.10045.2.1" => match digest_alg_oid {
            "2.16.840.1.101.3.4.2.2" => "1.2.840.10045.4.3.3",
            "2.16.840.1.101.3.4.2.3" => "1.2.840.10045.4.3.4",
            _ => "1.2.840.10045.4.3.2",
        },
        _ => {
            if sig_alg_oid.is_empty() {
                cert_sig_alg_oid
            } else {
                sig_alg_oid
            }
        }
    }
}

/// Pure-Rust signature verification delegating to `ncanode_kalkan::verify_data` first, with
/// standalone support for KZ GOST R 34.10-2015-512 (TC26 512A), RSA PKCS#1 v1.5, and ECDSA P-256/384.
pub fn verify_signature_standalone_or_kalkan(
    spki_der: &[u8],
    sign_alg_oid: &str,
    data: &[u8],
    signature: &[u8],
) -> Result<bool, AppError> {
    match ncanode_kalkan::verify_data(spki_der, sign_alg_oid, data, signature) {
        Ok(ok) => return Ok(ok),
        Err(e) if !e.to_string().contains("pending implementation") => return Ok(false),
        Err(_) => {}
    }

    match sign_alg_oid {
        "1.2.398.3.10.1.1.2.3.2" => Ok(verify_gost2015_512_tc26a(spki_der, data, signature)),
        "1.2.840.113549.1.1.5" => {
            let Ok(pk) = rsa::RsaPublicKey::from_public_key_der(spki_der) else {
                return Ok(false);
            };
            let vk = rsa::pkcs1v15::VerifyingKey::<sha1::Sha1>::new(pk);
            let Ok(sig) = rsa::pkcs1v15::Signature::try_from(signature) else {
                return Ok(false);
            };
            Ok(vk.verify(data, &sig).is_ok())
        }
        "1.2.840.113549.1.1.11" => {
            let Ok(pk) = rsa::RsaPublicKey::from_public_key_der(spki_der) else {
                return Ok(false);
            };
            let vk = rsa::pkcs1v15::VerifyingKey::<sha2::Sha256>::new(pk);
            let Ok(sig) = rsa::pkcs1v15::Signature::try_from(signature) else {
                return Ok(false);
            };
            Ok(vk.verify(data, &sig).is_ok())
        }
        "1.2.840.113549.1.1.12" => {
            let Ok(pk) = rsa::RsaPublicKey::from_public_key_der(spki_der) else {
                return Ok(false);
            };
            let vk = rsa::pkcs1v15::VerifyingKey::<sha2::Sha384>::new(pk);
            let Ok(sig) = rsa::pkcs1v15::Signature::try_from(signature) else {
                return Ok(false);
            };
            Ok(vk.verify(data, &sig).is_ok())
        }
        "1.2.840.113549.1.1.13" => {
            let Ok(pk) = rsa::RsaPublicKey::from_public_key_der(spki_der) else {
                return Ok(false);
            };
            let vk = rsa::pkcs1v15::VerifyingKey::<sha2::Sha512>::new(pk);
            let Ok(sig) = rsa::pkcs1v15::Signature::try_from(signature) else {
                return Ok(false);
            };
            Ok(vk.verify(data, &sig).is_ok())
        }
        "1.2.840.10045.4.3.2" => {
            let Ok(vk) = p256::ecdsa::VerifyingKey::from_public_key_der(spki_der) else {
                return Ok(false);
            };
            if let Ok(sig) = p256::ecdsa::Signature::from_der(signature) {
                return Ok(vk.verify(data, &sig).is_ok());
            }
            if let Ok(sig) = p256::ecdsa::Signature::from_slice(signature) {
                return Ok(vk.verify(data, &sig).is_ok());
            }
            Ok(false)
        }
        "1.2.840.10045.4.3.3" => {
            let Ok(vk) = p384::ecdsa::VerifyingKey::from_public_key_der(spki_der) else {
                return Ok(false);
            };
            if let Ok(sig) = p384::ecdsa::Signature::from_der(signature) {
                return Ok(vk.verify(data, &sig).is_ok());
            }
            if let Ok(sig) = p384::ecdsa::Signature::from_slice(signature) {
                return Ok(vk.verify(data, &sig).is_ok());
            }
            Ok(false)
        }
        _ => Err(AppError::server(format!(
            "Signature verification requires ncanode-kalkan for OID {sign_alg_oid}"
        ))),
    }
}

/// Pure-Rust signing helper delegating to `ncanode_kalkan::sign_data` first, with standalone
/// support for RSA PKCS#1 v1.5 and ECDSA DER signatures.
pub fn sign_data_standalone_or_kalkan(
    private_key: &PrivateKeyMaterial,
    data: &[u8],
) -> Result<Vec<u8>, AppError> {
    match ncanode_kalkan::sign_data(private_key, data) {
        Ok(sig) => return Ok(sig),
        Err(e) if !e.to_string().contains("pending implementation") => return Err(e),
        Err(_) => {}
    }

    use ncanode_kalkan::SignAlg;
    match private_key.sign_alg {
        SignAlg::RsaSha1 => {
            let sk = decode_rsa_sk(private_key)?;
            Ok(rsa::pkcs1v15::SigningKey::<sha1::Sha1>::new(sk)
                .sign(data)
                .to_vec())
        }
        SignAlg::RsaSha256 => {
            let sk = decode_rsa_sk(private_key)?;
            Ok(rsa::pkcs1v15::SigningKey::<sha2::Sha256>::new(sk)
                .sign(data)
                .to_vec())
        }
        SignAlg::RsaSha384 => {
            let sk = decode_rsa_sk(private_key)?;
            Ok(rsa::pkcs1v15::SigningKey::<sha2::Sha384>::new(sk)
                .sign(data)
                .to_vec())
        }
        SignAlg::RsaSha512 => {
            let sk = decode_rsa_sk(private_key)?;
            Ok(rsa::pkcs1v15::SigningKey::<sha2::Sha512>::new(sk)
                .sign(data)
                .to_vec())
        }
        SignAlg::EcdsaP256Sha256 => {
            let sk = p256::ecdsa::SigningKey::from_pkcs8_der(&private_key.pkcs8_der)
                .or_else(|_| p256::ecdsa::SigningKey::from_slice(&private_key.key_bytes))
                .map_err(|_| AppError::client("Invalid P-256 private key"))?;
            let sig: p256::ecdsa::Signature = sk.sign(data);
            Ok(sig.to_der().as_bytes().to_vec())
        }
        SignAlg::EcdsaP384Sha384 => {
            let sk = p384::ecdsa::SigningKey::from_pkcs8_der(&private_key.pkcs8_der)
                .or_else(|_| p384::ecdsa::SigningKey::from_slice(&private_key.key_bytes))
                .map_err(|_| AppError::client("Invalid P-384 private key"))?;
            let sig: p384::ecdsa::Signature = sk.sign(data);
            Ok(sig.to_der().as_bytes().to_vec())
        }
        other => Err(AppError::server(format!(
            "Signing requires ncanode-kalkan for {other:?}"
        ))),
    }
}

fn decode_rsa_sk(pk: &PrivateKeyMaterial) -> Result<rsa::RsaPrivateKey, AppError> {
    use rsa::pkcs1::DecodeRsaPrivateKey as _;
    if !pk.pkcs8_der.is_empty()
        && let Ok(k) = rsa::RsaPrivateKey::from_pkcs8_der(&pk.pkcs8_der)
    {
        return Ok(k);
    }
    if !pk.key_bytes.is_empty()
        && let Ok(k) = rsa::RsaPrivateKey::from_pkcs1_der(&pk.key_bytes)
    {
        return Ok(k);
    }
    Err(AppError::client("Invalid RSA private key"))
}

// --- Pure-Rust KZ GOST R 34.10-2015-512 (TC26 512A / 1.2.398.3.10.1.1.2.2.1) verifier ---

#[derive(Clone)]
struct EcCurveFp {
    p: BigUint,
    a: BigUint,
}

#[derive(Clone)]
struct JacPoint {
    x: BigUint,
    y: BigUint,
    z: BigUint,
}

impl EcCurveFp {
    #[inline]
    fn sub_mod(&self, lhs: &BigUint, rhs: &BigUint) -> BigUint {
        if lhs >= rhs {
            (lhs - rhs) % &self.p
        } else {
            let rhs_m = rhs % &self.p;
            if lhs >= &rhs_m {
                lhs - rhs_m
            } else {
                &self.p + lhs - rhs_m
            }
        }
    }

    fn mod_inv(&self, k: &BigUint) -> Option<BigUint> {
        use num_bigint::BigInt;
        if k.is_zero() {
            return None;
        }
        let p_int = BigInt::from(self.p.clone());
        let k_int = BigInt::from(k.clone());
        let ext = k_int.extended_gcd(&p_int);
        if ext.gcd != BigInt::one() {
            return None;
        }
        let mut x = ext.x % &p_int;
        if x < BigInt::zero() {
            x += &p_int;
        }
        x.to_biguint()
    }

    fn jac_double(&self, pt: &JacPoint) -> JacPoint {
        if pt.z.is_zero() || pt.y.is_zero() {
            return JacPoint {
                x: BigUint::one(),
                y: BigUint::one(),
                z: BigUint::zero(),
            };
        }
        let xx = (&pt.x * &pt.x) % &self.p;
        let yy = (&pt.y * &pt.y) % &self.p;
        let yyyy = (&yy * &yy) % &self.p;
        let zz = (&pt.z * &pt.z) % &self.p;
        let zzzz = (&zz * &zz) % &self.p;
        let x_plus_yy = (&pt.x + &yy) % &self.p;
        let s = (BigUint::from(2u32) * self.sub_mod(&(&x_plus_yy * &x_plus_yy), &(&xx + &yyyy)))
            % &self.p;
        let m = (BigUint::from(3u32) * xx + (&self.a * zzzz) % &self.p) % &self.p;
        let m2 = (&m * &m) % &self.p;
        let two_s = (BigUint::from(2u32) * &s) % &self.p;
        let x3 = self.sub_mod(&m2, &two_s);
        let s_minus_x3 = self.sub_mod(&s, &x3);
        let eight_yyyy = (BigUint::from(8u32) * yyyy) % &self.p;
        let y3 = self.sub_mod(&((&m * s_minus_x3) % &self.p), &eight_yyyy);
        let z3 = (BigUint::from(2u32) * &pt.y * &pt.z) % &self.p;
        JacPoint {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    fn jac_add(&self, p1: &JacPoint, p2: &JacPoint) -> JacPoint {
        if p1.z.is_zero() {
            return p2.clone();
        }
        if p2.z.is_zero() {
            return p1.clone();
        }
        let z1z1 = (&p1.z * &p1.z) % &self.p;
        let z2z2 = (&p2.z * &p2.z) % &self.p;
        let u1 = (&p1.x * &z2z2) % &self.p;
        let u2 = (&p2.x * &z1z1) % &self.p;
        let s1 = (&p1.y * &p2.z * &z2z2) % &self.p;
        let s2 = (&p2.y * &p1.z * &z1z1) % &self.p;
        if u1 == u2 {
            if s1 == s2 {
                return self.jac_double(p1);
            }
            return JacPoint {
                x: BigUint::one(),
                y: BigUint::one(),
                z: BigUint::zero(),
            };
        }
        let h = self.sub_mod(&u2, &u1);
        let two_h = (BigUint::from(2u32) * &h) % &self.p;
        let i = (&two_h * &two_h) % &self.p;
        let j = (&h * &i) % &self.p;
        let r = (BigUint::from(2u32) * self.sub_mod(&s2, &s1)) % &self.p;
        let v = (&u1 * &i) % &self.p;
        let r2 = (&r * &r) % &self.p;
        let two_v = (BigUint::from(2u32) * &v) % &self.p;
        let x3 = self.sub_mod(&self.sub_mod(&r2, &j), &two_v);
        let v_minus_x3 = self.sub_mod(&v, &x3);
        let two_s1_j = (BigUint::from(2u32) * &s1 * &j) % &self.p;
        let y3 = self.sub_mod(&((&r * v_minus_x3) % &self.p), &two_s1_j);
        let z1_plus_z2 = (&p1.z + &p2.z) % &self.p;
        let z_term = self.sub_mod(&self.sub_mod(&(&z1_plus_z2 * &z1_plus_z2), &z1z1), &z2z2);
        let z3 = (z_term * h) % &self.p;
        JacPoint {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    /// Computes affine `x` of `k1 * P1 + k2 * P2` using Shamir's trick + 1 modular inversion.
    fn shamir_mul_x(
        &self,
        k1: &BigUint,
        p1_aff: (BigUint, BigUint),
        k2: &BigUint,
        p2_aff: (BigUint, BigUint),
    ) -> Option<BigUint> {
        let p1 = JacPoint {
            x: p1_aff.0,
            y: p1_aff.1,
            z: BigUint::one(),
        };
        let p2 = JacPoint {
            x: p2_aff.0,
            y: p2_aff.1,
            z: BigUint::one(),
        };
        let p1_plus_p2 = self.jac_add(&p1, &p2);
        let mut acc = JacPoint {
            x: BigUint::one(),
            y: BigUint::one(),
            z: BigUint::zero(),
        };
        let max_bits = k1.bits().max(k2.bits());
        for i in (0..max_bits).rev() {
            acc = self.jac_double(&acc);
            match (k1.bit(i), k2.bit(i)) {
                (true, true) => acc = self.jac_add(&acc, &p1_plus_p2),
                (true, false) => acc = self.jac_add(&acc, &p1),
                (false, true) => acc = self.jac_add(&acc, &p2),
                (false, false) => {}
            }
        }
        if acc.z.is_zero() {
            return None;
        }
        let z_inv = self.mod_inv(&acc.z)?;
        let z_inv2 = (&z_inv * &z_inv) % &self.p;
        Some((acc.x * z_inv2) % &self.p)
    }
}

fn mod_inv_q(k: &BigUint, q: &BigUint) -> Option<BigUint> {
    use num_bigint::BigInt;
    let q_int = BigInt::from(q.clone());
    let k_int = BigInt::from(k.clone());
    let ext = k_int.extended_gcd(&q_int);
    if ext.gcd != BigInt::one() {
        return None;
    }
    let mut x = ext.x % &q_int;
    if x < BigInt::zero() {
        x += &q_int;
    }
    x.to_biguint()
}

fn verify_gost2015_512_tc26a(spki_der: &[u8], data: &[u8], signature: &[u8]) -> bool {
    if signature.len() != 128 {
        return false;
    }
    let Ok((spki_seq, _)) = read_tlv(spki_der) else {
        return false;
    };
    let Ok((_alg_tlv, rem)) = read_tlv(spki_seq.value) else {
        return false;
    };
    let Ok((bs_tlv, _)) = read_tlv(rem) else {
        return false;
    };
    if bs_tlv.tag != 0x03 || bs_tlv.value.len() < 2 {
        return false;
    }
    let raw_key = &bs_tlv.value[1..];
    let xy_bytes = if raw_key.len() == 128 {
        raw_key
    } else if let Ok((oct, _)) = read_tlv(raw_key)
        && oct.tag == 0x04
        && oct.value.len() == 128
    {
        oct.value
    } else {
        return false;
    };

    let qx = BigUint::from_bytes_le(&xy_bytes[0..64]);
    let qy = BigUint::from_bytes_le(&xy_bytes[64..128]);

    let p = BigUint::parse_bytes(
        b"fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffdc7",
        16,
    )
    .unwrap();
    let a = BigUint::parse_bytes(
        b"fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffdc4",
        16,
    )
    .unwrap();
    let q = BigUint::parse_bytes(
        b"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff27e69532f48d89116ff22b8d4e0560609b4b38abfad2b85dcacdb1411f10b275",
        16,
    )
    .unwrap();
    let gx = BigUint::from(3u32);
    let gy = BigUint::parse_bytes(
        b"7503cfe87a836ae3a61b8816e25450e6ce5e1c93acf1abc1778064fdcbefa921df1626be4fd036e93d75e6a50e3a41e98028fe5fc235f5b889a589cb5215f2a4",
        16,
    )
    .unwrap();

    // Kalkan digest matches streebog::Streebog512::digest(data); ECGOST3410Signer reverses bytes -> from_bytes_le
    let rfc_digest = streebog::Streebog512::digest(data);
    let mut e = BigUint::from_bytes_le(&rfc_digest) % &q;
    if e.is_zero() {
        e = BigUint::one();
    }
    let Some(v) = mod_inv_q(&e, &q) else {
        return false;
    };

    let curve = EcCurveFp { p, a };

    // Primary Kalkan encoding: r_le (0..64) || s_le (64..128) (equivalent to inverseCopyByte -> s_be || r_be)
    let candidates = [
        (
            BigUint::from_bytes_le(&signature[0..64]),
            BigUint::from_bytes_le(&signature[64..128]),
        ),
        (
            BigUint::from_bytes_be(&signature[64..128]),
            BigUint::from_bytes_be(&signature[0..64]),
        ),
        (
            BigUint::from_bytes_be(&signature[0..64]),
            BigUint::from_bytes_be(&signature[64..128]),
        ),
    ];

    for (r, s) in candidates {
        if r.is_zero() || r >= q || s.is_zero() || s >= q {
            continue;
        }
        let z1 = (&s * &v) % &q;
        let z2 = ((&q - &r) * &v) % &q;
        if let Some(cx) =
            curve.shamir_mul_x(&z1, (gx.clone(), gy.clone()), &z2, (qx.clone(), qy.clone()))
            && (&cx % &q) == r
        {
            return true;
        }
    }
    false
}

// --- RFC 3161 TimeStampToken parser & verifier ---

/// Parses an RFC 3161 `TimeStampToken` (`ContentInfo` wrapping `SignedData` + `TSTInfo`).
pub fn parse_rfc3161_token(token_der: &[u8]) -> Result<ParsedTspToken, AppError> {
    let trimmed = trim_der_envelope(token_der)?;
    match ncanode_pki::parse_tsp_token(trimmed) {
        Ok(tok) => return Ok(tok),
        Err(e) if !e.to_string().contains("pending implementation") => return Err(e),
        Err(_) => {}
    }

    let cms = parse_cms_signed_data(trimmed)?;
    if cms.encap_content_type != "1.2.840.113549.1.9.16.1.4" {
        return Err(AppError::client(
            "TimeStampToken encapContentInfo is not id-ct-TSTInfo",
        ));
    }
    let tst_bytes = cms
        .encap_content
        .as_deref()
        .ok_or_else(|| AppError::client("TimeStampToken has empty TSTInfo"))?;

    let (tst_seq, _) = read_tlv(tst_bytes)?;
    if tst_seq.tag != 0x30 {
        return Err(AppError::client("Invalid TSTInfo SEQUENCE"));
    }
    let (_ver, r1) = read_tlv(tst_seq.value)?;
    let (pol_tlv, r2) = read_tlv(r1)?;
    let policy = decode_oid(pol_tlv.value)?;
    let (imp_seq, r3) = read_tlv(r2)?;
    let (imp_alg_seq, imp_rem) = read_tlv(imp_seq.value)?;
    let (imp_oid_tlv, _) = read_tlv(imp_alg_seq.value)?;
    let imprint_alg_oid = decode_oid(imp_oid_tlv.value)?;
    let (imp_oct, _) = read_tlv(imp_rem)?;
    let imprint_digest = imp_oct.value.to_vec();

    let (ser_tlv, r4) = read_tlv(r3)?;
    let serial_number = hex::encode(ser_tlv.value);
    let (gen_tlv, mut rem) = read_tlv(r4)?;
    let gen_time = parse_asn1_time(gen_tlv)?;

    let mut tsa_name = None;
    while !rem.is_empty() {
        let Ok((el, next)) = read_tlv(rem) else { break };
        rem = next;
        if el.tag == 0xa0 {
            // [0] EXPLICIT GeneralName (usually [4] directoryName)
            if let Ok((gn, _)) = read_tlv(el.value)
                && gn.tag == 0xa4
                && let Ok((name_seq, _)) = read_tlv(gn.value)
            {
                tsa_name = parse_name_subject(name_seq.value).dn;
            }
        }
    }

    let info = TspInfo {
        serial_number,
        gen_time,
        policy,
        tsa: tsa_name,
        tsp_hash_algorithm: hashing_algorithm_name_by_oid(&imprint_alg_oid),
        hash: hex::encode(&imprint_digest),
    };

    Ok(ParsedTspToken {
        der: trimmed.to_vec(),
        info,
        imprint_alg_oid,
        imprint_digest,
        tsa_certs: cms.certificates,
    })
}

// --- Embedded DER CRL & OCSP Revocation Parsers ---

/// Evaluates a single DER-encoded X.509 CRL against `cert` at `best_sig_time`, matching
/// `AdesVerificationService.checkRevocation` (including indirect CRL `certificateIssuer` 2.5.29.29).
pub fn evaluate_crl_der_for_cert(
    crl_der: &[u8],
    cert: &ParsedCert,
    best_sig_time: DateTime<Utc>,
) -> Option<RevocationOutcome> {
    let (crl_seq, _) = read_tlv(crl_der).ok()?;
    if crl_seq.tag != 0x30 {
        return None;
    }
    let (tbs_seq, _) = read_tlv(crl_seq.value).ok()?;
    if tbs_seq.tag != 0x30 {
        return None;
    }
    let (first, r1) = read_tlv(tbs_seq.value).ok()?;
    let (_sig_alg, r2) = if first.tag == 0x02 {
        read_tlv(r1).ok()?
    } else {
        (first, r1)
    };
    let (issuer_tlv, r3) = read_tlv(r2).ok()?;
    if issuer_tlv.tag != 0x30 {
        return None;
    }
    let crl_issuer_dn = issuer_tlv.full;

    // Skip thisUpdate and optional nextUpdate
    let (_this_upd, mut rem) = read_tlv(r3).ok()?;
    if !rem.is_empty()
        && let Ok((peek, after_next)) = read_tlv(rem)
        && (peek.tag == 0x17 || peek.tag == 0x18)
    {
        rem = after_next;
    }

    let mut is_indirect_crl = false;
    let mut revoked_seq_bytes: &[u8] = &[];
    while !rem.is_empty() {
        let Ok((el, next)) = read_tlv(rem) else { break };
        rem = next;
        if el.tag == 0x30 {
            revoked_seq_bytes = el.value;
        } else if el.tag == 0xa0 {
            // crlExtensions [0] EXPLICIT Extensions -> check IssuingDistributionPoint 2.5.29.28 indirectCRL [4] BOOLEAN
            if crl_extensions_has_indirect_flag(el.value) {
                is_indirect_crl = true;
            }
        }
    }

    if !is_indirect_crl && crl_issuer_dn != cert.issuer_dn_der.as_slice() {
        return None;
    }

    let target_serial = normalize_serial(&cert.serial_bytes);
    let mut current_issuer = crl_issuer_dn;
    let mut matched_revocation: Option<DateTime<Utc>> = None;
    let mut issuer_covered = crl_issuer_dn == cert.issuer_dn_der.as_slice();

    let mut entry_rem = revoked_seq_bytes;
    while !entry_rem.is_empty() {
        let Ok((entry, next_e)) = read_tlv(entry_rem) else {
            break;
        };
        entry_rem = next_e;
        if entry.tag != 0x30 {
            continue;
        }
        let Ok((ser_tlv, e_rem1)) = read_tlv(entry.value) else {
            continue;
        };
        let Ok((rev_time_tlv, e_rem2)) = read_tlv(e_rem1) else {
            continue;
        };
        if !e_rem2.is_empty()
            && let Some(new_iss) = extract_crl_entry_certificate_issuer(e_rem2)
        {
            current_issuer = new_iss;
            if current_issuer == cert.issuer_dn_der.as_slice() {
                issuer_covered = true;
            }
        }
        if current_issuer == cert.issuer_dn_der.as_slice()
            && normalize_serial(ser_tlv.value) == target_serial
            && let Ok(rev_dt) = parse_asn1_time(rev_time_tlv)
        {
            matched_revocation = Some(rev_dt);
        }
    }

    if let Some(rev_dt) = matched_revocation {
        if rev_dt > best_sig_time {
            Some(RevocationOutcome::RevokedAfterSigning)
        } else {
            Some(RevocationOutcome::RevokedBeforeSigning)
        }
    } else if issuer_covered {
        Some(RevocationOutcome::Good)
    } else {
        None
    }
}

fn crl_extensions_has_indirect_flag(ext_wrapper: &[u8]) -> bool {
    let Ok((seq, _)) = read_tlv(ext_wrapper) else {
        return false;
    };
    let mut rem = seq.value;
    while let Ok((ext, next)) = read_tlv(rem) {
        rem = next;
        if ext.tag != 0x30 {
            continue;
        }
        let Ok((oid_tlv, mut er)) = read_tlv(ext.value) else {
            continue;
        };
        if decode_oid(oid_tlv.value).ok().as_deref() != Some("2.5.29.28") {
            continue;
        }
        if let Ok((t, after)) = read_tlv(er) {
            let oct = if t.tag == 0x01 {
                let Ok((o, _)) = read_tlv(after) else {
                    continue;
                };
                o
            } else {
                t
            };
            er = oct.value;
            if let Ok((idp_seq, _)) = read_tlv(er) {
                let mut irem = idp_seq.value;
                while let Ok((f, inext)) = read_tlv(irem) {
                    irem = inext;
                    if f.tag == 0x84 && !f.value.is_empty() && f.value[0] != 0 {
                        return true;
                    }
                }
            }
        }
    }
    false
}

fn extract_crl_entry_certificate_issuer(entry_exts_bytes: &[u8]) -> Option<&[u8]> {
    let (seq, _) = read_tlv(entry_exts_bytes).ok()?;
    if seq.tag != 0x30 {
        return None;
    }
    let mut rem = seq.value;
    while let Ok((ext, next)) = read_tlv(rem) {
        rem = next;
        if ext.tag != 0x30 {
            continue;
        }
        let Ok((oid_tlv, er)) = read_tlv(ext.value) else {
            continue;
        };
        if decode_oid(oid_tlv.value).ok().as_deref() != Some("2.5.29.29") {
            continue;
        }
        let Ok((t, after)) = read_tlv(er) else {
            continue;
        };
        let oct = if t.tag == 0x01 {
            read_tlv(after).ok()?.0
        } else {
            t
        };
        let (gns, _) = read_tlv(oct.value).ok()?;
        let mut grem = gns.value;
        while let Ok((gn, gnext)) = read_tlv(grem) {
            grem = gnext;
            if gn.tag == 0xa4
                && let Ok((dir_name, _)) = read_tlv(gn.value)
                && dir_name.tag == 0x30
            {
                return Some(dir_name.full);
            }
        }
    }
    None
}

/// Evaluates a DER-encoded `OCSPResponse` or bare `BasicOCSPResponse` against `cert` at `best_sig_time`,
/// matching `AdesVerificationService.fromEmbeddedOcsp`.
pub fn evaluate_ocsp_der_for_cert(
    ocsp_der: &[u8],
    cert: &ParsedCert,
    best_sig_time: DateTime<Utc>,
) -> Option<RevocationOutcome> {
    let (outer, _) = read_tlv(ocsp_der).ok()?;
    if outer.tag != 0x30 {
        return None;
    }
    let (first, rem1) = read_tlv(outer.value).ok()?;
    let basic_bytes = if first.tag == 0x0a {
        // Full OCSPResponse ::= SEQUENCE { responseStatus ENUMERATED, responseBytes [0] EXPLICIT ResponseBytes OPTIONAL }
        if first.value != [0x00] {
            return None; // non-successful OCSPResponseStatus
        }
        let (ctx0, _) = read_tlv(rem1).ok()?;
        if ctx0.tag != 0xa0 {
            return None;
        }
        let (rb_seq, _) = read_tlv(ctx0.value).ok()?;
        let (oid_tlv, rb_rem) = read_tlv(rb_seq.value).ok()?;
        if decode_oid(oid_tlv.value).ok().as_deref() != Some("1.3.6.1.5.5.7.48.1.1") {
            return None;
        }
        let (oct, _) = read_tlv(rb_rem).ok()?;
        oct.value
    } else {
        // Bare BasicOCSPResponse
        outer.full
    };

    let (basic_seq, _) = read_tlv(basic_bytes).ok()?;
    if basic_seq.tag != 0x30 {
        return None;
    }
    let (tbs_resp, _) = read_tlv(basic_seq.value).ok()?;
    if tbs_resp.tag != 0x30 {
        return None;
    }

    // ResponseData ::= SEQUENCE { [0] version OPTIONAL, responderID, producedAt, responses SEQUENCE OF SingleResponse, ... }
    let (f0, r0) = read_tlv(tbs_resp.value).ok()?;
    let (_responder_id, r1) = if f0.tag == 0xa0 {
        read_tlv(r0).ok()?
    } else {
        (f0, r0)
    };
    let (_produced_at, r2) = read_tlv(r1).ok()?;
    let (responses_seq, _) = read_tlv(r2).ok()?;
    if responses_seq.tag != 0x30 {
        return None;
    }

    let target_serial = normalize_serial(&cert.serial_bytes);
    let mut s_rem = responses_seq.value;
    while !s_rem.is_empty() {
        let Ok((single, next_s)) = read_tlv(s_rem) else {
            break;
        };
        s_rem = next_s;
        if single.tag != 0x30 {
            continue;
        }
        let Ok((cert_id_seq, after_cid)) = read_tlv(single.value) else {
            continue;
        };
        if cert_id_seq.tag != 0x30 {
            continue;
        }
        let Ok((_halg, c1)) = read_tlv(cert_id_seq.value) else {
            continue;
        };
        let Ok((_inh, c2)) = read_tlv(c1) else {
            continue;
        };
        let Ok((_ikh, c3)) = read_tlv(c2) else {
            continue;
        };
        let Ok((ser_tlv, _)) = read_tlv(c3) else {
            continue;
        };
        if normalize_serial(ser_tlv.value) != target_serial {
            continue;
        }
        let Ok((status_tlv, _)) = read_tlv(after_cid) else {
            continue;
        };
        return match status_tlv.tag {
            0x80 => Some(RevocationOutcome::Good), // [0] IMPLICIT NULL
            0xa1 => {
                // [1] IMPLICIT RevokedInfo { revocationTime GeneralizedTime, ... }
                if let Ok((rev_time_tlv, _)) = read_tlv(status_tlv.value)
                    && let Ok(rev_dt) = parse_asn1_time(rev_time_tlv)
                {
                    if rev_dt > best_sig_time {
                        Some(RevocationOutcome::RevokedAfterSigning)
                    } else {
                        Some(RevocationOutcome::RevokedBeforeSigning)
                    }
                } else {
                    Some(RevocationOutcome::RevokedBeforeSigning)
                }
            }
            _ => Some(RevocationOutcome::Unknown), // [2] IMPLICIT UnknownInfo
        };
    }
    None
}

// --- Detached CMS / PAdES-B/T Builder ---

/// Builds a detached CMS `ContentInfo` (`SignedData`) over `content_bytes`, matching
/// `PdfService.PdfSignatureInterface` (including `SigningCertificateV2` when `pades == true`
/// and optional `id-aa-signatureTimeStampToken` in `unsignedAttrs`).
#[allow(clippy::too_many_arguments)]
pub fn build_detached_cms_for_pdf<FSign, FTsp>(
    signer_cert: &ParsedCert,
    extra_certs: &[ParsedCert],
    content_bytes: &[u8],
    signing_time: DateTime<Utc>,
    pades: bool,
    with_tsp: bool,
    tsa_policy_oid: &str,
    sign_fn: FSign,
    tsp_fn: FTsp,
) -> Result<Vec<u8>, AppError>
where
    FSign: FnOnce(&[u8]) -> Result<Vec<u8>, AppError>,
    FTsp: FnOnce(&[u8], &str, &str) -> Result<Vec<u8>, AppError>,
{
    let digest_oid = digest_oid_for_sign_alg_oid(&signer_cert.sign_alg_oid);
    let content_digest = compute_digest_by_oid(digest_oid, content_bytes)?;

    // Build SignedAttributes
    let mut attrs: Vec<Vec<u8>> = Vec::with_capacity(4);
    // 1. contentType = id-data (1.2.840.113549.1.7.1)
    attrs.push(der_tlv(
        0x30,
        &[
            encode_oid_tlv("1.2.840.113549.1.9.3")?,
            der_tlv(0x31, &encode_oid_tlv("1.2.840.113549.1.7.1")?),
        ]
        .concat(),
    ));
    // 2. signingTime
    attrs.push(der_tlv(
        0x30,
        &[
            encode_oid_tlv("1.2.840.113549.1.9.5")?,
            der_tlv(0x31, &encode_asn1_utc_or_gen_time(signing_time)),
        ]
        .concat(),
    ));
    // 3. messageDigest
    attrs.push(der_tlv(
        0x30,
        &[
            encode_oid_tlv("1.2.840.113549.1.9.4")?,
            der_tlv(0x31, &der_tlv(0x04, &content_digest)),
        ]
        .concat(),
    ));
    // 4. id-aa-signingCertificateV2 (PAdES-B mandatory attribute, SHA-256 of cert DER)
    if pades {
        let cert_sha256 = sha2::Sha256::digest(&signer_cert.der);
        let ess_cert_id_v2 = der_tlv(0x30, &der_tlv(0x04, &cert_sha256));
        let signing_cert_v2 = der_tlv(0x30, &der_tlv(0x30, &ess_cert_id_v2));
        attrs.push(der_tlv(
            0x30,
            &[
                encode_oid_tlv("1.2.840.113549.1.9.16.2.47")?,
                der_tlv(0x31, &signing_cert_v2),
            ]
            .concat(),
        ));
    }

    // Canonical DER SET OF ordering
    attrs.sort();
    let attrs_concat = attrs.concat();
    let signed_attrs_for_sig = der_tlv(0x31, &attrs_concat);
    let signed_attrs_implicit = der_tlv(0xa0, &attrs_concat);

    let signature_bytes = sign_fn(&signed_attrs_for_sig)?;

    let mut unsigned_attrs_implicit = Vec::new();
    if with_tsp {
        let imprint_oid = tsp_imprint_oid_for_signer(&signer_cert.sign_alg_oid, tsa_policy_oid);
        let tsp_token_der = tsp_fn(&signature_bytes, imprint_oid, tsa_policy_oid)?;
        let tsp_trimmed = trim_der_envelope(&tsp_token_der)?;
        let tsp_attr = der_tlv(
            0x30,
            &[
                encode_oid_tlv("1.2.840.113549.1.9.16.2.14")?,
                der_tlv(0x31, tsp_trimmed),
            ]
            .concat(),
        );
        unsigned_attrs_implicit = der_tlv(0xa1, &tsp_attr);
    }

    let alg_id_digest = der_tlv(
        0x30,
        &[encode_oid_tlv(digest_oid)?, vec![0x05, 0x00]].concat(),
    );
    let alg_id_sig = der_tlv(
        0x30,
        &[encode_oid_tlv(&signer_cert.sign_alg_oid)?, vec![0x05, 0x00]].concat(),
    );

    // IssuerAndSerialNumber
    let sid_ias = der_tlv(
        0x30,
        &[
            signer_cert.issuer_dn_der.clone(),
            der_tlv(0x02, &signer_cert.serial_bytes),
        ]
        .concat(),
    );

    let mut signer_info_body = Vec::new();
    signer_info_body.extend_from_slice(&der_tlv(0x02, &[0x01])); // version = 1
    signer_info_body.extend_from_slice(&sid_ias);
    signer_info_body.extend_from_slice(&alg_id_digest);
    signer_info_body.extend_from_slice(&signed_attrs_implicit);
    signer_info_body.extend_from_slice(&alg_id_sig);
    signer_info_body.extend_from_slice(&der_tlv(0x04, &signature_bytes));
    signer_info_body.extend_from_slice(&unsigned_attrs_implicit);
    let signer_info = der_tlv(0x30, &signer_info_body);

    // Certificates [0] IMPLICIT
    let mut certs_concat = signer_cert.der.clone();
    for extra in extra_certs {
        if extra.der != signer_cert.der {
            certs_concat.extend_from_slice(&extra.der);
        }
    }
    let certs_implicit = der_tlv(0xa0, &certs_concat);

    let encap_content_info = der_tlv(0x30, &encode_oid_tlv("1.2.840.113549.1.7.1")?);
    let signed_data = der_tlv(
        0x30,
        &[
            der_tlv(0x02, &[0x01]),
            der_tlv(0x31, &alg_id_digest),
            encap_content_info,
            certs_implicit,
            der_tlv(0x31, &signer_info),
        ]
        .concat(),
    );

    Ok(der_tlv(
        0x30,
        &[
            encode_oid_tlv("1.2.840.113549.1.7.2")?,
            der_tlv(0xa0, &signed_data),
        ]
        .concat(),
    ))
}
