use base64::Engine as _;
use chrono::{DateTime, NaiveDate, NaiveDateTime, NaiveTime, Utc};
use ncanode_kalkan::ParsedCert;
use ncanode_types::{
    AppError, CertificateGender, CertificateKeyUsage, CertificateKeyUser, CertificateSubject,
};

/// Minimal ASN.1 TLV reader for X.509 DER parsing when `ncanode_kalkan` is in stub state.
#[derive(Clone, Copy)]
struct Tlv<'a> {
    tag: u8,
    value: &'a [u8],
    full: &'a [u8],
}

fn read_tlv(input: &[u8]) -> Result<(Tlv<'_>, &[u8]), AppError> {
    if input.len() < 2 {
        return Err(AppError::client("Truncated ASN.1 DER element"));
    }
    let tag = input[0];
    let b1 = input[1];
    let (hdr_len, val_len) = if (b1 & 0x80) == 0 {
        (2usize, b1 as usize)
    } else {
        let num_octets = (b1 & 0x7f) as usize;
        if num_octets == 0 || num_octets > 4 || input.len() < 2 + num_octets {
            return Err(AppError::client("Invalid ASN.1 DER length"));
        }
        let mut len = 0usize;
        for &b in &input[2..2 + num_octets] {
            len = (len << 8) | (b as usize);
        }
        (2 + num_octets, len)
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

fn decode_oid(bytes: &[u8]) -> Result<String, AppError> {
    if bytes.is_empty() {
        return Err(AppError::client("Empty OID"));
    }
    let first = bytes[0];
    let (arc0, arc1) = if first < 40 {
        (0u64, first as u64)
    } else if first < 80 {
        (1u64, (first - 40) as u64)
    } else {
        (2u64, (first - 80) as u64)
    };
    let mut out = format!("{arc0}.{arc1}");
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

fn decode_asn1_string(tlv: Tlv<'_>) -> String {
    match tlv.tag {
        0x1e => {
            // BMPString (UTF-16BE)
            let units: Vec<u16> = tlv
                .value
                .as_chunks::<2>()
                .0
                .iter()
                .copied()
                .map(u16::from_be_bytes)
                .collect();
            String::from_utf16_lossy(&units)
        }
        _ => String::from_utf8_lossy(tlv.value).into_owned(),
    }
}

fn parse_asn1_time(tlv: Tlv<'_>) -> Result<DateTime<Utc>, AppError> {
    let s = std::str::from_utf8(tlv.value)
        .map_err(|_| AppError::client("Invalid ASN.1 time encoding"))?;
    let s = s.strip_suffix('Z').unwrap_or(s);
    // Strip fractional seconds if present
    let s = s.split('.').next().unwrap_or(s);
    match tlv.tag {
        0x17 => {
            // UTCTime: YYMMDDHHMMSS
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
                    .map_err(|_| AppError::client("Invalid UTCTime second"))?
            } else {
                0
            };
            let date = NaiveDate::from_ymd_opt(year, month, day)
                .ok_or_else(|| AppError::client("Out-of-range UTCTime date"))?;
            let time = NaiveTime::from_hms_opt(hour, min, sec)
                .ok_or_else(|| AppError::client("Out-of-range UTCTime time"))?;
            Ok(NaiveDateTime::new(date, time).and_utc())
        }
        0x18 => {
            // GeneralizedTime: YYYYMMDDHHMMSS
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
                .map_err(|_| AppError::client("Invalid GeneralizedTime minute"))?;
            let sec: u32 = if s.len() >= 14 {
                s[12..14]
                    .parse()
                    .map_err(|_| AppError::client("Invalid GeneralizedTime second"))?
            } else {
                0
            };
            let date = NaiveDate::from_ymd_opt(year, month, day)
                .ok_or_else(|| AppError::client("Out-of-range GeneralizedTime date"))?;
            let time = NaiveTime::from_hms_opt(hour, min, sec)
                .ok_or_else(|| AppError::client("Out-of-range GeneralizedTime time"))?;
            Ok(NaiveDateTime::new(date, time).and_utc())
        }
        _ => Err(AppError::client("Unexpected ASN.1 time tag")),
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

fn parse_name_subject(name_value: &[u8]) -> CertificateSubject {
    let mut subj = CertificateSubject::default();
    let mut rdn_parts: Vec<String> = Vec::new();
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
                let attr_name = match oid.as_str() {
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
                        let upper = text.to_ascii_uppercase();
                        if upper == "M" {
                            subj.gender = Some(CertificateGender::MALE);
                        } else if upper == "F" {
                            subj.gender = Some(CertificateGender::FEMALE);
                        }
                        "GENDER"
                    }
                    _ => "OID",
                };
                if attr_name != "OID" {
                    rdn_parts.push(format!("{attr_name}={text}"));
                } else {
                    rdn_parts.push(format!("{oid}={text}"));
                }
            }
        }
    }
    rdn_parts.reverse();
    subj.dn = Some(rdn_parts.join(", "));
    subj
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

#[allow(clippy::type_complexity)]
fn parse_extensions(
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
        let Ok((oid_tlv, mut ext_rem)) = read_tlv(ext.value) else {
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
            // critical BOOLEAN
            ext_rem = after_next;
            let Ok((oct_tlv, _)) = read_tlv(ext_rem) else {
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
                // KeyUsage ::= BIT STRING
                if let Ok((bs, _)) = read_tlv(ext_val)
                    && bs.tag == 0x03
                    && bs.value.len() >= 2
                {
                    let b0 = bs.value[1];
                    let digital_signature = (b0 & 0x80) != 0;
                    let non_repudiation = (b0 & 0x40) != 0;
                    let key_encipherment = (b0 & 0x20) != 0;
                    let key_agreement = (b0 & 0x08) != 0;
                    if non_repudiation || (digital_signature && !key_encipherment && !key_agreement)
                    {
                        key_usage = CertificateKeyUsage::SIGN;
                    } else if digital_signature || key_encipherment || key_agreement {
                        key_usage = CertificateKeyUsage::AUTH;
                    }
                }
            }
            "2.5.29.37" => {
                // ExtKeyUsageSyntax ::= SEQUENCE OF KeyPurposeId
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
                // CRLDistributionPoints: scan for uniformResourceIdentifier [6] IMPLICIT IA5String (0x86)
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

pub fn parse_cert_der_fallback(der_bytes: &[u8]) -> Result<ParsedCert, AppError> {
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
    if sig_alg_tlv.tag != 0x30 {
        return Err(AppError::client("Invalid signatureAlgorithm SEQUENCE"));
    }
    let (sig_oid_tlv, _) = read_tlv(sig_alg_tlv.value)?;
    if sig_oid_tlv.tag != 0x06 {
        return Err(AppError::client("Invalid signatureAlgorithm OID"));
    }
    let sign_alg_oid = decode_oid(sig_oid_tlv.value)?;
    let sign_alg_name = sign_alg_name_from_oid(&sign_alg_oid);

    let (sig_val_tlv, _) = read_tlv(rem2)?;
    if sig_val_tlv.tag != 0x03 || sig_val_tlv.value.is_empty() {
        return Err(AppError::client("Invalid certificate signature BIT STRING"));
    }
    let signature_bytes = sig_val_tlv.value[1..].to_vec();

    // Parse TBSCertificate
    let mut tbs_rem = tbs_tlv.value;
    let (first_tbs, next_tbs) = read_tlv(tbs_rem)?;
    let (serial_tlv, after_serial) = if first_tbs.tag == 0xa0 {
        read_tlv(next_tbs)?
    } else {
        (first_tbs, next_tbs)
    };
    if serial_tlv.tag != 0x02 {
        return Err(AppError::client("Invalid certificate serialNumber"));
    }
    let serial_bytes = serial_tlv.value.to_vec();
    let serial_hex = format_serial_hex(&serial_bytes);

    let (_inner_sig, after_inner_sig) = read_tlv(after_serial)?;
    let (issuer_tlv, after_issuer) = read_tlv(after_inner_sig)?;
    if issuer_tlv.tag != 0x30 {
        return Err(AppError::client("Invalid issuer Name"));
    }
    let issuer_dn_der = issuer_tlv.full.to_vec();
    let issuer = parse_name_subject(issuer_tlv.value);

    let (validity_tlv, after_validity) = read_tlv(after_issuer)?;
    if validity_tlv.tag != 0x30 {
        return Err(AppError::client("Invalid Validity SEQUENCE"));
    }
    let (nb_tlv, val_rem) = read_tlv(validity_tlv.value)?;
    let (na_tlv, _) = read_tlv(val_rem)?;
    let not_before = parse_asn1_time(nb_tlv)?;
    let not_after = parse_asn1_time(na_tlv)?;

    let (subject_tlv, after_subject) = read_tlv(after_validity)?;
    if subject_tlv.tag != 0x30 {
        return Err(AppError::client("Invalid subject Name"));
    }
    let subject_dn_der = subject_tlv.full.to_vec();
    let subject = parse_name_subject(subject_tlv.value);

    let (spki_tlv, after_spki) = read_tlv(after_subject)?;
    if spki_tlv.tag != 0x30 {
        return Err(AppError::client("Invalid SubjectPublicKeyInfo"));
    }
    let spki_der = spki_tlv.full.to_vec();

    tbs_rem = after_spki;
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
            ) = parse_extensions(opt_tlv.value);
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

pub fn decode_cert_input_bytes(raw: &[u8]) -> Result<Vec<u8>, AppError> {
    let trimmed = raw
        .iter()
        .copied()
        .skip_while(|b| b.is_ascii_whitespace())
        .collect::<Vec<u8>>();
    if trimmed.is_empty() {
        return Err(AppError::client("Empty certificate input"));
    }
    if trimmed.starts_with(b"-----BEGIN") {
        let text = std::str::from_utf8(&trimmed)
            .map_err(|_| AppError::client("Invalid PEM UTF-8 certificate"))?;
        let b64: String = text
            .lines()
            .filter(|line| !line.trim_start().starts_with("-----"))
            .flat_map(|line| line.chars().filter(|c| !c.is_whitespace()))
            .collect();
        return base64::engine::general_purpose::STANDARD
            .decode(b64)
            .map_err(|e| AppError::client(format!("Invalid PEM Base64 certificate: {e}")));
    }
    if trimmed[0] == 0x30 {
        return Ok(trimmed);
    }
    let clean: String = std::str::from_utf8(&trimmed)
        .map_err(|_| AppError::client("Invalid certificate encoding"))?
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    base64::engine::general_purpose::STANDARD
        .decode(clean)
        .map_err(|e| AppError::client(format!("Invalid Base64 certificate: {e}")))
}

pub fn parse_cert_any(raw: &[u8]) -> Result<ParsedCert, AppError> {
    let der = decode_cert_input_bytes(raw)?;
    match ncanode_kalkan::parse_x509_der(&der) {
        Ok(cert) => Ok(cert),
        Err(err) => {
            if err.to_string().contains("pending implementation") {
                parse_cert_der_fallback(&der)
            } else {
                Err(err)
            }
        }
    }
}

/// Inspects SubjectPublicKeyInfo DER to see if it specifies GOST R 34.10-2015-256 vs 512.
pub fn detect_gost2015_sign_oid_from_spki(spki_der: &[u8]) -> &'static str {
    // OID 1.2.398.3.10.1.1.2.3.1 = 2a 83 0e 03 0a 01 01 02 03 01
    // OID 1.2.398.3.10.1.1.2.2 (256-bit pubkey/curve) = 2a 83 0e 03 0a 01 01 02 02
    const OID_2015_256_SIG: &[u8] = &[
        0x06, 0x0a, 0x2a, 0x83, 0x0e, 0x03, 0x0a, 0x01, 0x01, 0x02, 0x03, 0x01,
    ];
    if spki_der
        .windows(OID_2015_256_SIG.len())
        .any(|w| w == OID_2015_256_SIG)
    {
        return "1.2.398.3.10.1.1.2.3.1";
    }
    // Check BIT STRING public key size: 256-bit uncompressed GOST point is ~66-70 bytes, 512-bit is ~130-134 bytes
    if spki_der.len() < 120 {
        return "1.2.398.3.10.1.1.2.3.1";
    }
    "1.2.398.3.10.1.1.2.3.2"
}
