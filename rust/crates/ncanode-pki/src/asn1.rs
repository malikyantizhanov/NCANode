//! Streaming zero-allocation ASN.1 DER cursor, DER builders, time parsers, and X.509 helpers.

use std::borrow::Cow;

use base64::Engine as _;
use chrono::{DateTime, FixedOffset, NaiveDate, NaiveDateTime, NaiveTime, TimeZone, Utc};
use der::Encode as _;
use der::asn1::ObjectIdentifier;
use ncanode_kalkan::ParsedCert;
use ncanode_types::{
    AppError, CertificateGender, CertificateKeyUsage, CertificateKeyUser, CertificateSubject,
};

pub const TAG_BOOLEAN: u8 = 0x01;
pub const TAG_INTEGER: u8 = 0x02;
pub const TAG_BIT_STRING: u8 = 0x03;
pub const TAG_OCTET_STRING: u8 = 0x04;
pub const TAG_NULL: u8 = 0x05;
pub const TAG_OID: u8 = 0x06;
pub const TAG_ENUMERATED: u8 = 0x0A;
pub const TAG_UTF8_STRING: u8 = 0x0C;
pub const TAG_NUMERIC_STRING: u8 = 0x12;
pub const TAG_PRINTABLE_STRING: u8 = 0x13;
pub const TAG_T61_STRING: u8 = 0x14;
pub const TAG_IA5_STRING: u8 = 0x16;
pub const TAG_UTC_TIME: u8 = 0x17;
pub const TAG_GENERALIZED_TIME: u8 = 0x18;
pub const TAG_UNIVERSAL_STRING: u8 = 0x1C;
pub const TAG_BMP_STRING: u8 = 0x1E;
pub const TAG_SEQUENCE: u8 = 0x30;
pub const TAG_SET: u8 = 0x31;

/// Borrowed ASN.1 DER Tag-Length-Value element.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tlv<'a> {
    pub tag: u8,
    pub value: &'a [u8],
    pub full: &'a [u8],
}

/// Zero-allocation streaming cursor over ASN.1 DER/BER definite-length bytes.
#[derive(Debug, Clone, Copy)]
pub struct DerCursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> DerCursor<'a> {
    #[inline]
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.pos >= self.buf.len()
    }

    #[inline]
    pub fn remaining(&self) -> &'a [u8] {
        &self.buf[self.pos..]
    }

    #[inline]
    pub fn peek_tag(&self) -> Option<u8> {
        self.buf.get(self.pos).copied()
    }

    #[inline]
    pub fn next_tlv(&mut self) -> Result<Tlv<'a>, AppError> {
        let start = self.pos;
        let tag = *self
            .buf
            .get(self.pos)
            .ok_or_else(|| AppError::client("Unexpected EOF reading ASN.1 tag"))?;
        self.pos += 1;

        let len_first = *self
            .buf
            .get(self.pos)
            .ok_or_else(|| AppError::client("Unexpected EOF reading ASN.1 length"))?;
        self.pos += 1;

        let len: usize = if (len_first & 0x80) == 0 {
            len_first as usize
        } else {
            let num_octets = (len_first & 0x7F) as usize;
            if num_octets == 0 {
                return Err(AppError::client(
                    "Indefinite ASN.1 length is not valid in DER",
                ));
            }
            if num_octets > std::mem::size_of::<usize>() {
                return Err(AppError::client("ASN.1 length exceeds usize capacity"));
            }
            if self.pos + num_octets > self.buf.len() {
                return Err(AppError::client("Unexpected EOF reading ASN.1 long length"));
            }
            let mut acc: usize = 0;
            for &b in &self.buf[self.pos..self.pos + num_octets] {
                acc = (acc << 8) | (b as usize);
            }
            self.pos += num_octets;
            acc
        };

        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| AppError::client("ASN.1 element length overflow"))?;
        if end > self.buf.len() {
            return Err(AppError::client(
                "Truncated ASN.1 element: value exceeds input buffer",
            ));
        }

        let value = &self.buf[self.pos..end];
        let full = &self.buf[start..end];
        self.pos = end;
        Ok(Tlv { tag, value, full })
    }

    #[inline]
    pub fn next_expected(&mut self, expected_tag: u8) -> Result<Tlv<'a>, AppError> {
        let tlv = self.next_tlv()?;
        if tlv.tag != expected_tag {
            return Err(AppError::client(format!(
                "Unexpected ASN.1 tag 0x{:02x} (expected 0x{:02x})",
                tlv.tag, expected_tag
            )));
        }
        Ok(tlv)
    }
}

/// Parses a single top-level DER TLV element and rejects trailing non-empty garbage if `strict_eof` is set.
#[inline]
pub fn read_single_tlv(bytes: &[u8], strict_eof: bool) -> Result<Tlv<'_>, AppError> {
    let mut cur = DerCursor::new(bytes);
    let tlv = cur.next_tlv()?;
    if strict_eof && !cur.is_empty() {
        return Err(AppError::client("Trailing bytes after ASN.1 root element"));
    }
    Ok(tlv)
}

/// Decodes an ASN.1 OID value body (without tag/len) into dotted-decimal string.
pub fn decode_oid(value: &[u8]) -> Result<String, AppError> {
    ObjectIdentifier::from_bytes(value)
        .map(|oid| oid.to_string())
        .map_err(|e| AppError::client(format!("Invalid ASN.1 OID: {e}")))
}

/// Encodes a dotted-decimal OID string as a full DER TLV (`0x06 ...`).
pub fn encode_oid_tlv(oid_str: &str) -> Result<Vec<u8>, AppError> {
    let oid = ObjectIdentifier::new(oid_str)
        .map_err(|e| AppError::client(format!("Invalid OID '{oid_str}': {e}")))?;
    oid.to_der()
        .map_err(|e| AppError::client(format!("Failed to encode OID '{oid_str}': {e}")))
}

/// Encodes an ASN.1 `AlgorithmIdentifier` with `NULL` parameters (`SEQUENCE { OID, NULL }`).
pub fn encode_alg_id_with_null(oid_str: &str) -> Result<Vec<u8>, AppError> {
    let oid_der = encode_oid_tlv(oid_str)?;
    let null_der = [TAG_NULL, 0x00];
    Ok(encode_sequence(&[&oid_der, &null_der]))
}

/// Encodes a DER length into `out`.
pub fn push_der_len(out: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let be = len.to_be_bytes();
        let first_nz = be
            .iter()
            .position(|&b| b != 0)
            .unwrap_or(be.len() - 1);
        let octets = &be[first_nz..];
        out.push(0x80 | (octets.len() as u8));
        out.extend_from_slice(octets);
    }
}

/// Encodes `(tag, content)` into a DER TLV `Vec<u8>`.
pub fn encode_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 5 + content.len());
    out.push(tag);
    push_der_len(&mut out, content.len());
    out.extend_from_slice(content);
    out
}

/// Encodes a DER `SEQUENCE` concatenating pre-encoded child TLVs.
pub fn encode_sequence(children: &[&[u8]]) -> Vec<u8> {
    let total_len: usize = children.iter().map(|c| c.len()).sum();
    let mut out = Vec::with_capacity(1 + 5 + total_len);
    out.push(TAG_SEQUENCE);
    push_der_len(&mut out, total_len);
    for c in children {
        out.extend_from_slice(c);
    }
    out
}

/// Encodes a DER `OCTET STRING` (`0x04`).
pub fn encode_octet_string(bytes: &[u8]) -> Vec<u8> {
    encode_tlv(TAG_OCTET_STRING, bytes)
}

/// Encodes a DER `BOOLEAN` (`0x01 0x01 0xFF` or `0x01 0x01 0x00`).
pub fn encode_boolean(val: bool) -> [u8; 3] {
    [TAG_BOOLEAN, 0x01, if val { 0xFF } else { 0x00 }]
}

/// Strips leading `0x00` bytes from an unsigned big-endian integer representation.
/// Zero (`0`) normalizes to `&[]`, `1` to `&[1]`, `128` (`[0x00, 0x80]`) to `&[0x80]`.
#[inline]
pub fn normalize_serial_bytes(bytes: &[u8]) -> &[u8] {
    let first_nz = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
    &bytes[first_nz..]
}

/// Compares two normalized (leading-zero-stripped) unsigned big-endian serial slices
/// in exact `BigInteger` numerical order without heap allocation.
#[inline]
pub fn cmp_normalized_serial(a: &[u8], b: &[u8]) -> std::cmp::Ordering {
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}

/// Encodes an unsigned big-endian integer (whether already padded or unpadded) as minimal DER `INTEGER`.
pub fn encode_der_uint(unsigned_be: &[u8]) -> Vec<u8> {
    let stripped = normalize_serial_bytes(unsigned_be);
    if stripped.is_empty() {
        return vec![TAG_INTEGER, 0x01, 0x00];
    }
    let needs_leading_zero = (stripped[0] & 0x80) != 0;
    let body_len = stripped.len() + usize::from(needs_leading_zero);
    let mut out = Vec::with_capacity(2 + body_len);
    out.push(TAG_INTEGER);
    push_der_len(&mut out, body_len);
    if needs_leading_zero {
        out.push(0x00);
    }
    out.extend_from_slice(stripped);
    out
}

/// Canonicalizes signed two's-complement bytes (matching Java `BigInteger.toByteArray()`).
pub fn minimal_twos_complement(raw: &[u8]) -> &[u8] {
    if raw.is_empty() {
        return &[0];
    }
    let mut i = 0;
    while i + 1 < raw.len() {
        if (raw[i] == 0x00 && (raw[i + 1] & 0x80) == 0)
            || (raw[i] == 0xFF && (raw[i + 1] & 0x80) != 0)
        {
            i += 1;
        } else {
            break;
        }
    }
    &raw[i..]
}

/// Decodes PEM armor (first block) if `bytes` begins with `-----BEGIN `, otherwise borrows `bytes` as DER.
pub fn decode_pem_or_der(bytes: &[u8]) -> Result<Cow<'_, [u8]>, AppError> {
    let trimmed = trim_ascii_whitespace(bytes);
    if trimmed.is_empty() {
        return Err(AppError::client("Empty ASN.1 / PEM input"));
    }
    if trimmed.starts_with(b"-----BEGIN ") {
        let text = std::str::from_utf8(trimmed)
            .map_err(|_| AppError::client("Invalid UTF-8 in PEM input"))?;
        let first = extract_pem_blocks(text)?
            .into_iter()
            .next()
            .ok_or_else(|| AppError::client("No PEM block found"))?;
        Ok(Cow::Owned(first))
    } else {
        Ok(Cow::Borrowed(bytes))
    }
}

/// Extracts all PEM blocks if PEM-armored, otherwise returns `vec![bytes.to_vec()]`.
pub fn decode_all_pem_or_der(bytes: &[u8]) -> Result<Vec<Vec<u8>>, AppError> {
    let trimmed = trim_ascii_whitespace(bytes);
    if trimmed.is_empty() {
        return Err(AppError::client("Empty certificate input"));
    }
    if trimmed.starts_with(b"-----BEGIN ") {
        let text = std::str::from_utf8(trimmed)
            .map_err(|_| AppError::client("Invalid UTF-8 in PEM input"))?;
        let blocks = extract_pem_blocks(text)?;
        if blocks.is_empty() {
            return Err(AppError::client("No PEM block found"));
        }
        Ok(blocks)
    } else {
        Ok(vec![bytes.to_vec()])
    }
}

fn extract_pem_blocks(text: &str) -> Result<Vec<Vec<u8>>, AppError> {
    let mut blocks = Vec::new();
    let mut in_block = false;
    let mut b64_buf = String::new();

    for line in text.lines() {
        let line = line.trim();
        if line.starts_with("-----BEGIN ") && line.ends_with("-----") {
            in_block = true;
            b64_buf.clear();
        } else if line.starts_with("-----END ") && line.ends_with("-----") {
            if in_block {
                let der = base64::engine::general_purpose::STANDARD
                    .decode(&b64_buf)
                    .map_err(|e| AppError::client(format!("Invalid Base64 inside PEM: {e}")))?;
                blocks.push(der);
                in_block = false;
                b64_buf.clear();
            }
        } else if in_block {
            for ch in line.chars() {
                if !ch.is_ascii_whitespace() {
                    b64_buf.push(ch);
                }
            }
        }
    }

    if in_block {
        return Err(AppError::client("Unterminated PEM block"));
    }
    Ok(blocks)
}

#[inline]
fn trim_ascii_whitespace(mut bytes: &[u8]) -> &[u8] {
    while let Some((&first, rest)) = bytes.split_first() {
        if first.is_ascii_whitespace() {
            bytes = rest;
        } else {
            break;
        }
    }
    while let Some((&last, rest)) = bytes.split_last() {
        if last.is_ascii_whitespace() {
            bytes = rest;
        } else {
            break;
        }
    }
    bytes
}

/// Parses ASN.1 `Time` (`UTCTime` `0x17` or `GeneralizedTime` `0x18`) into `DateTime<Utc>`.
pub fn parse_asn1_time(tlv: Tlv<'_>) -> Result<DateTime<Utc>, AppError> {
    let s = std::str::from_utf8(tlv.value)
        .map_err(|_| AppError::client("Invalid UTF-8 in ASN.1 Time"))?;

    match tlv.tag {
        TAG_UTC_TIME => parse_utc_time_str(s),
        TAG_GENERALIZED_TIME => parse_generalized_time_str(s),
        other => Err(AppError::client(format!(
            "Invalid ASN.1 Time tag 0x{other:02x}"
        ))),
    }
}

fn parse_utc_time_str(s: &str) -> Result<DateTime<Utc>, AppError> {
    if s.len() < 11 {
        return Err(AppError::client(format!("Malformed UTCTime: '{s}'")));
    }
    let yy: i32 = parse_digits(&s[0..2])?;
    let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
    let month: u32 = parse_digits(&s[2..4])?;
    let day: u32 = parse_digits(&s[4..6])?;
    let hour: u32 = parse_digits(&s[6..8])?;
    let minute: u32 = parse_digits(&s[8..10])?;

    let rest = &s[10..];
    let (second, tz_part) = if rest.starts_with('Z')
        || rest.starts_with('+')
        || rest.starts_with('-')
    {
        (0u32, rest)
    } else if rest.len() >= 3 {
        (parse_digits(&rest[0..2])?, &rest[2..])
    } else {
        return Err(AppError::client(format!("Malformed UTCTime tail: '{s}'")));
    };

    build_datetime(year, month, day, hour, minute, second, 0, tz_part)
}

fn parse_generalized_time_str(s: &str) -> Result<DateTime<Utc>, AppError> {
    if s.len() < 13 {
        return Err(AppError::client(format!(
            "Malformed GeneralizedTime: '{s}'"
        )));
    }
    let year: i32 = parse_digits(&s[0..4])?;
    let month: u32 = parse_digits(&s[4..6])?;
    let day: u32 = parse_digits(&s[6..8])?;
    let hour: u32 = parse_digits(&s[8..10])?;
    let minute: u32 = parse_digits(&s[10..12])?;

    let mut rest = &s[12..];
    let second: u32 = if rest.len() >= 2 && rest.as_bytes()[0].is_ascii_digit() {
        let sec = parse_digits(&rest[0..2])?;
        rest = &rest[2..];
        sec
    } else {
        0
    };

    let mut nanos: u32 = 0;
    if let Some(after_dot) = rest.strip_prefix('.').or_else(|| rest.strip_prefix(',')) {
        let frac_len = after_dot
            .bytes()
            .take_while(|b| b.is_ascii_digit())
            .count();
        if frac_len == 0 {
            return Err(AppError::client(format!(
                "Empty fractional seconds in GeneralizedTime: '{s}'"
            )));
        }
        let frac_digits = &after_dot[..frac_len];
        let mut padded = [b'0'; 9];
        let copy_len = frac_digits.len().min(9);
        padded[..copy_len].copy_from_slice(&frac_digits.as_bytes()[..copy_len]);
        let padded_str = std::str::from_utf8(&padded).unwrap_or("000000000");
        nanos = parse_digits(padded_str)?;
        rest = &after_dot[frac_len..];
    }

    build_datetime(year, month, day, hour, minute, second, nanos, rest)
}

#[allow(clippy::too_many_arguments)]
fn build_datetime(
    year: i32,
    month: u32,
    day: u32,
    hour: u32,
    minute: u32,
    second: u32,
    nanos: u32,
    tz_part: &str,
) -> Result<DateTime<Utc>, AppError> {
    let date = NaiveDate::from_ymd_opt(year, month, day)
        .ok_or_else(|| AppError::client("Invalid calendar date in ASN.1 Time"))?;
    let time = NaiveTime::from_hms_nano_opt(hour, minute, second, nanos)
        .ok_or_else(|| AppError::client("Invalid clock time in ASN.1 Time"))?;
    let naive = NaiveDateTime::new(date, time);

    if tz_part == "Z" {
        Ok(Utc.from_utc_datetime(&naive))
    } else if tz_part.len() == 5 && (tz_part.starts_with('+') || tz_part.starts_with('-')) {
        let sign = if tz_part.starts_with('+') { 1 } else { -1 };
        let tz_h: i32 = parse_digits(&tz_part[1..3])?;
        let tz_m: i32 = parse_digits(&tz_part[3..5])?;
        let offset_secs = sign * (tz_h * 3600 + tz_m * 60);
        let offset = FixedOffset::east_opt(offset_secs)
            .ok_or_else(|| AppError::client("Invalid timezone offset in ASN.1 Time"))?;
        offset
            .from_local_datetime(&naive)
            .single()
            .map(|dt| dt.with_timezone(&Utc))
            .ok_or_else(|| AppError::client("Ambiguous local time in ASN.1 Time"))
    } else {
        Err(AppError::client(format!(
            "Unsupported timezone suffix '{tz_part}' in ASN.1 Time"
        )))
    }
}

fn parse_digits<T: std::str::FromStr>(s: &str) -> Result<T, AppError> {
    if !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(AppError::client(format!("Expected ASCII digits, got '{s}'")));
    }
    s.parse::<T>()
        .map_err(|_| AppError::client(format!("Numeric overflow parsing '{s}'")))
}

/// Decodes an ASN.1 string value (`UTF8String`, `PrintableString`, `IA5String`, `BMPString`, etc.).
pub fn decode_asn1_string(tlv: Tlv<'_>) -> Result<String, AppError> {
    match tlv.tag {
        TAG_UTF8_STRING | TAG_PRINTABLE_STRING | TAG_IA5_STRING | TAG_NUMERIC_STRING => {
            std::str::from_utf8(tlv.value)
                .map(str::to_owned)
                .map_err(|_| AppError::client("Invalid UTF-8 in ASN.1 string"))
        }
        TAG_T61_STRING => Ok(tlv.value.iter().map(|&b| b as char).collect()),
        TAG_BMP_STRING => {
            let (pairs, rem) = tlv.value.as_chunks::<2>();
            if !rem.is_empty() {
                return Err(AppError::client("Invalid odd-length BMPString"));
            }
            let units: Vec<u16> = pairs
                .iter()
                .map(|&c| u16::from_be_bytes(c))
                .collect();
            String::from_utf16(&units).map_err(|_| AppError::client("Invalid UTF-16 in BMPString"))
        }
        TAG_UNIVERSAL_STRING => {
            let (quads, rem) = tlv.value.as_chunks::<4>();
            if !rem.is_empty() {
                return Err(AppError::client("Invalid UniversalString length"));
            }
            let mut out = String::with_capacity(quads.len());
            for &c in quads {
                let cp = u32::from_be_bytes(c);
                let ch = char::from_u32(cp)
                    .ok_or_else(|| AppError::client("Invalid codepoint in UniversalString"))?;
                out.push(ch);
            }
            Ok(out)
        }
        _ => Ok(format!("#{}", hex::encode(tlv.value))),
    }
}

/// Formats an X.509 `Name` DER `SEQUENCE` in Kalkan `X509Name.toString()` order (RDNs in ASN.1 order)
/// and populates `CertificateSubject` matching `CertificateWrapper.createCertificateSubjectFromDn`.
pub fn parse_x509_name(name_der: &[u8]) -> Result<(CertificateSubject, String), AppError> {
    let seq = read_single_tlv(name_der, true)?;
    if seq.tag != TAG_SEQUENCE {
        return Err(AppError::client("X.509 Name must be a SEQUENCE"));
    }

    let mut subject = CertificateSubject::default();
    let mut rdn_strings_rfc2253 = Vec::new();
    let mut rdn_strings_kalkan = Vec::new();

    let mut rdn_cur = DerCursor::new(seq.value);
    while !rdn_cur.is_empty() {
        let rdn_set = rdn_cur.next_expected(TAG_SET)?;
        let mut ava_cur = DerCursor::new(rdn_set.value);
        while !ava_cur.is_empty() {
            let ava = ava_cur.next_expected(TAG_SEQUENCE)?;
            let mut pair = DerCursor::new(ava.value);
            let oid_tlv = pair.next_expected(TAG_OID)?;
            let val_tlv = pair.next_tlv()?;
            let oid = decode_oid(oid_tlv.value)?;
            let val = decode_asn1_string(val_tlv)?;

            let (short_type, kalkan_type) = match oid.as_str() {
                "2.5.4.3" => {
                    subject.common_name = Some(val.clone());
                    ("CN", "CN")
                }
                "2.5.4.4" => {
                    subject.sur_name = Some(val.clone());
                    ("SURNAME", "SURNAME")
                }
                "2.5.4.5" => {
                    if let Some(stripped) = val.strip_prefix("BIN") {
                        subject.bin = Some(stripped.to_owned());
                    } else {
                        subject.iin = Some(val.strip_prefix("IIN").unwrap_or(&val).to_owned());
                    }
                    ("SERIALNUMBER", "SERIALNUMBER")
                }
                "2.5.4.6" => {
                    subject.country = Some(val.clone());
                    ("C", "C")
                }
                "2.5.4.7" => {
                    subject.locality = Some(val.clone());
                    ("L", "L")
                }
                "2.5.4.8" => {
                    subject.state = Some(val.clone());
                    ("ST", "ST")
                }
                "1.2.840.113549.1.9.1" => {
                    subject.email = Some(val.clone());
                    ("EMAILADDRESS", "E")
                }
                "2.5.4.10" => {
                    subject.organization = Some(val.clone());
                    ("O", "O")
                }
                "2.5.4.11" => {
                    subject.bin = Some(val.strip_prefix("BIN").unwrap_or(&val).to_owned());
                    ("OU", "OU")
                }
                "2.5.4.42" => {
                    subject.last_name = Some(val.clone());
                    ("GIVENNAME", "G")
                }
                "1.3.6.1.5.5.7.9.3" => {
                    if val.eq_ignore_ascii_case("M") || val.eq_ignore_ascii_case("MALE") {
                        subject.gender = Some(CertificateGender::MALE);
                    } else if val.eq_ignore_ascii_case("F") || val.eq_ignore_ascii_case("FEMALE") {
                        subject.gender = Some(CertificateGender::FEMALE);
                    }
                    ("GENDER", "GENDER")
                }
                _ => ("OID", "OID"),
            };

            let rfc_label = if short_type == "OID" {
                oid.as_str()
            } else {
                short_type
            };
            let kalkan_label = if kalkan_type == "OID" {
                oid.as_str()
            } else {
                kalkan_type
            };
            rdn_strings_rfc2253.push(format!("{rfc_label}={val}"));
            rdn_strings_kalkan.push(format!("{kalkan_label}={val}"));
        }
    }

    // X500Principal.toString() reverses RDN order per RFC 2253, whereas Kalkan X509Name.toString() keeps ASN.1 order.
    rdn_strings_rfc2253.reverse();
    subject.dn = Some(rdn_strings_rfc2253.join(", "));
    let kalkan_str = rdn_strings_kalkan.join(",");
    Ok((subject, kalkan_str))
}

/// Formats an X.509 `GeneralName` tagged TLV matching Kalkan's `GeneralName.toString()` (`"<tag>:<value>"`).
pub fn format_general_name_kalkan(gn_tlv: Tlv<'_>) -> Result<String, AppError> {
    let tag_no = gn_tlv.tag & 0x1F;
    match tag_no {
        1 | 2 | 6 => {
            let s = std::str::from_utf8(gn_tlv.value)
                .map_err(|_| AppError::client("Invalid IA5String in GeneralName"))?;
            Ok(format!("{tag_no}: {s}"))
        }
        4 => {
            // [4] EXPLICIT Name
            let name_tlv = read_single_tlv(gn_tlv.value, false)?;
            let (_, kalkan_name) = parse_x509_name(name_tlv.full)?;
            Ok(format!("4: {kalkan_name}"))
        }
        8 => {
            let oid = decode_oid(gn_tlv.value)?;
            Ok(format!("8: {oid}"))
        }
        _ => Ok(format!("{tag_no}: #{}", hex::encode(gn_tlv.value))),
    }
}

/// Extracts the raw public key bytes inside `SubjectPublicKeyInfo.subjectPublicKey BIT STRING`
/// (excluding the unused-bits prefix byte), as required by RFC 6960 `CertID.issuerKeyHash`.
pub fn extract_spki_public_key_bit_bytes(spki_der: &[u8]) -> Result<&[u8], AppError> {
    let spki_seq = read_single_tlv(spki_der, true)?;
    if spki_seq.tag != TAG_SEQUENCE {
        return Err(AppError::client("SubjectPublicKeyInfo is not a SEQUENCE"));
    }
    let mut cur = DerCursor::new(spki_seq.value);
    let _alg = cur.next_expected(TAG_SEQUENCE)?;
    let bit_str = cur.next_expected(TAG_BIT_STRING)?;
    if bit_str.value.is_empty() {
        return Err(AppError::client("Empty BIT STRING in SubjectPublicKeyInfo"));
    }
    Ok(&bit_str.value[1..])
}

/// Pure-Rust fallback X.509 DER parser producing `ParsedCert` when `ncanode-kalkan` is not yet wired.
pub fn parse_x509_der_fallback(der: &[u8]) -> Result<ParsedCert, AppError> {
    let cert_seq = read_single_tlv(der, false)?;
    if cert_seq.tag != TAG_SEQUENCE {
        return Err(AppError::client("X.509 Certificate must be a SEQUENCE"));
    }
    let canonical_der = cert_seq.full.to_vec();
    let mut cert_cur = DerCursor::new(cert_seq.value);

    let tbs_tlv = cert_cur.next_expected(TAG_SEQUENCE)?;
    let sig_alg_tlv = cert_cur.next_expected(TAG_SEQUENCE)?;
    let sig_bits_tlv = cert_cur.next_expected(TAG_BIT_STRING)?;
    if sig_bits_tlv.value.is_empty() {
        return Err(AppError::client("Empty X.509 signature BIT STRING"));
    }
    let signature_bytes = sig_bits_tlv.value[1..].to_vec();

    let mut sig_alg_cur = DerCursor::new(sig_alg_tlv.value);
    let sig_oid_tlv = sig_alg_cur.next_expected(TAG_OID)?;
    let sign_alg_oid = decode_oid(sig_oid_tlv.value)?;
    let sign_alg_name = sign_alg_name_from_oid(&sign_alg_oid);

    let mut tbs_cur = DerCursor::new(tbs_tlv.value);
    // Optional [0] EXPLICIT Version
    if tbs_cur.peek_tag() == Some(0xA0) {
        let _ver = tbs_cur.next_tlv()?;
    }

    let serial_tlv = tbs_cur.next_expected(TAG_INTEGER)?;
    let norm_serial = normalize_serial_bytes(serial_tlv.value);
    let serial_bytes = if norm_serial.is_empty() {
        vec![0]
    } else {
        norm_serial.to_vec()
    };
    let serial_hex_raw = hex::encode(&serial_bytes);
    let serial_hex = serial_hex_raw.trim_start_matches('0');
    let serial_hex = if serial_hex.is_empty() {
        "0".to_owned()
    } else {
        serial_hex.to_owned()
    };

    // signature AlgorithmIdentifier inside TBSCertificate
    let _tbs_sig_alg = tbs_cur.next_expected(TAG_SEQUENCE)?;

    // issuer Name
    let issuer_tlv = tbs_cur.next_expected(TAG_SEQUENCE)?;
    let (issuer, _) = parse_x509_name(issuer_tlv.full)?;

    // validity SEQUENCE { notBefore, notAfter }
    let validity_tlv = tbs_cur.next_expected(TAG_SEQUENCE)?;
    let mut val_cur = DerCursor::new(validity_tlv.value);
    let not_before = parse_asn1_time(val_cur.next_tlv()?)?;
    let not_after = parse_asn1_time(val_cur.next_tlv()?)?;

    // subject Name
    let subject_tlv = tbs_cur.next_expected(TAG_SEQUENCE)?;
    let (subject, _) = parse_x509_name(subject_tlv.full)?;

    // subjectPublicKeyInfo
    let spki_tlv = tbs_cur.next_expected(TAG_SEQUENCE)?;

    let mut key_usage = CertificateKeyUsage::UNKNOWN;
    let mut key_users = Vec::new();
    let mut crl_urls = Vec::new();
    let mut subject_key_id = None;
    let mut authority_key_id = None;

    while !tbs_cur.is_empty() {
        let extra = tbs_cur.next_tlv()?;
        // [3] EXPLICIT Extensions
        if extra.tag == 0xA3 {
            let exts_seq = read_single_tlv(extra.value, false)?;
            if exts_seq.tag == TAG_SEQUENCE {
                parse_cert_extensions(
                    exts_seq.value,
                    &mut key_usage,
                    &mut key_users,
                    &mut crl_urls,
                    &mut subject_key_id,
                    &mut authority_key_id,
                )?;
            }
        }
    }

    Ok(ParsedCert {
        der: canonical_der,
        tbs_der: tbs_tlv.full.to_vec(),
        serial_bytes,
        serial_hex,
        sign_alg_oid,
        sign_alg_name,
        not_before,
        not_after,
        subject_dn_der: subject_tlv.full.to_vec(),
        issuer_dn_der: issuer_tlv.full.to_vec(),
        subject,
        issuer,
        key_usage,
        key_users,
        spki_der: spki_tlv.full.to_vec(),
        signature_bytes,
        crl_urls,
        subject_key_id,
        authority_key_id,
    })
}

fn parse_cert_extensions(
    exts_bytes: &[u8],
    key_usage: &mut CertificateKeyUsage,
    key_users: &mut Vec<CertificateKeyUser>,
    crl_urls: &mut Vec<String>,
    subject_key_id: &mut Option<Vec<u8>>,
    authority_key_id: &mut Option<Vec<u8>>,
) -> Result<(), AppError> {
    let mut cur = DerCursor::new(exts_bytes);
    while !cur.is_empty() {
        let ext_seq = cur.next_expected(TAG_SEQUENCE)?;
        let mut ext_cur = DerCursor::new(ext_seq.value);
        let oid_tlv = ext_cur.next_expected(TAG_OID)?;
        let oid = decode_oid(oid_tlv.value)?;
        if ext_cur.peek_tag() == Some(TAG_BOOLEAN) {
            let _crit = ext_cur.next_tlv()?;
        }
        let val_oct = ext_cur.next_expected(TAG_OCTET_STRING)?;

        match oid.as_str() {
            // KeyUsage
            "2.5.29.15" => {
                if let Ok(bs) = read_single_tlv(val_oct.value, false)
                    && bs.tag == TAG_BIT_STRING
                    && bs.value.len() >= 2
                {
                    let b0 = bs.value[1];
                    let bit0 = (b0 & 0x80) != 0; // digitalSignature
                    let bit1 = (b0 & 0x40) != 0; // nonRepudiation / contentCommitment
                    let bit2 = (b0 & 0x20) != 0; // keyEncipherment
                    *key_usage = if bit0 && bit1 {
                        CertificateKeyUsage::SIGN
                    } else if bit0 && bit2 {
                        CertificateKeyUsage::AUTH
                    } else {
                        CertificateKeyUsage::UNKNOWN
                    };
                }
            }
            // SubjectKeyIdentifier
            "2.5.29.14" => {
                if let Ok(oct) = read_single_tlv(val_oct.value, false)
                    && oct.tag == TAG_OCTET_STRING
                {
                    *subject_key_id = Some(oct.value.to_vec());
                }
            }
            // AuthorityKeyIdentifier
            "2.5.29.35" => {
                if let Ok(seq) = read_single_tlv(val_oct.value, false)
                    && seq.tag == TAG_SEQUENCE
                {
                    let mut aki_cur = DerCursor::new(seq.value);
                    while !aki_cur.is_empty() {
                        let f = aki_cur.next_tlv()?;
                        // [0] IMPLICIT KeyIdentifier
                        if f.tag == 0x80 {
                            *authority_key_id = Some(f.value.to_vec());
                        }
                    }
                }
            }
            // ExtendedKeyUsage
            "2.5.29.37" => {
                if let Ok(seq) = read_single_tlv(val_oct.value, false)
                    && seq.tag == TAG_SEQUENCE
                {
                    let mut eku_cur = DerCursor::new(seq.value);
                    while !eku_cur.is_empty() {
                        let eku_oid_tlv = eku_cur.next_expected(TAG_OID)?;
                        let eku_oid = decode_oid(eku_oid_tlv.value)?;
                        if let Some(ku) = CertificateKeyUser::from_oid(&eku_oid)
                            && !key_users.contains(&ku)
                        {
                            key_users.push(ku);
                        }
                    }
                }
            }
            // CRLDistributionPoints
            "2.5.29.31" => {
                if let Ok(seq) = read_single_tlv(val_oct.value, false)
                    && seq.tag == TAG_SEQUENCE
                {
                    let mut dp_cur = DerCursor::new(seq.value);
                    while !dp_cur.is_empty() {
                        if let Ok(dp) = dp_cur.next_tlv()
                            && dp.tag == TAG_SEQUENCE
                        {
                            let mut f_cur = DerCursor::new(dp.value);
                            while !f_cur.is_empty() {
                                let f = f_cur.next_tlv()?;
                                // distributionPoint [0] EXPLICIT DistributionPointName
                                if f.tag == 0xA0
                                    && let Ok(dpn) = read_single_tlv(f.value, false)
                                    && dpn.tag == 0xA0
                                {
                                    // fullName [0] IMPLICIT GeneralNames
                                    let mut gn_cur = DerCursor::new(dpn.value);
                                    while !gn_cur.is_empty() {
                                        let gn = gn_cur.next_tlv()?;
                                        // uniformResourceIdentifier [6] IMPLICIT IA5String
                                        if gn.tag == 0x86
                                            && let Ok(url) = std::str::from_utf8(gn.value)
                                        {
                                            crl_urls.push(url.to_owned());
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }
    Ok(())
}

/// Checks if a certificate's `ExtendedKeyUsage` (`2.5.29.37`) contains `id-kp-timeStamping` (`1.3.6.1.5.5.7.3.8`)
/// and is marked critical (matching Kalkan `TSPUtil.validateCertificate`).
pub fn has_critical_timestamping_eku(cert_der: &[u8]) -> bool {
    let Ok(cert_seq) = read_single_tlv(cert_der, false) else {
        return false;
    };
    let mut cert_cur = DerCursor::new(cert_seq.value);
    let Ok(tbs_tlv) = cert_cur.next_expected(TAG_SEQUENCE) else {
        return false;
    };
    let mut tbs_cur = DerCursor::new(tbs_tlv.value);
    while !tbs_cur.is_empty() {
        let Ok(item) = tbs_cur.next_tlv() else {
            return false;
        };
        if item.tag == 0xA3 {
            let Ok(exts_seq) = read_single_tlv(item.value, false) else {
                return false;
            };
            let mut ext_cur = DerCursor::new(exts_seq.value);
            while !ext_cur.is_empty() {
                let Ok(ext_seq) = ext_cur.next_expected(TAG_SEQUENCE) else {
                    return false;
                };
                let mut inner = DerCursor::new(ext_seq.value);
                let Ok(oid_tlv) = inner.next_expected(TAG_OID) else {
                    continue;
                };
                let Ok(oid) = decode_oid(oid_tlv.value) else {
                    continue;
                };
                let mut critical = false;
                if inner.peek_tag() == Some(TAG_BOOLEAN)
                    && let Ok(b) = inner.next_tlv()
                {
                    critical = b.value.first().copied().unwrap_or(0) != 0;
                }
                let Ok(val_oct) = inner.next_expected(TAG_OCTET_STRING) else {
                    continue;
                };
                if oid == "2.5.29.37" {
                    if !critical {
                        return false;
                    }
                    let Ok(seq) = read_single_tlv(val_oct.value, false) else {
                        return false;
                    };
                    let mut eku_cur = DerCursor::new(seq.value);
                    while !eku_cur.is_empty() {
                        if let Ok(t) = eku_cur.next_expected(TAG_OID)
                            && decode_oid(t.value).ok().as_deref() == Some("1.3.6.1.5.5.7.3.8")
                        {
                            return true;
                        }
                    }
                    return false;
                }
            }
        }
    }
    false
}

pub fn sign_alg_name_from_oid(oid: &str) -> String {
    match oid {
        "1.2.840.113549.1.1.5" => "SHA1withRSA".to_owned(),
        "1.2.840.113549.1.1.11" => "SHA256withRSA".to_owned(),
        "1.2.840.113549.1.1.12" => "SHA384withRSA".to_owned(),
        "1.2.840.113549.1.1.13" => "SHA512withRSA".to_owned(),
        "1.2.840.10045.4.3.2" => "SHA256withECDSA".to_owned(),
        "1.2.840.10045.4.3.3" => "SHA384withECDSA".to_owned(),
        "1.2.840.10045.4.3.4" => "SHA512withECDSA".to_owned(),
        "1.2.398.3.10.1.1.1.2" | "1.2.643.2.2.3" => "ECGOST34310".to_owned(),
        "1.2.398.3.10.1.1.2.3.1" => "ECGOST3410-2015-256".to_owned(),
        "1.2.398.3.10.1.1.2.3.2" => "ECGOST3410-2015-512".to_owned(),
        other => other.to_owned(),
    }
}
