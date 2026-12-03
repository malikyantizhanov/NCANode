//! Safe ASN.1 DER/BER reader and canonical DER writer for CMS / PKCS#7 / X.509 / TSP / OCSP.

use chrono::{DateTime, NaiveDate, NaiveDateTime, NaiveTime, TimeZone, Utc};
use der::Encode as _;
use der::oid::ObjectIdentifier;
use ncanode_types::AppError;

pub const TAG_BOOLEAN: u8 = 0x01;
pub const TAG_INTEGER: u8 = 0x02;
pub const TAG_BIT_STRING: u8 = 0x03;
pub const TAG_OCTET_STRING: u8 = 0x04;
pub const TAG_CONSTRUCTED_OCTET_STRING: u8 = 0x24;
pub const TAG_NULL: u8 = 0x05;
pub const TAG_OID: u8 = 0x06;
pub const TAG_ENUMERATED: u8 = 0x0A;
pub const TAG_UTF8_STRING: u8 = 0x0C;
pub const TAG_PRINTABLE_STRING: u8 = 0x13;
pub const TAG_T61_STRING: u8 = 0x14;
pub const TAG_IA5_STRING: u8 = 0x16;
pub const TAG_UTC_TIME: u8 = 0x17;
pub const TAG_GENERALIZED_TIME: u8 = 0x18;
pub const TAG_UNIVERSAL_STRING: u8 = 0x1C;
pub const TAG_BMP_STRING: u8 = 0x1E;
pub const TAG_SEQUENCE: u8 = 0x30;
pub const TAG_SET: u8 = 0x31;

/// Parsed ASN.1 TLV view over a byte slice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tlv<'a> {
    pub tag: u8,
    pub value: &'a [u8],
    pub raw: &'a [u8],
    pub indefinite: bool,
}

impl<'a> Tlv<'a> {
    pub fn is_context_specific(&self) -> bool {
        (self.tag & 0xC0) == 0x80
    }

    pub fn is_constructed(&self) -> bool {
        (self.tag & 0x20) != 0
    }

    pub fn tag_number(&self) -> u8 {
        self.tag & 0x1F
    }

    /// Re-encodes a potentially BER/indefinite-length TLV into canonical definite-length DER
    /// if `indefinite` was true, otherwise returns `self.raw.to_vec()`.
    pub fn to_der_bytes(&self) -> Result<Vec<u8>, AppError> {
        if !self.indefinite {
            return Ok(self.raw.to_vec());
        }
        if self.tag == TAG_CONSTRUCTED_OCTET_STRING {
            let bytes = decode_octet_string_tlv(*self)?;
            return Ok(encode_octet_string(&bytes));
        }
        let children = parse_all_tlvs(self.value)?;
        let mut content = Vec::new();
        for child in children {
            content.extend_from_slice(&child.to_der_bytes()?);
        }
        Ok(encode_tlv(self.tag, &content))
    }
}

/// Reads a single TLV at the start of `input`, returning `(tlv, remainder)`.
/// Supports both definite-length DER and BER indefinite-length (`0x80` ... `0x00 0x00`).
pub fn read_tlv(input: &[u8]) -> Result<(Tlv<'_>, &[u8]), AppError> {
    if input.len() < 2 {
        return Err(AppError::client("Unexpected EOF reading ASN.1 TLV header"));
    }
    let tag = input[0];
    if (tag & 0x1F) == 0x1F {
        return Err(AppError::client(
            "High-tag-number ASN.1 form is not supported",
        ));
    }
    let len_byte = input[1];
    if len_byte == 0x80 {
        if (tag & 0x20) == 0 {
            return Err(AppError::client(
                "Indefinite length is invalid for primitive ASN.1 tag",
            ));
        }
        let content_end = find_indefinite_end(&input[2..], 0)?;
        let total_len = 2 + content_end + 2;
        let tlv = Tlv {
            tag,
            value: &input[2..2 + content_end],
            raw: &input[..total_len],
            indefinite: true,
        };
        return Ok((tlv, &input[total_len..]));
    }

    let (header_len, value_len) = if (len_byte & 0x80) == 0 {
        (2usize, len_byte as usize)
    } else {
        let num_octets = (len_byte & 0x7F) as usize;
        if num_octets == 0 || num_octets > 4 {
            return Err(AppError::client("Unsupported ASN.1 length byte count"));
        }
        if input.len() < 2 + num_octets {
            return Err(AppError::client("Unexpected EOF reading ASN.1 length"));
        }
        let mut len = 0usize;
        for &b in &input[2..2 + num_octets] {
            len = (len << 8) | (b as usize);
        }
        (2 + num_octets, len)
    };

    let total_len = header_len
        .checked_add(value_len)
        .ok_or_else(|| AppError::client("ASN.1 length overflow"))?;
    if input.len() < total_len {
        return Err(AppError::client("ASN.1 value exceeds input length"));
    }

    let tlv = Tlv {
        tag,
        value: &input[header_len..total_len],
        raw: &input[..total_len],
        indefinite: false,
    };
    Ok((tlv, &input[total_len..]))
}

fn find_indefinite_end(buf: &[u8], depth: usize) -> Result<usize, AppError> {
    if depth > 32 {
        return Err(AppError::client("ASN.1 nesting depth exceeded"));
    }
    let mut pos = 0usize;
    while pos < buf.len() {
        if pos + 2 <= buf.len() && buf[pos] == 0x00 && buf[pos + 1] == 0x00 {
            return Ok(pos);
        }
        if pos + 2 > buf.len() {
            return Err(AppError::client(
                "Unexpected EOF inside indefinite-length ASN.1",
            ));
        }
        let tag = buf[pos];
        let len_byte = buf[pos + 1];
        if len_byte == 0x80 {
            if (tag & 0x20) == 0 {
                return Err(AppError::client(
                    "Primitive tag with indefinite length inside BER",
                ));
            }
            let sub_end = find_indefinite_end(&buf[pos + 2..], depth + 1)?;
            pos += 2 + sub_end + 2;
        } else if (len_byte & 0x80) == 0 {
            let vlen = len_byte as usize;
            pos = pos
                .checked_add(2 + vlen)
                .ok_or_else(|| AppError::client("BER offset overflow"))?;
        } else {
            let n = (len_byte & 0x7F) as usize;
            if n == 0 || n > 4 || pos + 2 + n > buf.len() {
                return Err(AppError::client("Invalid length inside BER content"));
            }
            let mut vlen = 0usize;
            for &b in &buf[pos + 2..pos + 2 + n] {
                vlen = (vlen << 8) | (b as usize);
            }
            pos = pos
                .checked_add(2 + n + vlen)
                .ok_or_else(|| AppError::client("BER offset overflow"))?;
        }
        if pos > buf.len() {
            return Err(AppError::client("Element inside BER exceeds buffer"));
        }
    }
    Err(AppError::client(
        "Missing EOC (00 00) in indefinite-length ASN.1",
    ))
}

/// Parses a single top-level TLV, allowing only optional trailing `0x00` bytes (e.g. PDF `/Contents` padding).
pub fn read_top_tlv_allow_zero_padding(input: &[u8]) -> Result<Tlv<'_>, AppError> {
    let (tlv, rest) = read_tlv(input)?;
    if rest.iter().any(|&b| b != 0) {
        return Err(AppError::client(
            "Trailing non-zero bytes after CMS ContentInfo",
        ));
    }
    Ok(tlv)
}

/// Parses a single top-level TLV requiring no trailing bytes at all.
pub fn read_exact_tlv(input: &[u8]) -> Result<Tlv<'_>, AppError> {
    let (tlv, rest) = read_tlv(input)?;
    if !rest.is_empty() {
        return Err(AppError::client("Trailing bytes after ASN.1 element"));
    }
    Ok(tlv)
}

/// Parses all sequential TLVs inside `content`.
pub fn parse_all_tlvs(mut content: &[u8]) -> Result<Vec<Tlv<'_>>, AppError> {
    let mut items = Vec::new();
    while !content.is_empty() {
        let (tlv, rest) = read_tlv(content)?;
        items.push(tlv);
        content = rest;
    }
    Ok(items)
}

pub fn decode_oid_tlv(tlv: Tlv<'_>) -> Result<String, AppError> {
    if tlv.tag != TAG_OID {
        return Err(AppError::client(format!(
            "Expected ASN.1 OID (0x06), found 0x{:02X}",
            tlv.tag
        )));
    }
    let oid = ObjectIdentifier::from_bytes(tlv.value)
        .map_err(|e| AppError::client(format!("Invalid ASN.1 OID: {e}")))?;
    Ok(oid.to_string())
}

pub fn encode_oid(oid_str: &str) -> Result<Vec<u8>, AppError> {
    let oid: ObjectIdentifier = oid_str
        .parse()
        .map_err(|e| AppError::server(format!("Invalid OID '{oid_str}': {e}")))?;
    oid.to_der()
        .map_err(|e| AppError::server(format!("OID DER encode error: {e}")))
}

pub fn decode_octet_string_tlv(tlv: Tlv<'_>) -> Result<Vec<u8>, AppError> {
    if tlv.tag == TAG_OCTET_STRING {
        return Ok(tlv.value.to_vec());
    }
    if tlv.tag == TAG_CONSTRUCTED_OCTET_STRING {
        let parts = parse_all_tlvs(tlv.value)?;
        let mut out = Vec::new();
        for part in parts {
            out.extend_from_slice(&decode_octet_string_tlv(part)?);
        }
        return Ok(out);
    }
    Err(AppError::client(format!(
        "Expected ASN.1 OCTET STRING, found 0x{:02X}",
        tlv.tag
    )))
}

pub fn decode_bit_string_bytes(tlv: Tlv<'_>) -> Result<Vec<u8>, AppError> {
    if tlv.tag != TAG_BIT_STRING || tlv.value.is_empty() {
        return Err(AppError::client("Invalid ASN.1 BIT STRING"));
    }
    Ok(tlv.value[1..].to_vec())
}

pub fn decode_u32(tlv: Tlv<'_>) -> Result<u32, AppError> {
    if (tlv.tag != TAG_INTEGER && tlv.tag != TAG_ENUMERATED)
        || tlv.value.is_empty()
        || tlv.value.len() > 5
    {
        return Err(AppError::client("Invalid small ASN.1 INTEGER/ENUMERATED"));
    }
    let mut v = 0u32;
    for &b in tlv.value {
        v = (v << 8) | (b as u32);
    }
    Ok(v)
}

/// Normalizes a positive ASN.1 `INTEGER` value by stripping leading `0x00` sign padding bytes
/// (keeping `[0]` if the integer is zero) so serial numbers compare canonically regardless of leading zero.
pub fn canonical_serial_bytes(raw_int_value: &[u8]) -> Vec<u8> {
    let mut slice = raw_int_value;
    while slice.len() > 1 && slice[0] == 0x00 {
        slice = &slice[1..];
    }
    slice.to_vec()
}

/// Matches Java `BigInteger(raw_int_value).toString(16)` for positive serial numbers.
pub fn serial_bytes_to_hex(raw_int_value: &[u8]) -> String {
    let canon = canonical_serial_bytes(raw_int_value);
    let hex_full = hex::encode(&canon);
    let trimmed = hex_full.trim_start_matches('0');
    if trimmed.is_empty() {
        "0".to_string()
    } else {
        trimmed.to_string()
    }
}

pub fn decode_asn1_string(tlv: Tlv<'_>) -> Result<String, AppError> {
    match tlv.tag {
        TAG_UTF8_STRING | TAG_PRINTABLE_STRING | TAG_IA5_STRING | TAG_T61_STRING => {
            Ok(String::from_utf8_lossy(tlv.value).into_owned())
        }
        TAG_BMP_STRING => {
            if !tlv.value.len().is_multiple_of(2) {
                return Err(AppError::client("Invalid BMPString length"));
            }
            let units: Vec<u16> = tlv
                .value
                .as_chunks::<2>()
                .0
                .iter()
                .map(|&c| u16::from_be_bytes(c))
                .collect();
            Ok(String::from_utf16_lossy(&units))
        }
        TAG_UNIVERSAL_STRING => {
            if !tlv.value.len().is_multiple_of(4) {
                return Err(AppError::client("Invalid UniversalString length"));
            }
            let mut s = String::new();
            for &chunk in tlv.value.as_chunks::<4>().0 {
                let code = u32::from_be_bytes(chunk);
                if let Some(ch) = char::from_u32(code) {
                    s.push(ch);
                }
            }
            Ok(s)
        }
        other => Err(AppError::client(format!(
            "Unsupported ASN.1 string tag 0x{other:02X}"
        ))),
    }
}

pub fn decode_time_tlv(tlv: Tlv<'_>) -> Result<DateTime<Utc>, AppError> {
    let s = std::str::from_utf8(tlv.value).map_err(|_| AppError::client("Non-ASCII ASN.1 Time"))?;
    match tlv.tag {
        TAG_UTC_TIME => parse_utc_time_str(s),
        TAG_GENERALIZED_TIME => parse_generalized_time_str(s),
        other => Err(AppError::client(format!(
            "Expected UTCTime or GeneralizedTime, got 0x{other:02X}"
        ))),
    }
}

fn parse_utc_time_str(s: &str) -> Result<DateTime<Utc>, AppError> {
    let body = s
        .strip_suffix('Z')
        .ok_or_else(|| AppError::client("UTCTime missing trailing Z"))?;
    if body.len() != 10 && body.len() != 12 {
        return Err(AppError::client("Invalid UTCTime length"));
    }
    let yy: i32 = body[0..2]
        .parse()
        .map_err(|_| AppError::client("Invalid UTCTime year"))?;
    let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
    let month: u32 = body[2..4]
        .parse()
        .map_err(|_| AppError::client("Invalid UTCTime month"))?;
    let day: u32 = body[4..6]
        .parse()
        .map_err(|_| AppError::client("Invalid UTCTime day"))?;
    let hour: u32 = body[6..8]
        .parse()
        .map_err(|_| AppError::client("Invalid UTCTime hour"))?;
    let min: u32 = body[8..10]
        .parse()
        .map_err(|_| AppError::client("Invalid UTCTime minute"))?;
    let sec: u32 = if body.len() == 12 {
        body[10..12]
            .parse()
            .map_err(|_| AppError::client("Invalid UTCTime second"))?
    } else {
        0
    };
    build_utc_datetime(year, month, day, hour, min, sec, 0)
}

fn parse_generalized_time_str(s: &str) -> Result<DateTime<Utc>, AppError> {
    let body = s
        .strip_suffix('Z')
        .ok_or_else(|| AppError::client("GeneralizedTime missing trailing Z"))?;
    if body.len() < 14 {
        return Err(AppError::client("Invalid GeneralizedTime length"));
    }
    let year: i32 = body[0..4]
        .parse()
        .map_err(|_| AppError::client("Invalid GeneralizedTime year"))?;
    let month: u32 = body[4..6]
        .parse()
        .map_err(|_| AppError::client("Invalid GeneralizedTime month"))?;
    let day: u32 = body[6..8]
        .parse()
        .map_err(|_| AppError::client("Invalid GeneralizedTime day"))?;
    let hour: u32 = body[8..10]
        .parse()
        .map_err(|_| AppError::client("Invalid GeneralizedTime hour"))?;
    let min: u32 = body[10..12]
        .parse()
        .map_err(|_| AppError::client("Invalid GeneralizedTime minute"))?;
    let sec: u32 = body[12..14]
        .parse()
        .map_err(|_| AppError::client("Invalid GeneralizedTime second"))?;

    let mut nanos = 0u32;
    if body.len() > 14 {
        let frac = body[14..]
            .strip_prefix('.')
            .or_else(|| body[14..].strip_prefix(','))
            .ok_or_else(|| AppError::client("Invalid GeneralizedTime fraction"))?;
        if frac.is_empty() || !frac.bytes().all(|b| b.is_ascii_digit()) {
            return Err(AppError::client(
                "Invalid GeneralizedTime fractional digits",
            ));
        }
        let mut padded = frac.chars().take(9).collect::<String>();
        while padded.len() < 9 {
            padded.push('0');
        }
        nanos = padded
            .parse()
            .map_err(|_| AppError::client("Invalid GeneralizedTime nanos"))?;
    }

    build_utc_datetime(year, month, day, hour, min, sec, nanos)
}

fn build_utc_datetime(
    year: i32,
    month: u32,
    day: u32,
    hour: u32,
    min: u32,
    sec: u32,
    nanos: u32,
) -> Result<DateTime<Utc>, AppError> {
    let date = NaiveDate::from_ymd_opt(year, month, day)
        .ok_or_else(|| AppError::client("Invalid calendar date in ASN.1 Time"))?;
    let time = NaiveTime::from_hms_nano_opt(hour, min, sec, nanos)
        .ok_or_else(|| AppError::client("Invalid clock time in ASN.1 Time"))?;
    Ok(Utc.from_utc_datetime(&NaiveDateTime::new(date, time)))
}

// --- Canonical DER Encoders ---

pub fn encode_length(len: usize, out: &mut Vec<u8>) {
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let mut bytes = Vec::with_capacity(4);
        let mut n = len;
        while n > 0 {
            bytes.push((n & 0xFF) as u8);
            n >>= 8;
        }
        bytes.reverse();
        out.push(0x80 | (bytes.len() as u8));
        out.extend_from_slice(&bytes);
    }
}

pub fn encode_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + content.len());
    out.push(tag);
    encode_length(content.len(), &mut out);
    out.extend_from_slice(content);
    out
}

pub fn encode_sequence_parts(parts: &[Vec<u8>]) -> Vec<u8> {
    let total: usize = parts.iter().map(Vec::len).sum();
    let mut content = Vec::with_capacity(total);
    for p in parts {
        content.extend_from_slice(p);
    }
    encode_tlv(TAG_SEQUENCE, &content)
}

/// Encodes a DER `SET OF` (`0x31`) sorting elements lexicographically by DER bytes per X.690 §11.6
/// (matching `kz.gov.pki.kalkan.asn1.DERSet`).
pub fn encode_der_set_sorted(mut items: Vec<Vec<u8>>) -> Vec<u8> {
    items.sort();
    let total: usize = items.iter().map(Vec::len).sum();
    let mut content = Vec::with_capacity(total);
    for item in items {
        content.extend_from_slice(&item);
    }
    encode_tlv(TAG_SET, &content)
}

/// Encodes a context-specific `[tag_no]` IMPLICIT `SET OF` (`0xA0 | tag_no`) with DER-sorted elements.
pub fn encode_implicit_set_sorted(tag_no: u8, mut items: Vec<Vec<u8>>) -> Vec<u8> {
    items.sort();
    let total: usize = items.iter().map(Vec::len).sum();
    let mut content = Vec::with_capacity(total);
    for item in items {
        content.extend_from_slice(&item);
    }
    encode_tlv(0xA0 | (tag_no & 0x1F), &content)
}

/// Encodes a context-specific `[tag_no]` IMPLICIT constructed TLV preserving exact element order.
pub fn encode_implicit_constructed(tag_no: u8, items: &[Vec<u8>]) -> Vec<u8> {
    let total: usize = items.iter().map(Vec::len).sum();
    let mut content = Vec::with_capacity(total);
    for item in items {
        content.extend_from_slice(item);
    }
    encode_tlv(0xA0 | (tag_no & 0x1F), &content)
}

/// Encodes a context-specific `[tag_no]` EXPLICIT TLV (`0xA0 | tag_no` wrapping `inner_tlv`).
pub fn encode_explicit_tagged(tag_no: u8, inner_tlv: &[u8]) -> Vec<u8> {
    encode_tlv(0xA0 | (tag_no & 0x1F), inner_tlv)
}

pub fn encode_null() -> Vec<u8> {
    vec![TAG_NULL, 0x00]
}

pub fn encode_octet_string(bytes: &[u8]) -> Vec<u8> {
    encode_tlv(TAG_OCTET_STRING, bytes)
}

pub fn encode_enumerated(val: u8) -> Vec<u8> {
    vec![TAG_ENUMERATED, 0x01, val]
}

pub fn encode_integer_u32(val: u32) -> Vec<u8> {
    if val == 0 {
        return vec![TAG_INTEGER, 0x01, 0x00];
    }
    let be = val.to_be_bytes();
    let first_non_zero = be.iter().position(|&b| b != 0).unwrap_or(3);
    let slice = &be[first_non_zero..];
    let mut content = Vec::with_capacity(slice.len() + 1);
    if (slice[0] & 0x80) != 0 {
        content.push(0x00);
    }
    content.extend_from_slice(slice);
    encode_tlv(TAG_INTEGER, &content)
}

/// Encodes an unsigned positive ASN.1 `INTEGER` from big-endian bytes.
pub fn encode_positive_integer_bytes(bytes: &[u8]) -> Vec<u8> {
    let canon = canonical_serial_bytes(bytes);
    if canon.is_empty() || (canon.len() == 1 && canon[0] == 0) {
        return vec![TAG_INTEGER, 0x01, 0x00];
    }
    let mut content = Vec::with_capacity(canon.len() + 1);
    if (canon[0] & 0x80) != 0 {
        content.push(0x00);
    }
    content.extend_from_slice(&canon);
    encode_tlv(TAG_INTEGER, &content)
}

/// Encodes `cms.Time` (`UTCTime` for 1950..=2049, `GeneralizedTime` otherwise) matching Kalkan `Time(Date)`.
pub fn encode_cms_time(dt: DateTime<Utc>) -> Vec<u8> {
    use chrono::Datelike as _;
    let year = dt.year();
    if (1950..=2049).contains(&year) {
        let formatted = dt.format("%y%m%d%H%M%SZ").to_string();
        encode_tlv(TAG_UTC_TIME, formatted.as_bytes())
    } else {
        let formatted = dt.format("%Y%m%d%H%M%SZ").to_string();
        encode_tlv(TAG_GENERALIZED_TIME, formatted.as_bytes())
    }
}

/// Encodes an `AlgorithmIdentifier` (`SEQUENCE { OID, [NULL] }`).
pub fn encode_algorithm_identifier(oid: &str, include_null: bool) -> Result<Vec<u8>, AppError> {
    let oid_der = encode_oid(oid)?;
    if include_null {
        Ok(encode_sequence_parts(&[oid_der, encode_null()]))
    } else {
        Ok(encode_sequence_parts(&[oid_der]))
    }
}
