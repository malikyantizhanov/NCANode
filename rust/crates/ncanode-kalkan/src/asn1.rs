//! Lightweight, zero-panic BER and DER ASN.1 parser & DER encoder.
//! Supports definite-length DER as well as indefinite-length BER (`0x80 ... 0x00 0x00`)
//! and constructed `OCTET STRING`s (`0x24`) used inside PKCS#12 keystores.

use chrono::{DateTime, NaiveDate, NaiveDateTime, NaiveTime, Utc};

#[derive(Debug, Clone, Copy)]
pub struct Asn1Elem<'a> {
    pub tag: u8,
    pub value: &'a [u8],
    pub full: &'a [u8],
    pub indefinite: bool,
}

impl<'a> Asn1Elem<'a> {
    pub fn is_constructed(&self) -> bool {
        (self.tag & 0x20) != 0
    }

    pub fn is_context_specific(&self, num: u8) -> bool {
        (self.tag & 0xdf) == (0x80 | num)
    }

    pub fn children(&self) -> Result<Vec<Asn1Elem<'a>>, &'static str> {
        parse_all(self.value)
    }

    pub fn as_oid(&self) -> Result<String, &'static str> {
        if self.tag != 0x06 {
            return Err("expected ASN.1 OBJECT IDENTIFIER");
        }
        decode_oid(self.value)
    }

    pub fn as_integer_bytes(&self) -> Result<&'a [u8], &'static str> {
        if self.tag != 0x02 {
            return Err("expected ASN.1 INTEGER");
        }
        if self.value.is_empty() {
            return Err("empty ASN.1 INTEGER");
        }
        Ok(self.value)
    }

    pub fn as_u32(&self) -> Result<u32, &'static str> {
        let bytes = self.as_integer_bytes()?;
        if (bytes[0] & 0x80) != 0 {
            return Err("negative ASN.1 INTEGER");
        }
        let stripped = strip_leading_zeros(bytes);
        if stripped.len() > 4 {
            return Err("ASN.1 INTEGER overflow for u32");
        }
        let mut val = 0u32;
        for &b in stripped {
            val = (val << 8) | (b as u32);
        }
        Ok(val)
    }

    /// Extracts bytes from either primitive (`0x04`) or BER constructed (`0x24`) OCTET STRING.
    pub fn as_octet_bytes(&self) -> Result<Vec<u8>, &'static str> {
        if self.tag == 0x04 {
            return Ok(self.value.to_vec());
        }
        if self.tag == 0x24 {
            let mut out = Vec::new();
            collect_octet_chunks(self.value, &mut out)?;
            return Ok(out);
        }
        Err("expected ASN.1 OCTET STRING")
    }

    /// Extracts `(unused_bits, payload_bytes)` from a BIT STRING (`0x03`).
    pub fn as_bit_string(&self) -> Result<(u8, &'a [u8]), &'static str> {
        if self.tag != 0x03 {
            return Err("expected ASN.1 BIT STRING");
        }
        let Some((&unused, rest)) = self.value.split_first() else {
            return Err("empty ASN.1 BIT STRING");
        };
        if unused > 7 || (rest.is_empty() && unused != 0) {
            return Err("invalid unused bits in ASN.1 BIT STRING");
        }
        Ok((unused, rest))
    }

    pub fn as_bool(&self) -> Result<bool, &'static str> {
        if self.tag != 0x01 || self.value.len() != 1 {
            return Err("expected ASN.1 BOOLEAN");
        }
        Ok(self.value[0] != 0)
    }

    /// Decodes ASN.1 directory string types (`UTF8String`, `PrintableString`, `IA5String`,
    /// `BMPString`, `UniversalString`, `TeletexString`/`T61String`, `VisibleString`, `NumericString`).
    pub fn as_string(&self) -> Result<String, &'static str> {
        match self.tag {
            0x0c | 0x13 | 0x16 | 0x1a | 0x12 => std::str::from_utf8(self.value)
                .map(str::to_string)
                .map_err(|_| "invalid UTF-8 in ASN.1 string"),
            0x14 => {
                // TeletexString / Latin-1 fallback
                Ok(self.value.iter().map(|&b| b as char).collect())
            }
            0x1e => {
                // BMPString (UTF-16BE)
                if !self.value.len().is_multiple_of(2) {
                    return Err("odd byte length in ASN.1 BMPString");
                }
                let units: Vec<u16> = self
                    .value
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|c| u16::from_be_bytes(*c))
                    .collect();
                String::from_utf16(&units).map_err(|_| "invalid UTF-16BE in ASN.1 BMPString")
            }
            0x1c => {
                // UniversalString (UTF-32BE)
                if !self.value.len().is_multiple_of(4) {
                    return Err("invalid byte length in ASN.1 UniversalString");
                }
                let mut s = String::new();
                for c in self.value.as_chunks::<4>().0 {
                    let code = u32::from_be_bytes(*c);
                    let ch = char::from_u32(code).ok_or("invalid scalar in UniversalString")?;
                    s.push(ch);
                }
                Ok(s)
            }
            _ => Err("unsupported ASN.1 string tag"),
        }
    }

    pub fn as_time(&self) -> Result<DateTime<Utc>, &'static str> {
        let s = std::str::from_utf8(self.value).map_err(|_| "invalid ASCII in ASN.1 Time")?;
        match self.tag {
            0x17 => parse_utc_time(s),
            0x18 => parse_generalized_time(s),
            _ => Err("expected UTCTime or GeneralizedTime"),
        }
    }
}

fn collect_octet_chunks(bytes: &[u8], out: &mut Vec<u8>) -> Result<(), &'static str> {
    for child in parse_all(bytes)? {
        if child.tag == 0x04 {
            out.extend_from_slice(child.value);
        } else if child.tag == 0x24 {
            collect_octet_chunks(child.value, out)?;
        } else {
            return Err("unexpected tag inside constructed OCTET STRING");
        }
    }
    Ok(())
}

/// Parses one BER/DER element from the start of `input`, returning `(elem, remaining)`.
pub fn parse_one(input: &[u8]) -> Result<(Asn1Elem<'_>, &[u8]), &'static str> {
    if input.len() < 2 {
        return Err("truncated ASN.1 header");
    }
    let tag = input[0];
    if (tag & 0x1f) == 0x1f {
        return Err("high-tag-number form unsupported");
    }
    let len_byte = input[1];
    if len_byte < 0x80 {
        let len = len_byte as usize;
        let end = 2usize.checked_add(len).ok_or("ASN.1 length overflow")?;
        if input.len() < end {
            return Err("truncated ASN.1 value");
        }
        Ok((
            Asn1Elem {
                tag,
                value: &input[2..end],
                full: &input[..end],
                indefinite: false,
            },
            &input[end..],
        ))
    } else if len_byte == 0x80 {
        // BER indefinite length
        if (tag & 0x20) == 0 {
            return Err("indefinite length on primitive ASN.1 tag");
        }
        let body_start = 2;
        let eoc_offset = find_eoc(&input[body_start..])?;
        let value_end = body_start + eoc_offset;
        let full_end = value_end + 2;
        Ok((
            Asn1Elem {
                tag,
                value: &input[body_start..value_end],
                full: &input[..full_end],
                indefinite: true,
            },
            &input[full_end..],
        ))
    } else {
        let num_octets = (len_byte & 0x7f) as usize;
        if num_octets > 4 || input.len() < 2 + num_octets {
            return Err("invalid or unsupported ASN.1 long length");
        }
        let mut len = 0usize;
        for &b in &input[2..2 + num_octets] {
            len = (len << 8) | (b as usize);
        }
        let hdr_len = 2 + num_octets;
        let end = hdr_len.checked_add(len).ok_or("ASN.1 length overflow")?;
        if input.len() < end {
            return Err("truncated ASN.1 long-form value");
        }
        Ok((
            Asn1Elem {
                tag,
                value: &input[hdr_len..end],
                full: &input[..end],
                indefinite: false,
            },
            &input[end..],
        ))
    }
}

fn find_eoc(slice: &[u8]) -> Result<usize, &'static str> {
    let mut pos = 0usize;
    while pos < slice.len() {
        if pos + 1 < slice.len() && slice[pos] == 0x00 && slice[pos + 1] == 0x00 {
            return Ok(pos);
        }
        let (_, rem) = parse_one(&slice[pos..])?;
        pos = slice.len() - rem.len();
    }
    Err("missing BER end-of-contents (00 00)")
}

/// Parses a single top-level BER/DER element, allowing no trailing garbage (except optional BER padding? No, strict on root unless PFX has trailing zeros!).
pub fn parse_single(input: &[u8]) -> Result<Asn1Elem<'_>, &'static str> {
    let (elem, rem) = parse_one(input)?;
    if !rem.is_empty() {
        return Err("unexpected trailing bytes after ASN.1 element");
    }
    Ok(elem)
}

/// Parses all sequential elements inside a constructed container's `value` slice.
pub fn parse_all(mut input: &[u8]) -> Result<Vec<Asn1Elem<'_>>, &'static str> {
    let mut out = Vec::new();
    while !input.is_empty() {
        if input.len() >= 2 && input[0] == 0x00 && input[1] == 0x00 {
            input = &input[2..];
            continue;
        }
        let (elem, rem) = parse_one(input)?;
        out.push(elem);
        input = rem;
    }
    Ok(out)
}

pub fn strip_leading_zeros(bytes: &[u8]) -> &[u8] {
    let mut idx = 0;
    while idx + 1 < bytes.len() && bytes[idx] == 0 {
        idx += 1;
    }
    &bytes[idx..]
}

pub fn decode_oid(bytes: &[u8]) -> Result<String, &'static str> {
    if bytes.is_empty() {
        return Err("empty OID");
    }
    let first = bytes[0];
    let arc0 = (first / 40).min(2);
    let arc1 = if arc0 == 2 {
        (first as u32).saturating_sub(80)
    } else {
        (first % 40) as u32
    };
    let mut out = format!("{arc0}.{arc1}");
    let mut acc = 0u128;
    let mut in_arc = false;
    for &b in &bytes[1..] {
        in_arc = true;
        acc = acc
            .checked_shl(7)
            .ok_or("OID arc overflow")?
            | ((b & 0x7f) as u128);
        if (b & 0x80) == 0 {
            out.push('.');
            out.push_str(&acc.to_string());
            acc = 0;
            in_arc = false;
        }
    }
    if in_arc {
        return Err("unterminated OID base-128 arc");
    }
    Ok(out)
}

pub fn encode_oid_body(oid: &str) -> Result<Vec<u8>, &'static str> {
    let arcs: Vec<u128> = oid
        .split('.')
        .map(|p| p.parse::<u128>().map_err(|_| "invalid OID"))
        .collect::<Result<Vec<_>, _>>()?;
    if arcs.len() < 2 || arcs[0] > 2 || (arcs[0] < 2 && arcs[1] >= 40) {
        return Err("invalid OID root arcs");
    }
    let mut out = Vec::new();
    let first = arcs[0] * 40 + arcs[1];
    push_base128(&mut out, first);
    for &arc in &arcs[2..] {
        push_base128(&mut out, arc);
    }
    Ok(out)
}

fn push_base128(out: &mut Vec<u8>, mut val: u128) {
    if val == 0 {
        out.push(0);
        return;
    }
    let mut tmp = [0u8; 20];
    let mut idx = 0;
    while val > 0 {
        tmp[idx] = (val & 0x7f) as u8;
        val >>= 7;
        idx += 1;
    }
    for i in (0..idx).rev() {
        let cont = if i > 0 { 0x80 } else { 0x00 };
        out.push(tmp[i] | cont);
    }
}

pub fn encode_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let len = value.len();
    let mut out = Vec::with_capacity(6 + len);
    out.push(tag);
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(len as u8);
    } else if len <= 0xffff {
        out.push(0x82);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    } else if len <= 0xff_ffff {
        out.push(0x83);
        let b = (len as u32).to_be_bytes();
        out.extend_from_slice(&b[1..4]);
    } else {
        out.push(0x84);
        out.extend_from_slice(&(len as u32).to_be_bytes());
    }
    out.extend_from_slice(value);
    out
}

pub fn encode_sequence(items: &[&[u8]]) -> Vec<u8> {
    let total: usize = items.iter().map(|s| s.len()).sum();
    let mut body = Vec::with_capacity(total);
    for s in items {
        body.extend_from_slice(s);
    }
    encode_tlv(0x30, &body)
}

pub fn encode_oid(oid: &str) -> Result<Vec<u8>, &'static str> {
    let body = encode_oid_body(oid)?;
    Ok(encode_tlv(0x06, &body))
}

pub fn encode_uint_be(be_bytes: &[u8]) -> Vec<u8> {
    let stripped = strip_leading_zeros(be_bytes);
    if stripped.is_empty() {
        return encode_tlv(0x02, &[0]);
    }
    if (stripped[0] & 0x80) != 0 {
        let mut v = Vec::with_capacity(stripped.len() + 1);
        v.push(0x00);
        v.extend_from_slice(stripped);
        encode_tlv(0x02, &v)
    } else {
        encode_tlv(0x02, stripped)
    }
}

pub fn encode_octet_string(bytes: &[u8]) -> Vec<u8> {
    encode_tlv(0x04, bytes)
}

pub fn encode_bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(1 + bytes.len());
    v.push(0x00);
    v.extend_from_slice(bytes);
    encode_tlv(0x03, &v)
}

fn parse_utc_time(s: &str) -> Result<DateTime<Utc>, &'static str> {
    let s = s.strip_suffix('Z').ok_or("UTCTime missing trailing Z")?;
    if (s.len() != 10 && s.len() != 12) || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err("invalid UTCTime format");
    }
    let yy: i32 = s[0..2].parse().map_err(|_| "bad year")?;
    // RFC 5280 §4.1.2.5.1: YY >= 50 => 19YY, YY < 50 => 20YY
    let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
    let month: u32 = s[2..4].parse().map_err(|_| "bad month")?;
    let day: u32 = s[4..6].parse().map_err(|_| "bad day")?;
    let hour: u32 = s[6..8].parse().map_err(|_| "bad hour")?;
    let min: u32 = s[8..10].parse().map_err(|_| "bad minute")?;
    let sec: u32 = if s.len() == 12 {
        s[10..12].parse().map_err(|_| "bad second")?
    } else {
        0
    };
    let date = NaiveDate::from_ymd_opt(year, month, day).ok_or("invalid calendar date")?;
    let time = NaiveTime::from_hms_opt(hour, min, sec).ok_or("invalid clock time")?;
    Ok(NaiveDateTime::new(date, time).and_utc())
}

fn parse_generalized_time(s: &str) -> Result<DateTime<Utc>, &'static str> {
    let s = s
        .strip_suffix('Z')
        .ok_or("GeneralizedTime missing trailing Z")?;
    let (main, frac) = match s.split_once('.') {
        Some((m, f)) => (m, Some(f)),
        None => (s, None),
    };
    if main.len() < 12 || !main.bytes().all(|b| b.is_ascii_digit()) {
        return Err("invalid GeneralizedTime format");
    }
    let year: i32 = main[0..4].parse().map_err(|_| "bad year")?;
    let month: u32 = main[4..6].parse().map_err(|_| "bad month")?;
    let day: u32 = main[6..8].parse().map_err(|_| "bad day")?;
    let hour: u32 = main[8..10].parse().map_err(|_| "bad hour")?;
    let min: u32 = main[10..12].parse().map_err(|_| "bad minute")?;
    let sec: u32 = if main.len() >= 14 {
        main[12..14].parse().map_err(|_| "bad second")?
    } else {
        0
    };
    let nanos: u32 = if let Some(f) = frac {
        if f.is_empty() || !f.bytes().all(|b| b.is_ascii_digit()) {
            return Err("invalid GeneralizedTime fraction");
        }
        let mut padded = f.chars().take(9).collect::<String>();
        while padded.len() < 9 {
            padded.push('0');
        }
        padded.parse().map_err(|_| "bad nanos")?
    } else {
        0
    };
    let date = NaiveDate::from_ymd_opt(year, month, day).ok_or("invalid calendar date")?;
    let time =
        NaiveTime::from_hms_nano_opt(hour, min, sec, nanos).ok_or("invalid clock time")?;
    Ok(NaiveDateTime::new(date, time).and_utc())
}
