use crate::types::{ExtractedDss, ExtractedPdfSignature, PdfSigKind, VriEntryData};
use chrono::{DateTime, FixedOffset, NaiveDate, NaiveTime, TimeZone as _, Utc};
use flate2::Compression;
use flate2::read::ZlibDecoder;
use flate2::write::ZlibEncoder;
use lopdf::{Dictionary, Document, Object, ObjectId, Stream, StringFormat};
use ncanode_pki::AdesValidationData;
use ncanode_types::AppError;
use std::collections::{BTreeMap, HashSet};
use std::io::{Read as _, Write as _};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum XrefMode {
    ClassicTable,
    XRefStream,
}

/// Metadata for creating a new `/Sig` or `/DocTimeStamp` revision.
#[derive(Debug, Clone)]
pub struct SignatureFieldSpec {
    pub kind: PdfSigKind,
    pub sub_filter: String,
    pub signer_name: Option<String>,
    pub reason: Option<String>,
    pub location: Option<String>,
    pub contact_info: Option<String>,
    pub sign_date: Option<DateTime<Utc>>,
    pub preferred_contents_bytes: usize,
}

/// Validates `%PDF-` header & `%%EOF` marker and loads the PDF via `lopdf`.
pub fn load_pdf_document(pdf_bytes: &[u8]) -> Result<Document, AppError> {
    let header_window = &pdf_bytes[..pdf_bytes.len().min(1024)];
    if !header_window.windows(5).any(|w| w == b"%PDF-") {
        return Err(AppError::server("Error processing PDF: Invalid PDF header"));
    }
    if !pdf_bytes.windows(5).any(|w| w == b"%%EOF") {
        return Err(AppError::server(
            "Error processing PDF: Missing %%EOF marker",
        ));
    }
    Document::load_mem(pdf_bytes)
        .map_err(|e| AppError::server(format!("Error processing PDF: {e}")))
}

/// Extracts all `/Sig` and `/DocTimeStamp` dictionaries (in chronological revision order)
/// and the `/DSS` Document Security Store from `pdf_bytes`.
pub fn inspect_pdf(
    pdf_bytes: &[u8],
) -> Result<(Vec<ExtractedPdfSignature>, ExtractedDss), AppError> {
    let doc = load_pdf_document(pdf_bytes)?;
    let sigs = extract_signatures_from_doc(&doc, pdf_bytes)?;
    let dss = extract_dss_from_doc(&doc);
    Ok((sigs, dss))
}

fn extract_signatures_from_doc(
    doc: &Document,
    pdf_bytes: &[u8],
) -> Result<Vec<ExtractedPdfSignature>, AppError> {
    let mut visited_sig_ids = HashSet::new();
    let mut candidate_ids: Vec<ObjectId> = Vec::new();

    // 1. Walk Catalog -> /AcroForm -> /Fields (and nested /Kids)
    if let Ok(catalog) = doc.catalog()
        && let Ok(acro_obj) = catalog.get(b"AcroForm")
        && let Ok(acro_dict) = resolve_dict(doc, acro_obj)
        && let Ok(fields_obj) = acro_dict.get(b"Fields")
        && let Ok(fields_arr) = resolve_array(doc, fields_obj)
    {
        for item in fields_arr {
            collect_sig_value_ids(doc, item, &mut candidate_ids, &mut HashSet::new());
        }
    }

    // 2. Also scan indirect dictionaries for any unreferenced /Sig or /DocTimeStamp with /ByteRange
    for (&obj_id, obj) in &doc.objects {
        if let Object::Dictionary(dict) = obj
            && dict.has(b"ByteRange")
            && dict.has(b"Contents")
        {
            let ty = dict.get(b"Type").ok().and_then(|o| o.as_name_str().ok());
            if matches!(ty, Some("Sig") | Some("DocTimeStamp")) && !candidate_ids.contains(&obj_id)
            {
                candidate_ids.push(obj_id);
            }
        }
    }

    let mut extracted = Vec::new();
    for sig_id in candidate_ids {
        if !visited_sig_ids.insert(sig_id) {
            continue;
        }
        let Ok(Object::Dictionary(dict)) = doc.get_object(sig_id) else {
            continue;
        };
        if !dict.has(b"ByteRange") || !dict.has(b"Contents") {
            continue;
        }
        let parsed = parse_signature_dictionary(doc, sig_id, dict, pdf_bytes)?;
        extracted.push(parsed);
    }

    // Sort by end of signed revision (b1 + l1), then contents offset (l0) -> exact revision order
    extracted.sort_by_key(|s| {
        (
            s.byte_range[2].saturating_add(s.byte_range[3]),
            s.byte_range[1],
        )
    });
    Ok(extracted)
}

fn collect_sig_value_ids(
    doc: &Document,
    field_obj: &Object,
    out: &mut Vec<ObjectId>,
    seen_fields: &mut HashSet<ObjectId>,
) {
    if let Object::Reference(id) = field_obj
        && !seen_fields.insert(*id)
    {
        return;
    }
    let Ok(dict) = resolve_dict(doc, field_obj) else {
        return;
    };
    if let Ok(v_obj) = dict.get(b"V")
        && let Object::Reference(sig_id) = v_obj
    {
        out.push(*sig_id);
    }
    if let Ok(kids_obj) = dict.get(b"Kids")
        && let Ok(kids_arr) = resolve_array(doc, kids_obj)
    {
        for kid in kids_arr {
            collect_sig_value_ids(doc, kid, out, seen_fields);
        }
    }
}

fn parse_signature_dictionary(
    doc: &Document,
    sig_id: ObjectId,
    dict: &Dictionary,
    pdf_bytes: &[u8],
) -> Result<ExtractedPdfSignature, AppError> {
    let type_name = dict
        .get(b"Type")
        .ok()
        .and_then(|o| resolve_object(doc, o).as_name_str().ok());
    let filter = dict
        .get(b"Filter")
        .ok()
        .and_then(|o| resolve_object(doc, o).as_name_str().ok())
        .map(str::to_string);
    let sub_filter = dict
        .get(b"SubFilter")
        .ok()
        .and_then(|o| resolve_object(doc, o).as_name_str().ok())
        .map(str::to_string);

    let kind = if type_name == Some("DocTimeStamp") || sub_filter.as_deref() == Some("ETSI.RFC3161")
    {
        PdfSigKind::DocTimeStamp
    } else {
        PdfSigKind::Signature
    };

    let name = get_pdf_text_field(doc, dict, b"Name");
    let reason = get_pdf_text_field(doc, dict, b"Reason");
    let location = get_pdf_text_field(doc, dict, b"Location");
    let contact_info = get_pdf_text_field(doc, dict, b"ContactInfo");
    let sign_date = get_pdf_text_field(doc, dict, b"M").and_then(|s| parse_pdf_date(&s));

    let br_obj = dict
        .get(b"ByteRange")
        .map_err(|_| AppError::client("Signature dictionary missing /ByteRange"))?;
    let br_arr = resolve_array(doc, br_obj)?;
    if br_arr.len() != 4 {
        return Err(AppError::client("PDF /ByteRange must have 4 integers"));
    }
    let mut byte_range = [0usize; 4];
    for (i, item) in br_arr.iter().enumerate() {
        let val = resolve_object(doc, item)
            .as_i64()
            .map_err(|_| AppError::client("PDF /ByteRange element is not an integer"))?;
        if val < 0 {
            return Err(AppError::client("Negative offset/length in PDF /ByteRange"));
        }
        byte_range[i] = val as usize;
    }

    let [b0, l0, b1, l1] = byte_range;
    if b0 != 0
        || l0 >= b1
        || b1.checked_add(l1).is_none_or(|end| end > pdf_bytes.len())
        || pdf_bytes.get(l0) != Some(&b'<')
        || pdf_bytes.get(b1 - 1) != Some(&b'>')
    {
        return Err(AppError::client(format!(
            "Malformed PDF /ByteRange [{b0}, {l0}, {b1}, {l1}]"
        )));
    }

    // Decode exact hex contents from the PDF slice [l0 + 1 .. b1 - 1]
    let hex_slice = &pdf_bytes[l0 + 1..b1 - 1];
    let filtered_hex: Vec<u8> = hex_slice
        .iter()
        .copied()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    let raw_contents = hex::decode(&filtered_hex)
        .map_err(|e| AppError::client(format!("Invalid hex in PDF /Contents: {e}")))?;

    Ok(ExtractedPdfSignature {
        object_id: sig_id,
        kind,
        filter,
        sub_filter,
        name,
        reason,
        location,
        contact_info,
        sign_date,
        byte_range,
        raw_contents,
    })
}

fn extract_dss_from_doc(doc: &Document) -> ExtractedDss {
    let Ok(catalog) = doc.catalog() else {
        return ExtractedDss::default();
    };
    let Ok(dss_obj) = catalog.get(b"DSS") else {
        return ExtractedDss::default();
    };
    let Ok(dss_dict) = resolve_dict(doc, dss_obj) else {
        return ExtractedDss::default();
    };

    let certs_der = extract_stream_array(doc, dss_dict, b"Certs");
    let crls_der = extract_stream_array(doc, dss_dict, b"CRLs");
    let ocsps_der = extract_stream_array(doc, dss_dict, b"OCSPs");

    let mut vri = BTreeMap::new();
    if let Ok(vri_obj) = dss_dict.get(b"VRI")
        && let Ok(vri_dict) = resolve_dict(doc, vri_obj)
    {
        for (key_bytes, entry_obj) in vri_dict.iter() {
            if let Ok(entry_dict) = resolve_dict(doc, entry_obj) {
                let key = String::from_utf8_lossy(key_bytes).into_owned();
                vri.insert(
                    key,
                    VriEntryData {
                        certs_der: extract_stream_array(doc, entry_dict, b"Cert"),
                        crls_der: extract_stream_array(doc, entry_dict, b"CRL"),
                        ocsps_der: extract_stream_array(doc, entry_dict, b"OCSP"),
                    },
                );
            }
        }
    }

    ExtractedDss {
        present: true,
        certs_der,
        crls_der,
        ocsps_der,
        vri,
    }
}

fn extract_stream_array(doc: &Document, dict: &Dictionary, key: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let Ok(arr_obj) = dict.get(key) else {
        return out;
    };
    let Ok(arr) = resolve_array(doc, arr_obj) else {
        return out;
    };
    for item in arr {
        if let Some(bytes) = decode_pdf_stream_bytes(doc, item) {
            out.push(bytes);
        }
    }
    out
}

fn decode_pdf_stream_bytes(doc: &Document, obj: &Object) -> Option<Vec<u8>> {
    let resolved = resolve_object(doc, obj);
    let Object::Stream(stream) = resolved else {
        return None;
    };
    let filter = stream
        .dict
        .get(b"Filter")
        .ok()
        .and_then(|f| resolve_object(doc, f).as_name_str().ok());
    if filter == Some("FlateDecode") {
        let mut decoder = ZlibDecoder::new(stream.content.as_slice());
        let mut decompressed = Vec::new();
        if decoder.read_to_end(&mut decompressed).is_ok() {
            return Some(decompressed);
        }
    }
    if let Ok(decompressed) = stream.decompressed_content() {
        return Some(decompressed);
    }
    Some(stream.content.clone())
}

fn resolve_object<'a>(doc: &'a Document, obj: &'a Object) -> &'a Object {
    let mut cur = obj;
    for _ in 0..8 {
        if let Object::Reference(id) = cur
            && let Ok(target) = doc.get_object(*id)
        {
            cur = target;
        } else {
            break;
        }
    }
    cur
}

fn resolve_dict<'a>(doc: &'a Document, obj: &'a Object) -> Result<&'a Dictionary, AppError> {
    resolve_object(doc, obj)
        .as_dict()
        .map_err(|_| AppError::client("Expected PDF Dictionary"))
}

fn resolve_array<'a>(doc: &'a Document, obj: &'a Object) -> Result<&'a Vec<Object>, AppError> {
    resolve_object(doc, obj)
        .as_array()
        .map_err(|_| AppError::client("Expected PDF Array"))
}

fn get_pdf_text_field(doc: &Document, dict: &Dictionary, key: &[u8]) -> Option<String> {
    let obj = dict.get(key).ok()?;
    let Object::String(bytes, _) = resolve_object(doc, obj) else {
        return None;
    };
    Some(decode_pdf_text_string(bytes))
}

/// Decodes PDF text string (UTF-16BE with BOM `FE FF`, UTF-16LE `FF FE`, UTF-8, or Latin-1).
pub fn decode_pdf_text_string(bytes: &[u8]) -> String {
    if bytes.len() >= 2 && bytes[0] == 0xfe && bytes[1] == 0xff {
        let units: Vec<u16> = bytes[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .copied()
            .map(u16::from_be_bytes)
            .collect();
        return String::from_utf16_lossy(&units);
    }
    if bytes.len() >= 2 && bytes[0] == 0xff && bytes[1] == 0xfe {
        let units: Vec<u16> = bytes[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .copied()
            .map(u16::from_le_bytes)
            .collect();
        return String::from_utf16_lossy(&units);
    }
    if let Ok(utf8) = std::str::from_utf8(bytes) {
        return utf8.to_string();
    }
    bytes.iter().map(|&b| b as char).collect()
}

fn encode_pdf_text_object(s: &str) -> Object {
    if s.is_ascii() {
        Object::String(s.as_bytes().to_vec(), StringFormat::Literal)
    } else {
        let mut utf16be = vec![0xfe, 0xff];
        for unit in s.encode_utf16() {
            utf16be.extend_from_slice(&unit.to_be_bytes());
        }
        Object::String(utf16be, StringFormat::Hexadecimal)
    }
}

/// Formats `DateTime<Utc>` as PDF date string `D:YYYYMMDDHHmmSS+00'00'`.
pub fn format_pdf_date(dt: DateTime<Utc>) -> String {
    dt.format("D:%Y%m%d%H%M%S+00'00'").to_string()
}

/// Parses PDF date string `D:YYYYMMDDHHmmSSOHH'mm'` into `DateTime<Utc>`.
pub fn parse_pdf_date(raw: &str) -> Option<DateTime<Utc>> {
    let s = raw.trim();
    let s = s.strip_prefix("D:").unwrap_or(s);
    let digits_len = s.bytes().take_while(|b| b.is_ascii_digit()).count();
    if digits_len < 4 {
        return None;
    }
    let dt_part = &s[..digits_len];
    let tz_part = &s[digits_len..];

    let year: i32 = dt_part.get(0..4)?.parse().ok()?;
    let month: u32 = dt_part.get(4..6).and_then(|x| x.parse().ok()).unwrap_or(1);
    let day: u32 = dt_part.get(6..8).and_then(|x| x.parse().ok()).unwrap_or(1);
    let hour: u32 = dt_part.get(8..10).and_then(|x| x.parse().ok()).unwrap_or(0);
    let min: u32 = dt_part
        .get(10..12)
        .and_then(|x| x.parse().ok())
        .unwrap_or(0);
    let sec: u32 = dt_part
        .get(12..14)
        .and_then(|x| x.parse().ok())
        .unwrap_or(0);

    let date = NaiveDate::from_ymd_opt(year, month, day)?;
    let time = NaiveTime::from_hms_opt(hour, min, sec)?;
    let naive = date.and_time(time);

    let tz_clean: String = tz_part
        .chars()
        .filter(|&c| c != '\'' && !c.is_whitespace())
        .collect();
    if tz_clean.is_empty() || tz_clean.starts_with('Z') || tz_clean.starts_with('z') {
        return Some(naive.and_utc());
    }
    let sign = match tz_clean.as_bytes().first()? {
        b'+' => 1i32,
        b'-' => -1i32,
        _ => return Some(naive.and_utc()),
    };
    let rest = &tz_clean[1..];
    let tz_h: i32 = rest.get(0..2)?.parse().ok()?;
    let tz_m: i32 = rest.get(2..4).and_then(|x| x.parse().ok()).unwrap_or(0);
    let offset_secs = sign * (tz_h * 3600 + tz_m * 60);
    let offset = FixedOffset::east_opt(offset_secs)?;
    offset
        .from_local_datetime(&naive)
        .single()
        .map(|dt| dt.with_timezone(&Utc))
}

// --- Incremental PDF Writer ---

fn find_last_startxref_and_mode(pdf_bytes: &[u8]) -> Result<(usize, XrefMode), AppError> {
    let eof_pos = pdf_bytes
        .windows(5)
        .rposition(|w| w == b"%%EOF")
        .ok_or_else(|| AppError::server("Missing %%EOF in PDF"))?;
    let search_slice = &pdf_bytes[..eof_pos];
    let sx_pos = search_slice
        .windows(9)
        .rposition(|w| w == b"startxref")
        .ok_or_else(|| AppError::server("Missing startxref before %%EOF in PDF"))?;
    let after_sx = &search_slice[sx_pos + 9..];
    let num_str = std::str::from_utf8(after_sx)
        .map_err(|_| AppError::server("Invalid bytes after startxref"))?
        .split_whitespace()
        .next()
        .ok_or_else(|| AppError::server("Missing offset value after startxref"))?;
    let prev_offset: usize = num_str
        .parse()
        .map_err(|_| AppError::server("Invalid integer offset after startxref"))?;
    if prev_offset >= pdf_bytes.len() {
        return Err(AppError::server("startxref offset out of PDF bounds"));
    }

    let at_xref = &pdf_bytes[prev_offset..];
    let trimmed_pos = at_xref
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .unwrap_or(0);
    let mode = if at_xref[trimmed_pos..].starts_with(b"xref") {
        XrefMode::ClassicTable
    } else {
        XrefMode::XRefStream
    };
    Ok((prev_offset, mode))
}

/// Appends an incremental `/Sig` or `/DocTimeStamp` revision to `pdf_bytes` without modifying
/// any byte of `pdf_bytes`.
pub fn append_signature_revision<F>(
    pdf_bytes: &[u8],
    spec: &SignatureFieldSpec,
    mut sign_fn: F,
) -> Result<Vec<u8>, AppError>
where
    F: FnMut(&[u8]) -> Result<Vec<u8>, AppError>,
{
    let mut reserved_bytes = spec.preferred_contents_bytes.max(8192);
    loop {
        match try_append_signature_revision(pdf_bytes, spec, reserved_bytes, &mut sign_fn) {
            Ok(Some(signed_pdf)) => return Ok(signed_pdf),
            Ok(None) => {
                // Contents buffer was smaller than generated CMS/TST; double & retry once
                reserved_bytes *= 2;
            }
            Err(e) => return Err(e),
        }
    }
}

fn try_append_signature_revision<F>(
    pdf_bytes: &[u8],
    spec: &SignatureFieldSpec,
    reserved_contents_bytes: usize,
    sign_fn: &mut F,
) -> Result<Option<Vec<u8>>, AppError>
where
    F: FnMut(&[u8]) -> Result<Vec<u8>, AppError>,
{
    let doc = load_pdf_document(pdf_bytes)?;
    let (prev_startxref, xref_mode) = find_last_startxref_and_mode(pdf_bytes)?;

    let root_id = doc
        .trailer
        .get(b"Root")
        .and_then(Object::as_reference)
        .map_err(|_| AppError::server("PDF trailer missing /Root reference"))?;
    let pages = doc.get_pages();
    let first_page_id = pages
        .values()
        .next()
        .copied()
        .ok_or_else(|| AppError::server("PDF document has no pages"))?;

    let existing_sigs = extract_signatures_from_doc(&doc, pdf_bytes).unwrap_or_default();
    let sig_index = existing_sigs.len() + 1;

    let mut next_id = doc.max_id + 1;
    let mut alloc_id = || -> ObjectId {
        let id = (next_id, 0);
        next_id += 1;
        id
    };

    let form_xobj_id = alloc_id();
    let sig_dict_id = alloc_id();
    let widget_id = alloc_id();

    let mut updated_objects: BTreeMap<u32, Object> = BTreeMap::new();

    // 1. Empty appearance XObject stream (/Subtype /Form)
    let mut form_dict = Dictionary::new();
    form_dict.set("Type", Object::Name(b"XObject".to_vec()));
    form_dict.set("Subtype", Object::Name(b"Form".to_vec()));
    form_dict.set(
        "BBox",
        Object::Array(vec![
            Object::Integer(0),
            Object::Integer(0),
            Object::Integer(0),
            Object::Integer(0),
        ]),
    );
    updated_objects.insert(
        form_xobj_id.0,
        Object::Stream(Stream::new(form_dict, Vec::new())),
    );

    // 2. Signature Widget Annotation (/FT /Sig /Subtype /Widget)
    let mut ap_dict = Dictionary::new();
    ap_dict.set("N", Object::Reference(form_xobj_id));

    let mut widget_dict = Dictionary::new();
    widget_dict.set("FT", Object::Name(b"Sig".to_vec()));
    widget_dict.set("Type", Object::Name(b"Annot".to_vec()));
    widget_dict.set("Subtype", Object::Name(b"Widget".to_vec()));
    widget_dict.set("F", Object::Integer(132));
    widget_dict.set(
        "T",
        Object::String(
            format!("Signature{sig_index}").into_bytes(),
            StringFormat::Literal,
        ),
    );
    widget_dict.set("V", Object::Reference(sig_dict_id));
    widget_dict.set("P", Object::Reference(first_page_id));
    widget_dict.set(
        "Rect",
        Object::Array(vec![
            Object::Integer(0),
            Object::Integer(0),
            Object::Integer(0),
            Object::Integer(0),
        ]),
    );
    widget_dict.set("AP", Object::Dictionary(ap_dict));
    updated_objects.insert(widget_id.0, Object::Dictionary(widget_dict));

    // 3. Update first page /Annots
    let mut page_dict = doc
        .get_object(first_page_id)
        .and_then(Object::as_dict)
        .map_err(|_| AppError::server("First page is not a dictionary"))?
        .clone();
    match page_dict.get(b"Annots").cloned() {
        Ok(Object::Reference(annots_id)) => {
            let mut arr = doc
                .get_object(annots_id)
                .and_then(Object::as_array)
                .cloned()
                .unwrap_or_default();
            arr.push(Object::Reference(widget_id));
            updated_objects.insert(annots_id.0, Object::Array(arr));
        }
        Ok(Object::Array(mut arr)) => {
            arr.push(Object::Reference(widget_id));
            page_dict.set("Annots", Object::Array(arr));
            updated_objects.insert(first_page_id.0, Object::Dictionary(page_dict));
        }
        _ => {
            page_dict.set("Annots", Object::Array(vec![Object::Reference(widget_id)]));
            updated_objects.insert(first_page_id.0, Object::Dictionary(page_dict));
        }
    }

    // 4. Update Catalog -> /AcroForm -> /Fields + /SigFlags 3
    let mut catalog_dict = doc
        .get_object(root_id)
        .and_then(Object::as_dict)
        .map_err(|_| AppError::server("Catalog is not a dictionary"))?
        .clone();
    match catalog_dict.get(b"AcroForm").cloned() {
        Ok(Object::Reference(acro_id)) => {
            let mut acro_dict = doc
                .get_object(acro_id)
                .and_then(Object::as_dict)
                .cloned()
                .unwrap_or_default();
            append_widget_to_acroform(&doc, &mut acro_dict, widget_id, &mut updated_objects);
            acro_dict.set("SigFlags", Object::Integer(3));
            updated_objects.insert(acro_id.0, Object::Dictionary(acro_dict));
        }
        Ok(Object::Dictionary(mut acro_dict)) => {
            append_widget_to_acroform(&doc, &mut acro_dict, widget_id, &mut updated_objects);
            acro_dict.set("SigFlags", Object::Integer(3));
            catalog_dict.set("AcroForm", Object::Dictionary(acro_dict));
            updated_objects.insert(root_id.0, Object::Dictionary(catalog_dict));
        }
        _ => {
            let mut acro_dict = Dictionary::new();
            acro_dict.set("Fields", Object::Array(vec![Object::Reference(widget_id)]));
            acro_dict.set("SigFlags", Object::Integer(3));
            catalog_dict.set("AcroForm", Object::Dictionary(acro_dict));
            updated_objects.insert(root_id.0, Object::Dictionary(catalog_dict));
        }
    }

    // Start building incremental output buffer preserving 100% of original bytes
    let mut out = pdf_bytes.to_vec();
    if !out.ends_with(b"\n") && !out.ends_with(b"\r") {
        out.push(b'\n');
    }

    let mut offsets: BTreeMap<u32, usize> = BTreeMap::new();

    // Write regular updated objects first, and write sig_dict_id in sorted ID order
    let mut all_ids: Vec<u32> = updated_objects.keys().copied().collect();
    all_ids.push(sig_dict_id.0);
    all_ids.sort_unstable();

    let mut br_placeholder_pos = 0usize;
    let mut br_placeholder_len = 0usize;
    let mut contents_lt_pos = 0usize;
    let mut contents_gt_after_pos = 0usize;

    for obj_num in all_ids {
        offsets.insert(obj_num, out.len());
        if obj_num == sig_dict_id.0 {
            let positions =
                write_signature_dict_object(&mut out, sig_dict_id.0, spec, reserved_contents_bytes);
            br_placeholder_pos = positions.0;
            br_placeholder_len = positions.1;
            contents_lt_pos = positions.2;
            contents_gt_after_pos = positions.3;
        } else if let Some(obj) = updated_objects.get(&obj_num) {
            write_indirect_object(&mut out, obj_num, obj);
        }
    }

    write_incremental_xref_and_trailer(
        &mut out,
        &doc.trailer,
        root_id,
        prev_startxref,
        xref_mode,
        &mut next_id,
        &mut offsets,
    )?;

    let total_len = out.len();
    let off1 = contents_lt_pos;
    let off2 = contents_gt_after_pos;
    let len2 = total_len - off2;

    // Patch /ByteRange [0 off1 off2 len2   ] in-place without changing total byte length
    let formatted_br = format!("[0 {off1} {off2} {len2}]");
    if formatted_br.len() > br_placeholder_len {
        return Err(AppError::server("ByteRange placeholder overflow"));
    }
    let mut padded_br = formatted_br.into_bytes();
    padded_br.resize(br_placeholder_len, b' ');
    out[br_placeholder_pos..br_placeholder_pos + br_placeholder_len].copy_from_slice(&padded_br);

    // Build concatenated ByteRange content
    let mut signed_data = Vec::with_capacity(off1 + len2);
    signed_data.extend_from_slice(&out[0..off1]);
    signed_data.extend_from_slice(&out[off2..total_len]);

    let cms_der = sign_fn(&signed_data)?;
    if cms_der.len() > reserved_contents_bytes {
        return Ok(None);
    }

    let cms_hex = hex::encode_upper(&cms_der);
    let hex_start = off1 + 1;
    out[hex_start..hex_start + cms_hex.len()].copy_from_slice(cms_hex.as_bytes());

    debug_assert_eq!(&out[..pdf_bytes.len()], pdf_bytes);
    Ok(Some(out))
}

/// Appends an incremental `/DSS` + `/VRI` revision matching `PadesLtvBuilder.java`
/// (deduplicating certificate, CRL, and OCSP streams by exact DER bytes and preserving any
/// existing `/DSS` streams & `/VRI` entries).
pub fn append_dss_revision(
    pdf_bytes: &[u8],
    vri_entries: &[(String, AdesValidationData)],
) -> Result<Vec<u8>, AppError> {
    let doc = load_pdf_document(pdf_bytes)?;
    let (prev_startxref, xref_mode) = find_last_startxref_and_mode(pdf_bytes)?;

    let root_id = doc
        .trailer
        .get(b"Root")
        .and_then(Object::as_reference)
        .map_err(|_| AppError::server("PDF trailer missing /Root reference"))?;

    let mut catalog_dict = doc
        .get_object(root_id)
        .and_then(Object::as_dict)
        .map_err(|_| AppError::server("Catalog is not a dictionary"))?
        .clone();

    let mut next_id = doc.max_id + 1;

    let mut updated_objects: BTreeMap<u32, Object> = BTreeMap::new();

    // Maps exact DER bytes -> stream ObjectId so identical certs/CRLs/OCSPs are never duplicated
    let mut cert_stream_map: BTreeMap<Vec<u8>, ObjectId> = BTreeMap::new();
    let mut crl_stream_map: BTreeMap<Vec<u8>, ObjectId> = BTreeMap::new();
    let mut ocsp_stream_map: BTreeMap<Vec<u8>, ObjectId> = BTreeMap::new();

    let mut global_certs: Vec<Object> = Vec::new();
    let mut global_crls: Vec<Object> = Vec::new();
    let mut global_ocsps: Vec<Object> = Vec::new();
    let mut vri_dict = Dictionary::new();

    // Seed from existing /DSS if present so incremental LT -> LTA merges cleanly
    if let Ok(existing_dss_obj) = catalog_dict.get(b"DSS")
        && let Ok(existing_dss) = resolve_dict(&doc, existing_dss_obj)
    {
        seed_existing_streams(
            &doc,
            existing_dss,
            b"Certs",
            &mut cert_stream_map,
            &mut global_certs,
        );
        seed_existing_streams(
            &doc,
            existing_dss,
            b"CRLs",
            &mut crl_stream_map,
            &mut global_crls,
        );
        seed_existing_streams(
            &doc,
            existing_dss,
            b"OCSPs",
            &mut ocsp_stream_map,
            &mut global_ocsps,
        );
        if let Ok(existing_vri_obj) = existing_dss.get(b"VRI")
            && let Ok(existing_vri) = resolve_dict(&doc, existing_vri_obj)
        {
            for (k, v) in existing_vri.iter() {
                vri_dict.set(k.clone(), v.clone());
            }
        }
    }

    fn intern_stream(
        der: &[u8],
        next_id: &mut u32,
        map: &mut BTreeMap<Vec<u8>, ObjectId>,
        global: &mut Vec<Object>,
        objs: &mut BTreeMap<u32, Object>,
    ) -> ObjectId {
        if let Some(&existing_id) = map.get(der) {
            return existing_id;
        }
        let id = (*next_id, 0);
        *next_id += 1;
        let stream = Stream::new(Dictionary::new(), der.to_vec());
        objs.insert(id.0, Object::Stream(stream));
        map.insert(der.to_vec(), id);
        global.push(Object::Reference(id));
        id
    }

    for (vri_key, data) in vri_entries {
        let mut entry_dict = Dictionary::new();

        let mut sig_certs = Vec::with_capacity(data.certificates.len());
        for cert in &data.certificates {
            let sid = intern_stream(
                &cert.der,
                &mut next_id,
                &mut cert_stream_map,
                &mut global_certs,
                &mut updated_objects,
            );
            sig_certs.push(Object::Reference(sid));
        }
        entry_dict.set("Cert", Object::Array(sig_certs));

        if !data.crls_der.is_empty() {
            let mut sig_crls = Vec::with_capacity(data.crls_der.len());
            for crl in &data.crls_der {
                let sid = intern_stream(
                    crl,
                    &mut next_id,
                    &mut crl_stream_map,
                    &mut global_crls,
                    &mut updated_objects,
                );
                sig_crls.push(Object::Reference(sid));
            }
            entry_dict.set("CRL", Object::Array(sig_crls));
        }

        if !data.ocsps_der.is_empty() {
            let mut sig_ocsps = Vec::with_capacity(data.ocsps_der.len());
            for ocsp in &data.ocsps_der {
                let sid = intern_stream(
                    ocsp,
                    &mut next_id,
                    &mut ocsp_stream_map,
                    &mut global_ocsps,
                    &mut updated_objects,
                );
                sig_ocsps.push(Object::Reference(sid));
            }
            entry_dict.set("OCSP", Object::Array(sig_ocsps));
        }

        let entry_id = (next_id, 0);
        next_id += 1;
        updated_objects.insert(entry_id.0, Object::Dictionary(entry_dict));
        vri_dict.set(vri_key.as_bytes().to_vec(), Object::Reference(entry_id));
    }

    let vri_id = (next_id, 0);
    next_id += 1;
    updated_objects.insert(vri_id.0, Object::Dictionary(vri_dict));

    let mut dss_dict = Dictionary::new();
    dss_dict.set("Type", Object::Name(b"DSS".to_vec()));
    dss_dict.set("Certs", Object::Array(global_certs));
    if !global_crls.is_empty() {
        dss_dict.set("CRLs", Object::Array(global_crls));
    }
    if !global_ocsps.is_empty() {
        dss_dict.set("OCSPs", Object::Array(global_ocsps));
    }
    dss_dict.set("VRI", Object::Reference(vri_id));

    let dss_id = (next_id, 0);
    next_id += 1;
    updated_objects.insert(dss_id.0, Object::Dictionary(dss_dict));

    catalog_dict.set("DSS", Object::Reference(dss_id));
    updated_objects.insert(root_id.0, Object::Dictionary(catalog_dict));

    let mut out = pdf_bytes.to_vec();
    if !out.ends_with(b"\n") && !out.ends_with(b"\r") {
        out.push(b'\n');
    }

    let mut offsets: BTreeMap<u32, usize> = BTreeMap::new();
    for (&obj_num, obj) in &updated_objects {
        offsets.insert(obj_num, out.len());
        write_indirect_object(&mut out, obj_num, obj);
    }

    write_incremental_xref_and_trailer(
        &mut out,
        &doc.trailer,
        root_id,
        prev_startxref,
        xref_mode,
        &mut next_id,
        &mut offsets,
    )?;

    debug_assert_eq!(&out[..pdf_bytes.len()], pdf_bytes);
    Ok(out)
}

fn seed_existing_streams(
    doc: &Document,
    dss_dict: &Dictionary,
    key: &[u8],
    map: &mut BTreeMap<Vec<u8>, ObjectId>,
    global: &mut Vec<Object>,
) {
    let Ok(arr_obj) = dss_dict.get(key) else {
        return;
    };
    let Ok(arr) = resolve_array(doc, arr_obj) else {
        return;
    };
    for item in arr {
        if let Object::Reference(id) = item
            && let Some(bytes) = decode_pdf_stream_bytes(doc, item)
            && !map.contains_key(&bytes)
        {
            map.insert(bytes, *id);
            global.push(Object::Reference(*id));
        }
    }
}

fn append_widget_to_acroform(
    doc: &Document,
    acro_dict: &mut Dictionary,
    widget_id: ObjectId,
    updated_objects: &mut BTreeMap<u32, Object>,
) {
    match acro_dict.get(b"Fields").cloned() {
        Ok(Object::Reference(fields_id)) => {
            let mut arr = doc
                .get_object(fields_id)
                .and_then(Object::as_array)
                .cloned()
                .unwrap_or_default();
            arr.push(Object::Reference(widget_id));
            updated_objects.insert(fields_id.0, Object::Array(arr));
        }
        Ok(Object::Array(mut arr)) => {
            arr.push(Object::Reference(widget_id));
            acro_dict.set("Fields", Object::Array(arr));
        }
        _ => {
            acro_dict.set("Fields", Object::Array(vec![Object::Reference(widget_id)]));
        }
    }
}

fn write_signature_dict_object(
    out: &mut Vec<u8>,
    obj_num: u32,
    spec: &SignatureFieldSpec,
    reserved_contents_bytes: usize,
) -> (usize, usize, usize, usize) {
    out.extend_from_slice(format!("{obj_num} 0 obj\n<<\n").as_bytes());
    match spec.kind {
        PdfSigKind::Signature => out.extend_from_slice(b"/Type /Sig\n"),
        PdfSigKind::DocTimeStamp => out.extend_from_slice(b"/Type /DocTimeStamp\n"),
    }
    out.extend_from_slice(b"/Filter /Adobe.PPKLite\n");
    out.extend_from_slice(b"/SubFilter ");
    write_pdf_name(out, spec.sub_filter.as_bytes());
    out.push(b'\n');

    if let Some(ref name) = spec.signer_name {
        out.extend_from_slice(b"/Name ");
        serialize_pdf_object(out, &encode_pdf_text_object(name));
        out.push(b'\n');
    }
    if let Some(ref loc) = spec.location {
        out.extend_from_slice(b"/Location ");
        serialize_pdf_object(out, &encode_pdf_text_object(loc));
        out.push(b'\n');
    }
    if let Some(ref reason) = spec.reason {
        out.extend_from_slice(b"/Reason ");
        serialize_pdf_object(out, &encode_pdf_text_object(reason));
        out.push(b'\n');
    }
    if let Some(ref contact) = spec.contact_info {
        out.extend_from_slice(b"/ContactInfo ");
        serialize_pdf_object(out, &encode_pdf_text_object(contact));
        out.push(b'\n');
    }
    if let Some(dt) = spec.sign_date {
        out.extend_from_slice(b"/M ");
        serialize_pdf_object(
            out,
            &Object::String(format_pdf_date(dt).into_bytes(), StringFormat::Literal),
        );
        out.push(b'\n');
    }

    out.extend_from_slice(b"/ByteRange ");
    let br_placeholder = b"[0 0000000000 0000000000 0000000000]";
    let br_pos = out.len();
    out.extend_from_slice(br_placeholder);
    out.push(b'\n');

    out.extend_from_slice(b"/Contents ");
    let lt_pos = out.len();
    out.push(b'<');
    out.resize(out.len() + reserved_contents_bytes * 2, b'0');
    out.push(b'>');
    let gt_after_pos = out.len();
    out.extend_from_slice(b"\n>>\nendobj\n");

    (br_pos, br_placeholder.len(), lt_pos, gt_after_pos)
}

fn write_indirect_object(out: &mut Vec<u8>, obj_num: u32, obj: &Object) {
    out.extend_from_slice(format!("{obj_num} 0 obj\n").as_bytes());
    serialize_pdf_object(out, obj);
    out.extend_from_slice(b"\nendobj\n");
}

fn write_pdf_name(out: &mut Vec<u8>, name: &[u8]) {
    out.push(b'/');
    for &b in name {
        if !(33..=126).contains(&b)
            || matches!(
                b,
                b'#' | b'/' | b'%' | b'(' | b')' | b'<' | b'>' | b'[' | b']' | b'{' | b'}'
            )
        {
            out.extend_from_slice(format!("#{b:02X}").as_bytes());
        } else {
            out.push(b);
        }
    }
}

fn serialize_pdf_object(out: &mut Vec<u8>, obj: &Object) {
    match obj {
        Object::Null => out.extend_from_slice(b"null"),
        Object::Boolean(true) => out.extend_from_slice(b"true"),
        Object::Boolean(false) => out.extend_from_slice(b"false"),
        Object::Integer(i) => out.extend_from_slice(i.to_string().as_bytes()),
        Object::Real(r) => out.extend_from_slice(format!("{r}").as_bytes()),
        Object::Name(n) => write_pdf_name(out, n),
        Object::Reference((id, gen_num)) => {
            out.extend_from_slice(format!("{id} {gen_num} R").as_bytes());
        }
        Object::String(bytes, StringFormat::Hexadecimal) => {
            out.push(b'<');
            out.extend_from_slice(hex::encode_upper(bytes).as_bytes());
            out.push(b'>');
        }
        Object::String(bytes, StringFormat::Literal) => {
            out.push(b'(');
            for &b in bytes {
                match b {
                    b'\\' => out.extend_from_slice(b"\\\\"),
                    b'(' => out.extend_from_slice(b"\\("),
                    b')' => out.extend_from_slice(b"\\)"),
                    b'\n' => out.extend_from_slice(b"\\n"),
                    b'\r' => out.extend_from_slice(b"\\r"),
                    _ => out.push(b),
                }
            }
            out.push(b')');
        }
        Object::Array(items) => {
            out.push(b'[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(b' ');
                }
                serialize_pdf_object(out, item);
            }
            out.push(b']');
        }
        Object::Dictionary(dict) => {
            out.extend_from_slice(b"<<\n");
            for (k, v) in dict.iter() {
                write_pdf_name(out, k);
                out.push(b' ');
                serialize_pdf_object(out, v);
                out.push(b'\n');
            }
            out.extend_from_slice(b">>");
        }
        Object::Stream(stream) => {
            let mut dict = stream.dict.clone();
            dict.set("Length", Object::Integer(stream.content.len() as i64));
            serialize_pdf_object(out, &Object::Dictionary(dict));
            out.extend_from_slice(b"\nstream\n");
            out.extend_from_slice(&stream.content);
            out.extend_from_slice(b"\nendstream");
        }
    }
}

fn group_contiguous_subsections(offsets: &BTreeMap<u32, usize>) -> Vec<(u32, Vec<(u32, usize)>)> {
    let mut groups: Vec<(u32, Vec<(u32, usize)>)> = Vec::new();
    for (&obj_num, &off) in offsets {
        if let Some((start, list)) = groups.last_mut()
            && *start + (list.len() as u32) == obj_num
        {
            list.push((obj_num, off));
            continue;
        }
        groups.push((obj_num, vec![(obj_num, off)]));
    }
    groups
}

fn write_incremental_xref_and_trailer(
    out: &mut Vec<u8>,
    prev_trailer: &Dictionary,
    root_id: ObjectId,
    prev_startxref: usize,
    xref_mode: XrefMode,
    next_id: &mut u32,
    offsets: &mut BTreeMap<u32, usize>,
) -> Result<(), AppError> {
    match xref_mode {
        XrefMode::ClassicTable => {
            let xref_offset = out.len();
            out.extend_from_slice(b"xref\n0 1\n0000000000 65535 f \n");
            for (start, entries) in group_contiguous_subsections(offsets) {
                out.extend_from_slice(format!("{start} {}\n", entries.len()).as_bytes());
                for (_, off) in entries {
                    // Strictly 20-byte PDF xref entry: 10 digits + space + 5 digits + space + 'n' + ' ' + '\n'
                    out.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
                }
            }

            let mut trailer = Dictionary::new();
            trailer.set("Size", Object::Integer(*next_id as i64));
            trailer.set("Root", Object::Reference(root_id));
            trailer.set("Prev", Object::Integer(prev_startxref as i64));
            if let Ok(info) = prev_trailer.get(b"Info") {
                trailer.set("Info", info.clone());
            }
            if let Ok(id_arr) = prev_trailer.get(b"ID") {
                trailer.set("ID", id_arr.clone());
            }

            out.extend_from_slice(b"trailer\n");
            serialize_pdf_object(out, &Object::Dictionary(trailer));
            out.extend_from_slice(format!("\nstartxref\n{xref_offset}\n%%EOF\n").as_bytes());
        }
        XrefMode::XRefStream => {
            let xref_obj_num = *next_id;
            *next_id += 1;
            let xref_offset = out.len();
            offsets.insert(xref_obj_num, xref_offset);

            let subsections = group_contiguous_subsections(offsets);
            let mut index_arr: Vec<Object> = vec![Object::Integer(0), Object::Integer(1)];
            // /W [1 4 2] => 7 bytes per entry
            let mut raw_entries = Vec::with_capacity((1 + offsets.len()) * 7);
            // Object 0 free entry: type=0, next_free=0, gen=65535
            raw_entries.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff]);

            for (start, entries) in subsections {
                index_arr.push(Object::Integer(start as i64));
                index_arr.push(Object::Integer(entries.len() as i64));
                for (_, off) in entries {
                    let off_u32 = u32::try_from(off)
                        .map_err(|_| AppError::server("PDF > 4 GiB XRef offset overflow"))?;
                    raw_entries.push(0x01); // type 1: uncompressed indirect object
                    raw_entries.extend_from_slice(&off_u32.to_be_bytes());
                    raw_entries.extend_from_slice(&[0x00, 0x00]); // gen = 0
                }
            }

            let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
            encoder
                .write_all(&raw_entries)
                .map_err(|e| AppError::server(format!("Failed to compress XRef stream: {e}")))?;
            let compressed = encoder
                .finish()
                .map_err(|e| AppError::server(format!("Failed to finish XRef stream: {e}")))?;

            let mut xref_dict = Dictionary::new();
            xref_dict.set("Type", Object::Name(b"XRef".to_vec()));
            xref_dict.set("Size", Object::Integer(*next_id as i64));
            xref_dict.set("Root", Object::Reference(root_id));
            xref_dict.set("Prev", Object::Integer(prev_startxref as i64));
            if let Ok(info) = prev_trailer.get(b"Info") {
                xref_dict.set("Info", info.clone());
            }
            if let Ok(id_arr) = prev_trailer.get(b"ID") {
                xref_dict.set("ID", id_arr.clone());
            }
            xref_dict.set("Index", Object::Array(index_arr));
            xref_dict.set(
                "W",
                Object::Array(vec![
                    Object::Integer(1),
                    Object::Integer(4),
                    Object::Integer(2),
                ]),
            );
            xref_dict.set("Filter", Object::Name(b"FlateDecode".to_vec()));

            let xref_stream = Object::Stream(Stream::new(xref_dict, compressed));
            write_indirect_object(out, xref_obj_num, &xref_stream);
            out.extend_from_slice(format!("startxref\n{xref_offset}\n%%EOF\n").as_bytes());
        }
    }
    Ok(())
}
