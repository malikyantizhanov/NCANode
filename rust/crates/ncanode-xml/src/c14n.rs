//! W3C XML Canonicalization (C14N 1.0, C14N 1.1, and Exclusive C14N 1.0) and Enveloped Signature Transform.
//!
//! Implements:
//! - `http://www.w3.org/TR/2001/REC-xml-c14n-20010315` (C14N 1.0)
//! - `http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments` (C14N 1.0 with comments)
//! - `http://www.w3.org/2006/12/xml-c14n11` (C14N 1.1)
//! - `http://www.w3.org/2006/12/xml-c14n11#WithComments` (C14N 1.1 with comments)
//! - `http://www.w3.org/2001/10/xml-exc-c14n#` (Exclusive C14N 1.0 + `InclusiveNamespaces/@PrefixList`)
//! - `http://www.w3.org/2001/10/xml-exc-c14n#WithComments` (Exclusive C14N 1.0 with comments)
//! - `http://www.w3.org/2000/09/xmldsig#enveloped-signature` (Enveloped Signature Transform)

use std::collections::{BTreeMap, BTreeSet};

use ncanode_types::AppError;

use crate::dom::{ElementData, NodeId, NodeKind, XML_NS, XmlAttr, XmlDocument};

pub const ALGO_C14N_10: &str = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315";
pub const ALGO_C14N_10_WITH_COMMENTS: &str =
    "http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments";
pub const ALGO_C14N_11: &str = "http://www.w3.org/2006/12/xml-c14n11";
pub const ALGO_C14N_11_WITH_COMMENTS: &str = "http://www.w3.org/2006/12/xml-c14n11#WithComments";
pub const ALGO_C14N_EXCL: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";
pub const ALGO_C14N_EXCL_WITH_COMMENTS: &str =
    "http://www.w3.org/2001/10/xml-exc-c14n#WithComments";
pub const ALGO_ENVELOPED_SIGNATURE: &str = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum C14nMode {
    Inclusive10 {
        with_comments: bool,
    },
    Inclusive11 {
        with_comments: bool,
    },
    Exclusive10 {
        with_comments: bool,
        /// Prefixes forced into inclusive rendering (`""` represents `#default`).
        inclusive_prefixes: BTreeSet<String>,
    },
}

impl C14nMode {
    pub fn from_uri(uri: &str, prefix_list: Option<&str>) -> Result<Self, AppError> {
        let inclusive_prefixes = parse_prefix_list(prefix_list);
        match uri {
            ALGO_C14N_10 => Ok(Self::Inclusive10 {
                with_comments: false,
            }),
            ALGO_C14N_10_WITH_COMMENTS => Ok(Self::Inclusive10 {
                with_comments: true,
            }),
            ALGO_C14N_11 => Ok(Self::Inclusive11 {
                with_comments: false,
            }),
            ALGO_C14N_11_WITH_COMMENTS => Ok(Self::Inclusive11 {
                with_comments: true,
            }),
            ALGO_C14N_EXCL => Ok(Self::Exclusive10 {
                with_comments: false,
                inclusive_prefixes,
            }),
            ALGO_C14N_EXCL_WITH_COMMENTS => Ok(Self::Exclusive10 {
                with_comments: true,
                inclusive_prefixes,
            }),
            other => Err(AppError::client(format!(
                "Unsupported canonicalization algorithm: {other}"
            ))),
        }
    }

    pub fn from_method_element(doc: &XmlDocument, elem_id: NodeId) -> Result<Self, AppError> {
        let alg = doc
            .get_attr(elem_id, "Algorithm")
            .ok_or_else(|| AppError::client("Missing Algorithm attribute on C14N element"))?;
        let prefix_list = find_inclusive_namespaces_prefix_list(doc, elem_id);
        Self::from_uri(alg, prefix_list.as_deref())
    }

    pub fn with_comments(&self) -> bool {
        match self {
            Self::Inclusive10 { with_comments }
            | Self::Inclusive11 { with_comments }
            | Self::Exclusive10 { with_comments, .. } => *with_comments,
        }
    }

    pub fn without_comments(&self) -> Self {
        match self {
            Self::Inclusive10 { .. } => Self::Inclusive10 {
                with_comments: false,
            },
            Self::Inclusive11 { .. } => Self::Inclusive11 {
                with_comments: false,
            },
            Self::Exclusive10 {
                inclusive_prefixes, ..
            } => Self::Exclusive10 {
                with_comments: false,
                inclusive_prefixes: inclusive_prefixes.clone(),
            },
        }
    }
}

pub fn parse_prefix_list(prefix_list: Option<&str>) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    if let Some(list) = prefix_list {
        for tok in list.split_whitespace() {
            if tok == "#default" {
                set.insert(String::new());
            } else {
                set.insert(tok.to_string());
            }
        }
    }
    set
}

pub fn find_inclusive_namespaces_prefix_list(doc: &XmlDocument, parent: NodeId) -> Option<String> {
    for &cid in &doc.node(parent).children {
        if !doc.node(cid).detached
            && let Some(el) = doc.element(cid)
            && el.local_name == "InclusiveNamespaces"
            && (el.namespace_uri == ALGO_C14N_EXCL
                || el.namespace_uri == ALGO_C14N_EXCL_WITH_COMMENTS)
        {
            return doc.get_attr(cid, "PrefixList").map(str::to_string);
        }
    }
    None
}

/// Canonicalizes an entire XML string using Exclusive XML Canonicalization 1.0 (`http://www.w3.org/2001/10/xml-exc-c14n#`).
pub fn canonicalize_exclusive(xml: &str) -> Result<Vec<u8>, AppError> {
    let doc = XmlDocument::parse(xml)?;
    canonicalize_document(
        &doc,
        &C14nMode::Exclusive10 {
            with_comments: false,
            inclusive_prefixes: BTreeSet::new(),
        },
        None,
    )
}

/// Canonicalizes an entire XML string using Exclusive C14N 1.0 with an `InclusiveNamespaces` `PrefixList`.
pub fn canonicalize_exclusive_with_prefixes(
    xml: &str,
    prefix_list: &str,
) -> Result<Vec<u8>, AppError> {
    let doc = XmlDocument::parse(xml)?;
    canonicalize_document(
        &doc,
        &C14nMode::Exclusive10 {
            with_comments: false,
            inclusive_prefixes: parse_prefix_list(Some(prefix_list)),
        },
        None,
    )
}

/// Canonicalizes an entire XML string using the specified `C14nMode`.
pub fn canonicalize_xml(xml: &str, mode: &C14nMode) -> Result<Vec<u8>, AppError> {
    let doc = XmlDocument::parse(xml)?;
    canonicalize_document(&doc, mode, None)
}

/// Canonicalizes the full `XmlDocument` (optionally excluding `excluded_subtree`, e.g. for `enveloped-signature`).
pub fn canonicalize_document(
    doc: &XmlDocument,
    mode: &C14nMode,
    excluded_subtree: Option<NodeId>,
) -> Result<Vec<u8>, AppError> {
    let doc_elem = doc
        .document_element()
        .ok_or_else(|| AppError::client("XML document has no root element"))?;
    let mut out = Vec::with_capacity(1024);
    let mut rendered_ns = BTreeMap::new();

    let mut seen_root_elem = false;
    for &cid in &doc.node(doc.root()).children {
        if doc.node(cid).detached || Some(cid) == excluded_subtree {
            continue;
        }
        match &doc.node(cid).kind {
            NodeKind::Element(_) => {
                seen_root_elem = true;
                if Some(doc_elem) != excluded_subtree {
                    write_c14n_element(
                        doc,
                        cid,
                        mode,
                        excluded_subtree,
                        true,
                        &mut rendered_ns,
                        &mut out,
                    );
                }
            }
            NodeKind::ProcessingInstruction { target, data } => {
                if seen_root_elem {
                    out.push(b'\n');
                }
                write_c14n_pi(target, data.as_deref(), &mut out);
                if !seen_root_elem {
                    out.push(b'\n');
                }
            }
            NodeKind::Comment(c) if mode.with_comments() => {
                if seen_root_elem {
                    out.push(b'\n');
                }
                write_c14n_comment(c, &mut out);
                if !seen_root_elem {
                    out.push(b'\n');
                }
            }
            _ => {}
        }
    }

    Ok(out)
}

/// Canonicalizes a subtree rooted at `subtree_root` (optionally excluding `excluded_subtree`).
pub fn canonicalize_subtree(
    doc: &XmlDocument,
    subtree_root: NodeId,
    mode: &C14nMode,
    excluded_subtree: Option<NodeId>,
) -> Result<Vec<u8>, AppError> {
    if subtree_root == doc.root() {
        return canonicalize_document(doc, mode, excluded_subtree);
    }
    if Some(subtree_root) == excluded_subtree || doc.node(subtree_root).detached {
        return Ok(Vec::new());
    }
    let mut out = Vec::with_capacity(512);
    let mut rendered_ns = BTreeMap::new();
    match &doc.node(subtree_root).kind {
        NodeKind::Element(_) => {
            write_c14n_element(
                doc,
                subtree_root,
                mode,
                excluded_subtree,
                true,
                &mut rendered_ns,
                &mut out,
            );
        }
        NodeKind::Text(s) => write_c14n_text(s, &mut out),
        NodeKind::Comment(c) if mode.with_comments() => write_c14n_comment(c, &mut out),
        NodeKind::ProcessingInstruction { target, data } => {
            write_c14n_pi(target, data.as_deref(), &mut out);
        }
        _ => {}
    }
    Ok(out)
}

/// Dereferences an XMLDSig `<ds:Reference URI="...">` and applies its `<ds:Transforms>` pipeline.
/// `signature_elem` is excluded if `http://www.w3.org/2000/09/xmldsig#enveloped-signature` is present.
pub fn dereference_and_transform(
    doc: &XmlDocument,
    uri: &str,
    transforms_elem: Option<NodeId>,
    signature_elem: NodeId,
) -> Result<Vec<u8>, AppError> {
    let (target_node, keep_comments_on_deref) = if uri.is_empty() {
        (doc.root(), false)
    } else if uri == "#xpointer(/)" {
        (doc.root(), true)
    } else if let Some(rest) = uri.strip_prefix("#xpointer(id(") {
        let id = rest
            .trim_end_matches("))")
            .trim_matches(|c| c == '\'' || c == '"');
        let el = doc.resolve_element_by_id(id).ok_or_else(|| {
            AppError::client(format!("Cannot resolve XMLDSig Reference URI '{uri}'"))
        })?;
        (el, true)
    } else if let Some(id) = uri.strip_prefix('#') {
        let el = doc.resolve_element_by_id(id).ok_or_else(|| {
            AppError::client(format!("Cannot resolve XMLDSig Reference URI '{uri}'"))
        })?;
        (el, false)
    } else {
        return Err(AppError::client(format!(
            "External/unsupported XMLDSig Reference URI is disallowed: '{uri}'"
        )));
    };

    let mut excluded_subtree: Option<NodeId> = None;
    let mut explicit_c14n: Option<C14nMode> = None;

    if let Some(t_elem) = transforms_elem {
        for &cid in &doc.node(t_elem).children {
            if doc.node(cid).detached {
                continue;
            }
            let Some(el) = doc.element(cid) else {
                continue;
            };
            if el.local_name != "Transform" {
                continue;
            }
            let alg = doc
                .get_attr(cid, "Algorithm")
                .ok_or_else(|| AppError::client("Missing Algorithm on ds:Transform"))?;
            if alg == ALGO_ENVELOPED_SIGNATURE {
                excluded_subtree = Some(signature_elem);
            } else {
                let prefix_list = find_inclusive_namespaces_prefix_list(doc, cid);
                explicit_c14n = Some(C14nMode::from_uri(alg, prefix_list.as_deref())?);
            }
        }
    }

    let c14n_mode = explicit_c14n.unwrap_or(C14nMode::Inclusive10 {
        with_comments: false,
    });
    // Per W3C XMLDSig §4.3.3.3, bare `URI=""` and `URI="#id"` strip comments during URI dereferencing.
    let effective_mode = if keep_comments_on_deref {
        c14n_mode
    } else {
        c14n_mode.without_comments()
    };

    if target_node == doc.root() {
        canonicalize_document(doc, &effective_mode, excluded_subtree)
    } else {
        canonicalize_subtree(doc, target_node, &effective_mode, excluded_subtree)
    }
}

fn write_c14n_element(
    doc: &XmlDocument,
    elem_id: NodeId,
    mode: &C14nMode,
    excluded_subtree: Option<NodeId>,
    is_subset_apex: bool,
    rendered_ns: &mut BTreeMap<String, String>,
    out: &mut Vec<u8>,
) {
    if Some(elem_id) == excluded_subtree || doc.node(elem_id).detached {
        return;
    }
    let Some(el) = doc.element(elem_id) else {
        return;
    };

    let in_scope = doc.in_scope_namespaces(elem_id);
    let mut next_rendered = rendered_ns.clone();
    let mut emitted_ns: BTreeMap<String, String> = BTreeMap::new();

    // Assemble effective attributes (including inherited `xml:*` on subset apex in Inclusive C14N).
    let mut effective_attrs: Vec<XmlAttr> = el.attrs.clone();
    if is_subset_apex {
        match mode {
            C14nMode::Inclusive10 { .. } => {
                inherit_xml_attrs_10(doc, elem_id, &mut effective_attrs);
            }
            C14nMode::Inclusive11 { .. } => {
                inherit_xml_attrs_11(doc, elem_id, &mut effective_attrs);
            }
            C14nMode::Exclusive10 { .. } => {}
        }
    }

    match mode {
        C14nMode::Inclusive10 { .. } | C14nMode::Inclusive11 { .. } => {
            // Default namespace (`prefix == ""`)
            let cur_default = in_scope.get("").map(String::as_str).unwrap_or("");
            let anc_default = rendered_ns.get("").map(String::as_str).unwrap_or("");
            if cur_default != anc_default {
                emitted_ns.insert(String::new(), cur_default.to_string());
                next_rendered.insert(String::new(), cur_default.to_string());
            }

            // Non-empty prefixes
            for (prefix, uri) in &in_scope {
                if prefix.is_empty() || prefix == "xml" || uri.is_empty() {
                    continue;
                }
                if rendered_ns.get(prefix).map(String::as_str) != Some(uri.as_str()) {
                    emitted_ns.insert(prefix.clone(), uri.clone());
                    next_rendered.insert(prefix.clone(), uri.clone());
                }
            }
        }
        C14nMode::Exclusive10 {
            inclusive_prefixes, ..
        } => {
            let utilized = visibly_utilized_prefixes(el, &effective_attrs);

            // Default namespace (`prefix == ""`)
            let cur_default = in_scope.get("").map(String::as_str).unwrap_or("");
            let anc_default = rendered_ns.get("").map(String::as_str).unwrap_or("");
            if (utilized.contains("") || inclusive_prefixes.contains(""))
                && cur_default != anc_default
            {
                emitted_ns.insert(String::new(), cur_default.to_string());
                next_rendered.insert(String::new(), cur_default.to_string());
            }

            // Non-empty prefixes
            for (prefix, uri) in &in_scope {
                if prefix.is_empty() || prefix == "xml" || uri.is_empty() {
                    continue;
                }
                let needed =
                    utilized.contains(prefix.as_str()) || inclusive_prefixes.contains(prefix);
                if needed && rendered_ns.get(prefix).map(String::as_str) != Some(uri.as_str()) {
                    emitted_ns.insert(prefix.clone(), uri.clone());
                    next_rendered.insert(prefix.clone(), uri.clone());
                }
            }
        }
    }

    // Sort attributes by (namespace_uri, local_name) per W3C C14N §2.2.
    effective_attrs.sort_by(|a, b| {
        a.namespace_uri
            .cmp(&b.namespace_uri)
            .then_with(|| a.local_name.cmp(&b.local_name))
    });

    // Open start tag
    let qname = el.qname();
    out.push(b'<');
    out.extend_from_slice(qname.as_bytes());

    // Namespace axis (`BTreeMap` is already sorted by prefix, with `""` first!)
    for (prefix, uri) in &emitted_ns {
        out.push(b' ');
        if prefix.is_empty() {
            out.extend_from_slice(b"xmlns=\"");
        } else {
            out.extend_from_slice(b"xmlns:");
            out.extend_from_slice(prefix.as_bytes());
            out.extend_from_slice(b"=\"");
        }
        write_c14n_attr_value(uri, out);
        out.push(b'"');
    }

    // Attribute axis
    for attr in &effective_attrs {
        out.push(b' ');
        out.extend_from_slice(attr.qname().as_bytes());
        out.extend_from_slice(b"=\"");
        write_c14n_attr_value(&attr.value, out);
        out.push(b'"');
    }

    out.push(b'>');

    // Children (coalesce adjacent text nodes if an excluded subtree stood between two text nodes!)
    let mut pending_text = String::new();
    for &cid in &doc.node(elem_id).children {
        if doc.node(cid).detached || Some(cid) == excluded_subtree {
            continue;
        }
        match &doc.node(cid).kind {
            NodeKind::Text(s) => {
                pending_text.push_str(s);
            }
            NodeKind::Element(_) => {
                if !pending_text.is_empty() {
                    write_c14n_text(&pending_text, out);
                    pending_text.clear();
                }
                write_c14n_element(
                    doc,
                    cid,
                    mode,
                    excluded_subtree,
                    false,
                    &mut next_rendered,
                    out,
                );
            }
            NodeKind::Comment(c) => {
                if mode.with_comments() {
                    if !pending_text.is_empty() {
                        write_c14n_text(&pending_text, out);
                        pending_text.clear();
                    }
                    write_c14n_comment(c, out);
                }
            }
            NodeKind::ProcessingInstruction { target, data } => {
                if !pending_text.is_empty() {
                    write_c14n_text(&pending_text, out);
                    pending_text.clear();
                }
                write_c14n_pi(target, data.as_deref(), out);
            }
            NodeKind::Document => {}
        }
    }
    if !pending_text.is_empty() {
        write_c14n_text(&pending_text, out);
    }

    // End tag (never self-closing in C14N!)
    out.extend_from_slice(b"</");
    out.extend_from_slice(qname.as_bytes());
    out.push(b'>');
}

fn visibly_utilized_prefixes<'a>(el: &'a ElementData, attrs: &'a [XmlAttr]) -> BTreeSet<&'a str> {
    let mut set = BTreeSet::new();
    set.insert(el.prefix.as_str());
    for attr in attrs {
        if !attr.prefix.is_empty() && attr.prefix != "xml" {
            set.insert(attr.prefix.as_str());
        }
    }
    set
}

fn inherit_xml_attrs_10(doc: &XmlDocument, elem_id: NodeId, attrs: &mut Vec<XmlAttr>) {
    let ancestors = doc.ancestor_elements(elem_id);
    if ancestors.is_empty() {
        return;
    }
    // Nearest ancestor wins unless already present on `elem_id`.
    for &anc_id in ancestors.iter().rev() {
        if let Some(anc_el) = doc.element(anc_id) {
            for attr in &anc_el.attrs {
                if attr.namespace_uri == XML_NS
                    && !attrs
                        .iter()
                        .any(|a| a.namespace_uri == XML_NS && a.local_name == attr.local_name)
                {
                    attrs.push(attr.clone());
                }
            }
        }
    }
}

fn inherit_xml_attrs_11(doc: &XmlDocument, elem_id: NodeId, attrs: &mut Vec<XmlAttr>) {
    let ancestors = doc.ancestor_elements(elem_id);
    if ancestors.is_empty() {
        return;
    }
    // Simple inheritable xml:* attributes (excluding xml:id and xml:base).
    for &anc_id in ancestors.iter().rev() {
        if let Some(anc_el) = doc.element(anc_id) {
            for attr in &anc_el.attrs {
                if attr.namespace_uri == XML_NS
                    && attr.local_name != "id"
                    && attr.local_name != "base"
                    && !attrs
                        .iter()
                        .any(|a| a.namespace_uri == XML_NS && a.local_name == attr.local_name)
                {
                    attrs.push(attr.clone());
                }
            }
        }
    }

    // xml:base fixup from outermost ancestor down to `elem_id`.
    let mut base_chain: Vec<&str> = Vec::new();
    for &anc_id in &ancestors {
        if let Some(val) = doc.get_attr_ns(anc_id, XML_NS, "base") {
            base_chain.push(val);
        }
    }
    if base_chain.is_empty() {
        return;
    }
    if let Some(own) = attrs
        .iter_mut()
        .find(|a| a.namespace_uri == XML_NS && a.local_name == "base")
    {
        let mut merged = base_chain[0].to_string();
        for seg in &base_chain[1..] {
            merged = join_xml_base(&merged, seg);
        }
        own.value = join_xml_base(&merged, &own.value);
    } else {
        let mut merged = base_chain[0].to_string();
        for seg in &base_chain[1..] {
            merged = join_xml_base(&merged, seg);
        }
        attrs.push(XmlAttr {
            prefix: "xml".to_string(),
            local_name: "base".to_string(),
            namespace_uri: XML_NS.to_string(),
            value: merged,
        });
    }
}

fn join_xml_base(base: &str, rel: &str) -> String {
    if rel.is_empty() {
        return base.to_string();
    }
    if rel.contains("://") {
        return rel.to_string();
    }
    if let Some(slash_pos) = base.rfind('/') {
        format!("{}{}", &base[..=slash_pos], rel)
    } else {
        format!("{base}/{rel}")
    }
}

fn write_c14n_text(s: &str, out: &mut Vec<u8>) {
    for ch in s.chars() {
        match ch {
            '&' => out.extend_from_slice(b"&amp;"),
            '<' => out.extend_from_slice(b"&lt;"),
            '>' => out.extend_from_slice(b"&gt;"),
            '\r' => out.extend_from_slice(b"&#xD;"),
            other => {
                let mut buf = [0u8; 4];
                out.extend_from_slice(other.encode_utf8(&mut buf).as_bytes());
            }
        }
    }
}

fn write_c14n_attr_value(s: &str, out: &mut Vec<u8>) {
    for ch in s.chars() {
        match ch {
            '&' => out.extend_from_slice(b"&amp;"),
            '<' => out.extend_from_slice(b"&lt;"),
            '"' => out.extend_from_slice(b"&quot;"),
            '\t' => out.extend_from_slice(b"&#x9;"),
            '\n' => out.extend_from_slice(b"&#xA;"),
            '\r' => out.extend_from_slice(b"&#xD;"),
            other => {
                let mut buf = [0u8; 4];
                out.extend_from_slice(other.encode_utf8(&mut buf).as_bytes());
            }
        }
    }
}

fn write_c14n_comment(c: &str, out: &mut Vec<u8>) {
    out.extend_from_slice(b"<!--");
    out.extend_from_slice(c.as_bytes());
    out.extend_from_slice(b"-->");
}

fn write_c14n_pi(target: &str, data: Option<&str>, out: &mut Vec<u8>) {
    out.extend_from_slice(b"<?");
    out.extend_from_slice(target.as_bytes());
    if let Some(d) = data
        && !d.is_empty()
    {
        out.push(b' ');
        out.extend_from_slice(d.as_bytes());
    }
    out.extend_from_slice(b"?>");
}
