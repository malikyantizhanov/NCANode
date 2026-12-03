//! Secure mutable XML DOM tree for XMLDSig, XAdES, and SOAP WSSE processing.
//!
//! Enforces XXE / external DTD / entity-expansion / XInclude safety matching `DocumentWrapper.java`
//! while preserving exact prefixes, namespace declarations (`xmlns` and `xmlns:prefix`), character
//! references (`&#13;` -> `\r`), and XML 1.0 §2.11 / §3.3.3 normalization required for W3C C14N.

use std::collections::BTreeMap;

use ncanode_types::AppError;
use quick_xml::Reader;
use quick_xml::events::Event;

pub const XML_NS: &str = "http://www.w3.org/XML/1998/namespace";
pub const XMLNS_NS: &str = "http://www.w3.org/2000/xmlns/";
pub const XINCLUDE_NS: &str = "http://www.w3.org/2001/XInclude";
pub const WSU_NS: &str =
    "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-utility-1.0.xsd";

pub type NodeId = usize;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NsDecl {
    /// Empty string `""` for default namespace `xmlns="..."`, otherwise `prefix` for `xmlns:prefix="..."`.
    pub prefix: String,
    /// Namespace URI (empty string `""` for default namespace undeclaration `xmlns=""`).
    pub uri: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XmlAttr {
    /// Empty string `""` for unprefixed attributes.
    pub prefix: String,
    pub local_name: String,
    /// Resolved namespace URI (`""` for unprefixed attributes).
    pub namespace_uri: String,
    pub value: String,
}

impl XmlAttr {
    pub fn qname(&self) -> String {
        if self.prefix.is_empty() {
            self.local_name.clone()
        } else {
            format!("{}:{}", self.prefix, self.local_name)
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElementData {
    pub prefix: String,
    pub local_name: String,
    pub namespace_uri: String,
    pub ns_decls: Vec<NsDecl>,
    pub attrs: Vec<XmlAttr>,
}

impl ElementData {
    pub fn qname(&self) -> String {
        if self.prefix.is_empty() {
            self.local_name.clone()
        } else {
            format!("{}:{}", self.prefix, self.local_name)
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NodeKind {
    Document,
    Element(ElementData),
    Text(String),
    Comment(String),
    ProcessingInstruction { target: String, data: Option<String> },
}

#[derive(Debug, Clone)]
pub struct XmlNode {
    pub id: NodeId,
    pub parent: Option<NodeId>,
    pub children: Vec<NodeId>,
    pub detached: bool,
    pub kind: NodeKind,
}

#[derive(Debug, Clone)]
pub struct XmlDocument {
    nodes: Vec<XmlNode>,
    root_doc: NodeId,
    pub has_xml_declaration: bool,
}

impl XmlDocument {
    /// Parses an XML string securely, rejecting XXE, `<!ENTITY>`, external DTDs (`SYSTEM`/`PUBLIC`),
    /// and XInclude elements while allowing benign internal `<!DOCTYPE ... [ <!ATTLIST ...> ]>`.
    pub fn parse(xml: &str) -> Result<Self, AppError> {
        let trimmed = xml.trim();
        if trimmed.is_empty() {
            return Err(AppError::client("Cannot read XML: empty input"));
        }
        if trimmed.contains('\0') {
            return Err(AppError::client("Cannot read XML: null byte disallowed"));
        }

        validate_no_xxe_or_entities(trimmed)?;

        // Gate 1: strict W3C XML 1.0 well-formedness & namespace validation via roxmltree.
        let ro_doc = roxmltree::Document::parse_with_options(
            trimmed,
            roxmltree::ParsingOptions {
                allow_dtd: true,
                nodes_limit: 1_000_000,
            },
        )
        .map_err(|e| AppError::Client {
            message: "Cannot read XML".to_string(),
            details: Some(e.to_string()),
        })?;

        for node in ro_doc.descendants() {
            if node.is_element() && node.tag_name().namespace() == Some(XINCLUDE_NS) {
                return Err(AppError::client("Cannot read XML: XInclude is disallowed"));
            }
        }

        // Normalize raw line endings per XML 1.0 §2.11 BEFORE tokenizing so character references
        // like `&#13;` remain `\r` while literal `\r\n` and `\r` become `\n`.
        let normalized = normalize_xml_line_endings(trimmed);

        let mut doc = Self::new_empty();
        let mut reader = Reader::from_str(&normalized);
        reader.config_mut().trim_text(false);
        reader.config_mut().expand_empty_elements = true;

        let mut stack: Vec<NodeId> = vec![doc.root_doc];
        let mut ns_scopes: Vec<BTreeMap<String, String>> = vec![initial_ns_scope()];

        loop {
            match reader.read_event() {
                Ok(Event::Decl(_)) => {
                    doc.has_xml_declaration = true;
                }
                Ok(Event::DocType(_)) => {
                    // Already validated by `validate_no_xxe_or_entities`; omitted in DOM/C14N.
                }
                Ok(Event::Start(e)) => {
                    let parent = *stack
                        .last()
                        .ok_or_else(|| AppError::client("Cannot read XML: invalid element stack"))?;
                    let mut current_ns = ns_scopes.last().cloned().unwrap_or_default();

                    let tag_name_bytes = e.name();
                    let raw_tag = std::str::from_utf8(tag_name_bytes.as_ref()).map_err(|err| {
                        AppError::Client {
                            message: "Cannot read XML".to_string(),
                            details: Some(err.to_string()),
                        }
                    })?;
                    let (el_prefix, el_local) = split_qname(raw_tag);

                    let mut ns_decls = Vec::new();
                    let mut raw_attrs = Vec::new();

                    for attr_res in e.attributes() {
                        let attr = attr_res.map_err(|err| AppError::Client {
                            message: "Cannot read XML".to_string(),
                            details: Some(err.to_string()),
                        })?;
                        let raw_key = std::str::from_utf8(attr.key.as_ref()).map_err(|err| {
                            AppError::Client {
                                message: "Cannot read XML".to_string(),
                                details: Some(err.to_string()),
                            }
                        })?;
                        let raw_val = std::str::from_utf8(attr.value.as_ref()).map_err(|err| {
                            AppError::Client {
                                message: "Cannot read XML".to_string(),
                                details: Some(err.to_string()),
                            }
                        })?;
                        let val = unescape_attr_value(raw_val)?;

                        if raw_key == "xmlns" {
                            current_ns.insert(String::new(), val.clone());
                            ns_decls.push(NsDecl {
                                prefix: String::new(),
                                uri: val,
                            });
                        } else if let Some(ns_prefix) = raw_key.strip_prefix("xmlns:") {
                            current_ns.insert(ns_prefix.to_string(), val.clone());
                            ns_decls.push(NsDecl {
                                prefix: ns_prefix.to_string(),
                                uri: val,
                            });
                        } else {
                            raw_attrs.push((raw_key.to_string(), val));
                        }
                    }

                    let el_ns_uri = current_ns.get(el_prefix).cloned().unwrap_or_default();
                    if !el_prefix.is_empty() && el_ns_uri.is_empty() {
                        return Err(AppError::client(format!(
                            "Cannot read XML: unbound element prefix '{el_prefix}'"
                        )));
                    }

                    let mut attrs = Vec::with_capacity(raw_attrs.len());
                    for (raw_key, value) in raw_attrs {
                        let (a_prefix, a_local) = split_qname(&raw_key);
                        let a_ns_uri = if a_prefix.is_empty() {
                            String::new()
                        } else {
                            let uri = current_ns.get(a_prefix).cloned().unwrap_or_default();
                            if uri.is_empty() {
                                return Err(AppError::client(format!(
                                    "Cannot read XML: unbound attribute prefix '{a_prefix}'"
                                )));
                            }
                            uri
                        };
                        attrs.push(XmlAttr {
                            prefix: a_prefix.to_string(),
                            local_name: a_local.to_string(),
                            namespace_uri: a_ns_uri,
                            value,
                        });
                    }

                    let elem_id = doc.alloc_node(NodeKind::Element(ElementData {
                        prefix: el_prefix.to_string(),
                        local_name: el_local.to_string(),
                        namespace_uri: el_ns_uri,
                        ns_decls,
                        attrs,
                    }));
                    doc.append_child(parent, elem_id);
                    stack.push(elem_id);
                    ns_scopes.push(current_ns);
                }
                Ok(Event::End(_)) => {
                    if stack.len() <= 1 {
                        return Err(AppError::client("Cannot read XML: unexpected closing tag"));
                    }
                    stack.pop();
                    ns_scopes.pop();
                }
                Ok(Event::Empty(_)) => {
                    unreachable!("expand_empty_elements is enabled");
                }
                Ok(Event::Text(t)) => {
                    let parent = *stack.last().unwrap();
                    if parent != doc.root_doc {
                        let raw_s = std::str::from_utf8(t.as_ref()).map_err(|err| {
                            AppError::Client {
                                message: "Cannot read XML".to_string(),
                                details: Some(err.to_string()),
                            }
                        })?;
                        if !raw_s.is_empty() {
                            let s = unescape_text_value(raw_s)?;
                            doc.append_text(parent, &s);
                        }
                    }
                }
                Ok(Event::CData(c)) => {
                    let parent = *stack.last().unwrap();
                    if parent != doc.root_doc {
                        let s = std::str::from_utf8(c.as_ref()).map_err(|err| {
                            AppError::Client {
                                message: "Cannot read XML".to_string(),
                                details: Some(err.to_string()),
                            }
                        })?;
                        if !s.is_empty() {
                            doc.append_text(parent, s);
                        }
                    }
                }
                Ok(Event::Comment(c)) => {
                    let parent = *stack.last().unwrap();
                    let s = std::str::from_utf8(c.as_ref()).map_err(|err| AppError::Client {
                        message: "Cannot read XML".to_string(),
                        details: Some(err.to_string()),
                    })?;
                    let id = doc.alloc_node(NodeKind::Comment(s.to_string()));
                    doc.append_child(parent, id);
                }
                Ok(Event::PI(pi)) => {
                    let parent = *stack.last().unwrap();
                    let raw = std::str::from_utf8(pi.as_ref()).map_err(|err| AppError::Client {
                        message: "Cannot read XML".to_string(),
                        details: Some(err.to_string()),
                    })?;
                    let (target, data) = split_pi(raw);
                    if !target.eq_ignore_ascii_case("xml") {
                        let id = doc.alloc_node(NodeKind::ProcessingInstruction { target, data });
                        doc.append_child(parent, id);
                    }
                }
                Ok(Event::Eof) => break,
                Err(err) => {
                    return Err(AppError::Client {
                        message: "Cannot read XML".to_string(),
                        details: Some(err.to_string()),
                    });
                }
            }
        }

        if doc.document_element().is_none() {
            return Err(AppError::client("Cannot read XML: missing root element"));
        }

        Ok(doc)
    }

    fn new_empty() -> Self {
        let root_node = XmlNode {
            id: 0,
            parent: None,
            children: Vec::new(),
            detached: false,
            kind: NodeKind::Document,
        };
        Self {
            nodes: vec![root_node],
            root_doc: 0,
            has_xml_declaration: false,
        }
    }

    pub fn root(&self) -> NodeId {
        self.root_doc
    }

    pub fn document_element(&self) -> Option<NodeId> {
        self.nodes[self.root_doc]
            .children
            .iter()
            .copied()
            .find(|&cid| self.is_element(cid))
    }

    pub fn node(&self, id: NodeId) -> &XmlNode {
        &self.nodes[id]
    }

    pub fn node_mut(&mut self, id: NodeId) -> &mut XmlNode {
        &mut self.nodes[id]
    }

    pub fn is_element(&self, id: NodeId) -> bool {
        matches!(self.nodes[id].kind, NodeKind::Element(_))
    }

    pub fn element(&self, id: NodeId) -> Option<&ElementData> {
        match &self.nodes[id].kind {
            NodeKind::Element(el) => Some(el),
            _ => None,
        }
    }

    pub fn element_mut(&mut self, id: NodeId) -> Option<&mut ElementData> {
        match &mut self.nodes[id].kind {
            NodeKind::Element(el) => Some(el),
            _ => None,
        }
    }

    pub fn alloc_node(&mut self, kind: NodeKind) -> NodeId {
        let id = self.nodes.len();
        self.nodes.push(XmlNode {
            id,
            parent: None,
            children: Vec::new(),
            detached: false,
            kind,
        });
        id
    }

    pub fn create_element(
        &mut self,
        prefix: &str,
        local_name: &str,
        namespace_uri: &str,
    ) -> NodeId {
        self.alloc_node(NodeKind::Element(ElementData {
            prefix: prefix.to_string(),
            local_name: local_name.to_string(),
            namespace_uri: namespace_uri.to_string(),
            ns_decls: Vec::new(),
            attrs: Vec::new(),
        }))
    }

    pub fn add_ns_decl(&mut self, elem_id: NodeId, prefix: &str, uri: &str) {
        if let Some(el) = self.element_mut(elem_id) {
            if let Some(existing) = el.ns_decls.iter_mut().find(|d| d.prefix == prefix) {
                existing.uri = uri.to_string();
            } else {
                el.ns_decls.push(NsDecl {
                    prefix: prefix.to_string(),
                    uri: uri.to_string(),
                });
            }
        }
    }

    pub fn set_attr(
        &mut self,
        elem_id: NodeId,
        prefix: &str,
        local_name: &str,
        namespace_uri: &str,
        value: &str,
    ) {
        if let Some(el) = self.element_mut(elem_id) {
            if let Some(existing) = el
                .attrs
                .iter_mut()
                .find(|a| a.namespace_uri == namespace_uri && a.local_name == local_name)
            {
                existing.prefix = prefix.to_string();
                existing.value = value.to_string();
            } else {
                el.attrs.push(XmlAttr {
                    prefix: prefix.to_string(),
                    local_name: local_name.to_string(),
                    namespace_uri: namespace_uri.to_string(),
                    value: value.to_string(),
                });
            }
        }
    }

    pub fn get_attr(&self, elem_id: NodeId, local_name: &str) -> Option<&str> {
        self.element(elem_id)?
            .attrs
            .iter()
            .find(|a| a.namespace_uri.is_empty() && a.local_name == local_name)
            .map(|a| a.value.as_str())
    }

    pub fn get_attr_ns(&self, elem_id: NodeId, ns_uri: &str, local_name: &str) -> Option<&str> {
        self.element(elem_id)?
            .attrs
            .iter()
            .find(|a| a.namespace_uri == ns_uri && a.local_name == local_name)
            .map(|a| a.value.as_str())
    }

    pub fn set_text_content(&mut self, elem_id: NodeId, text: &str) {
        let old_children = std::mem::take(&mut self.nodes[elem_id].children);
        for cid in old_children {
            self.nodes[cid].parent = None;
            self.nodes[cid].detached = true;
        }
        if !text.is_empty() {
            let tid = self.alloc_node(NodeKind::Text(text.to_string()));
            self.append_child(elem_id, tid);
        }
    }

    pub fn text_content(&self, node_id: NodeId) -> String {
        let mut out = String::new();
        self.collect_text(node_id, &mut out);
        out
    }

    fn collect_text(&self, node_id: NodeId, out: &mut String) {
        if self.nodes[node_id].detached {
            return;
        }
        match &self.nodes[node_id].kind {
            NodeKind::Text(s) => out.push_str(s),
            NodeKind::Element(_) | NodeKind::Document => {
                for &cid in &self.nodes[node_id].children {
                    self.collect_text(cid, out);
                }
            }
            NodeKind::Comment(_) | NodeKind::ProcessingInstruction { .. } => {}
        }
    }

    pub fn append_child(&mut self, parent: NodeId, child: NodeId) {
        if let Some(old_parent) = self.nodes[child].parent {
            self.nodes[old_parent].children.retain(|&c| c != child);
        }
        self.nodes[child].parent = Some(parent);
        self.nodes[child].detached = false;
        self.nodes[parent].children.push(child);
    }

    pub fn prepend_child(&mut self, parent: NodeId, child: NodeId) {
        if let Some(old_parent) = self.nodes[child].parent {
            self.nodes[old_parent].children.retain(|&c| c != child);
        }
        self.nodes[child].parent = Some(parent);
        self.nodes[child].detached = false;
        self.nodes[parent].children.insert(0, child);
    }

    pub fn remove_node(&mut self, node_id: NodeId) {
        if let Some(parent) = self.nodes[node_id].parent.take() {
            self.nodes[parent].children.retain(|&c| c != node_id);
        }
        self.mark_detached_recursive(node_id);
    }

    fn mark_detached_recursive(&mut self, node_id: NodeId) {
        self.nodes[node_id].detached = true;
        let children = self.nodes[node_id].children.clone();
        for cid in children {
            self.mark_detached_recursive(cid);
        }
    }

    fn append_text(&mut self, parent: NodeId, text: &str) {
        if let Some(&last_id) = self.nodes[parent].children.last()
            && let NodeKind::Text(existing) = &mut self.nodes[last_id].kind
        {
            existing.push_str(text);
            return;
        }
        let tid = self.alloc_node(NodeKind::Text(text.to_string()));
        self.append_child(parent, tid);
    }

    /// Removes all whitespace-only text nodes in the document (matching `XmlService.removeWhitespace`).
    pub fn remove_whitespace(&mut self) {
        let mut to_remove = Vec::new();
        for node in &self.nodes {
            if !node.detached
                && let NodeKind::Text(s) = &node.kind
                && s.trim().is_empty()
            {
                to_remove.push(node.id);
            }
        }
        for id in to_remove {
            self.remove_node(id);
        }
    }

    /// Returns all element descendants of `subtree_root` (inclusive if `include_self`) in document order.
    pub fn descendants_elements(&self, subtree_root: NodeId, include_self: bool) -> Vec<NodeId> {
        let mut out = Vec::new();
        self.walk_elements(subtree_root, include_self, &mut out);
        out
    }

    fn walk_elements(&self, id: NodeId, include_self: bool, out: &mut Vec<NodeId>) {
        if self.nodes[id].detached {
            return;
        }
        if include_self && self.is_element(id) {
            out.push(id);
        }
        for &cid in &self.nodes[id].children {
            self.walk_elements(cid, true, out);
        }
    }

    /// Finds elements matching `(namespace_uri, local_name)` in document order under `root`.
    pub fn find_elements_ns(&self, root: NodeId, ns_uri: &str, local_name: &str) -> Vec<NodeId> {
        self.descendants_elements(root, true)
            .into_iter()
            .filter(|&id| {
                self.element(id)
                    .is_some_and(|el| el.namespace_uri == ns_uri && el.local_name == local_name)
            })
            .collect()
    }

    /// Finds direct child elements matching `(namespace_uri, local_name)`.
    pub fn child_elements_ns(&self, parent: NodeId, ns_uri: &str, local_name: &str) -> Vec<NodeId> {
        self.nodes[parent]
            .children
            .iter()
            .copied()
            .filter(|&cid| {
                !self.nodes[cid].detached
                    && self
                        .element(cid)
                        .is_some_and(|el| el.namespace_uri == ns_uri && el.local_name == local_name)
            })
            .collect()
    }

    /// Finds the first element matching an ID value across `Id`, `id`, `ID`, `wsu:Id`, and `xml:id`.
    pub fn resolve_element_by_id(&self, id_value: &str) -> Option<NodeId> {
        let doc_el = self.document_element()?;
        for eid in self.descendants_elements(doc_el, true) {
            let el = self.element(eid)?;
            for attr in &el.attrs {
                let is_id_attr = (attr.namespace_uri.is_empty()
                    && matches!(attr.local_name.as_str(), "Id" | "id" | "ID"))
                    || (attr.namespace_uri == WSU_NS && attr.local_name == "Id")
                    || (attr.namespace_uri == XML_NS && attr.local_name == "id");
                if is_id_attr && attr.value == id_value {
                    return Some(eid);
                }
            }
        }
        None
    }

    /// Computes all in-scope namespaces (`prefix -> uri`) at `elem_id` from document root down to `elem_id`.
    /// Excludes `xml` (handled implicitly) and stores `"" -> ""` when default namespace is empty/undeclared.
    pub fn in_scope_namespaces(&self, elem_id: NodeId) -> BTreeMap<String, String> {
        let mut chain = Vec::new();
        let mut cur = Some(elem_id);
        while let Some(id) = cur {
            if self.is_element(id) {
                chain.push(id);
            }
            cur = self.nodes[id].parent;
        }
        chain.reverse();

        let mut scope = BTreeMap::new();
        for id in chain {
            if let Some(el) = self.element(id) {
                for decl in &el.ns_decls {
                    if decl.prefix == "xml" {
                        continue;
                    }
                    if decl.prefix.is_empty() && decl.uri.is_empty() {
                        scope.remove("");
                    } else {
                        scope.insert(decl.prefix.clone(), decl.uri.clone());
                    }
                }
            }
        }
        scope
    }

    /// Returns ancestor element IDs of `elem_id` from outermost (document element) to immediate parent.
    pub fn ancestor_elements(&self, elem_id: NodeId) -> Vec<NodeId> {
        let mut chain = Vec::new();
        let mut cur = self.nodes[elem_id].parent;
        while let Some(id) = cur {
            if self.is_element(id) {
                chain.push(id);
            }
            cur = self.nodes[id].parent;
        }
        chain.reverse();
        chain
    }

    /// Serializes the DOM document back to a lossless XML string (`DocumentWrapper.toString()` equivalent).
    pub fn to_xml_string(&self) -> String {
        let mut out = String::new();
        out.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"no\"?>");
        for &cid in &self.nodes[self.root_doc].children {
            self.write_xml_node(cid, &mut out);
        }
        out
    }

    fn write_xml_node(&self, id: NodeId, out: &mut String) {
        if self.nodes[id].detached {
            return;
        }
        match &self.nodes[id].kind {
            NodeKind::Document => {
                for &cid in &self.nodes[id].children {
                    self.write_xml_node(cid, out);
                }
            }
            NodeKind::Element(el) => {
                let qname = el.qname();
                out.push('<');
                out.push_str(&qname);
                for decl in &el.ns_decls {
                    out.push(' ');
                    if decl.prefix.is_empty() {
                        out.push_str("xmlns=\"");
                    } else {
                        out.push_str("xmlns:");
                        out.push_str(&decl.prefix);
                        out.push_str("=\"");
                    }
                    escape_xml_attr(&decl.uri, out);
                    out.push('"');
                }
                for attr in &el.attrs {
                    out.push(' ');
                    out.push_str(&attr.qname());
                    out.push_str("=\"");
                    escape_xml_attr(&attr.value, out);
                    out.push('"');
                }
                let active_children: Vec<NodeId> = self.nodes[id]
                    .children
                    .iter()
                    .copied()
                    .filter(|&cid| !self.nodes[cid].detached)
                    .collect();
                if active_children.is_empty() {
                    out.push_str("/>");
                } else {
                    out.push('>');
                    for cid in active_children {
                        self.write_xml_node(cid, out);
                    }
                    out.push_str("</");
                    out.push_str(&qname);
                    out.push('>');
                }
            }
            NodeKind::Text(s) => {
                escape_xml_text(s, out);
            }
            NodeKind::Comment(c) => {
                out.push_str("<!--");
                out.push_str(c);
                out.push_str("-->");
            }
            NodeKind::ProcessingInstruction { target, data } => {
                out.push_str("<?");
                out.push_str(target);
                if let Some(d) = data
                    && !d.is_empty()
                {
                    out.push(' ');
                    out.push_str(d);
                }
                out.push_str("?>");
            }
        }
    }
}

fn initial_ns_scope() -> BTreeMap<String, String> {
    let mut m = BTreeMap::new();
    m.insert("xml".to_string(), XML_NS.to_string());
    m
}

fn split_qname(qname: &str) -> (&str, &str) {
    match qname.split_once(':') {
        Some((p, l)) => (p, l),
        None => ("", qname),
    }
}

fn split_pi(raw: &str) -> (String, Option<String>) {
    let trimmed = raw.trim_start();
    if let Some(idx) = trimmed.find(char::is_whitespace) {
        let target = trimmed[..idx].to_string();
        let rest = trimmed[idx..].trim_start();
        let data = if rest.is_empty() {
            None
        } else {
            Some(rest.to_string())
        };
        (target, data)
    } else {
        (trimmed.to_string(), None)
    }
}

/// Normalizes literal `\r\n` and standalone `\r` to `\n` per XML 1.0 §2.11.
fn normalize_xml_line_endings(s: &str) -> String {
    if !s.contains('\r') {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\r' {
            out.push('\n');
            if i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
                i += 2;
            } else {
                i += 1;
            }
        } else {
            let ch = s[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

/// Unescapes XML text content (decoding character references like `&#13;` -> `\r` and predefined
/// entities, while rejecting any custom/external general entities).
fn unescape_text_value(raw: &str) -> Result<String, AppError> {
    if !raw.contains('&') {
        return Ok(raw.to_string());
    }
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(ch) = chars.next() {
        if ch == '&' {
            let mut ref_name = String::new();
            let mut found_semi = false;
            for rch in chars.by_ref() {
                if rch == ';' {
                    found_semi = true;
                    break;
                }
                ref_name.push(rch);
            }
            if !found_semi || ref_name.is_empty() {
                return Err(AppError::client(
                    "Cannot read XML: unterminated entity reference in text",
                ));
            }
            out.push(decode_entity_or_char_ref(&ref_name)?);
        } else {
            out.push(ch);
        }
    }
    Ok(out)
}

/// Unescapes an XML 1.0 attribute value per §3.3.3:
/// - Literal `\t`, `\n`, `\r` normalize to `' '` (`0x20`).
/// - Character references (`&#...;` / `&#x...;`) decode to their literal character (NOT normalized to space).
/// - Predefined entities (`&amp;`, `&lt;`, `&gt;`, `&quot;`, `&apos;`) decode to literal characters.
/// - Any non-predefined general entity reference is rejected.
fn unescape_attr_value(raw: &str) -> Result<String, AppError> {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '\t' | '\n' | '\r' => out.push(' '),
            '&' => {
                let mut ref_name = String::new();
                let mut found_semi = false;
                for rch in chars.by_ref() {
                    if rch == ';' {
                        found_semi = true;
                        break;
                    }
                    ref_name.push(rch);
                }
                if !found_semi || ref_name.is_empty() {
                    return Err(AppError::client(
                        "Cannot read XML: unterminated entity reference in attribute",
                    ));
                }
                out.push(decode_entity_or_char_ref(&ref_name)?);
            }
            other => out.push(other),
        }
    }
    Ok(out)
}

fn decode_entity_or_char_ref(ref_name: &str) -> Result<char, AppError> {
    match ref_name {
        "amp" => Ok('&'),
        "lt" => Ok('<'),
        "gt" => Ok('>'),
        "quot" => Ok('"'),
        "apos" => Ok('\''),
        _ if ref_name.starts_with("#x") || ref_name.starts_with("#X") => {
            let hex_str = &ref_name[2..];
            let code = u32::from_str_radix(hex_str, 16)
                .map_err(|_| AppError::client("Cannot read XML: invalid hex character reference"))?;
            char::from_u32(code)
                .ok_or_else(|| AppError::client("Cannot read XML: invalid Unicode scalar value"))
        }
        _ if let Some(dec_str) = ref_name.strip_prefix('#') => {
            let code = dec_str.parse::<u32>().map_err(|_| {
                AppError::client("Cannot read XML: invalid decimal character reference")
            })?;
            char::from_u32(code)
                .ok_or_else(|| AppError::client("Cannot read XML: invalid Unicode scalar value"))
        }
        _ => Err(AppError::client(format!(
            "Cannot read XML: custom/external entity '&{ref_name};' is disallowed"
        ))),
    }
}

fn escape_xml_text(s: &str, out: &mut String) {
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\r' => out.push_str("&#13;"),
            other => out.push(other),
        }
    }
}

fn escape_xml_attr(s: &str, out: &mut String) {
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '"' => out.push_str("&quot;"),
            '\t' => out.push_str("&#9;"),
            '\n' => out.push_str("&#10;"),
            '\r' => out.push_str("&#13;"),
            other => out.push(other),
        }
    }
}

/// Scans XML outside comments and CDATA sections to reject:
/// - Any `<!ENTITY ...>` declaration (prevents XXE and Billion Laughs entity expansion).
/// - Any `<!DOCTYPE ... SYSTEM ...>` or `<!DOCTYPE ... PUBLIC ...>` external DTD reference.
fn validate_no_xxe_or_entities(xml: &str) -> Result<(), AppError> {
    let bytes = xml.as_bytes();
    let len = bytes.len();
    let mut i = 0;

    while i < len {
        if bytes[i..].starts_with(b"<!--") {
            if let Some(end) = find_subslice(&bytes[i + 4..], b"-->") {
                i += 4 + end + 3;
                continue;
            } else {
                return Err(AppError::client("Cannot read XML: unclosed comment"));
            }
        }
        if bytes[i..].starts_with(b"<![CDATA[") {
            if let Some(end) = find_subslice(&bytes[i + 9..], b"]]>") {
                i += 9 + end + 3;
                continue;
            } else {
                return Err(AppError::client("Cannot read XML: unclosed CDATA section"));
            }
        }
        if starts_with_ignore_ascii_case(&bytes[i..], b"<!ENTITY") {
            return Err(AppError::client(
                "Cannot read XML: ENTITY declarations (XXE) are disallowed",
            ));
        }
        if starts_with_ignore_ascii_case(&bytes[i..], b"<!DOCTYPE") {
            let start = i + 9;
            let mut j = start;
            let mut bracket_depth = 0usize;
            let mut in_quote: Option<u8> = None;
            while j < len {
                let b = bytes[j];
                if let Some(q) = in_quote {
                    if b == q {
                        in_quote = None;
                    }
                    j += 1;
                    continue;
                }
                match b {
                    b'"' | b'\'' => in_quote = Some(b),
                    b'[' => bracket_depth += 1,
                    b']' => bracket_depth = bracket_depth.saturating_sub(1),
                    b'>' if bracket_depth == 0 => break,
                    _ => {
                        if starts_with_ignore_ascii_case(&bytes[j..], b"<!ENTITY") {
                            return Err(AppError::client(
                                "Cannot read XML: ENTITY declarations in DOCTYPE are disallowed",
                            ));
                        }
                        if bracket_depth == 0
                            && (starts_with_keyword_ignore_ascii_case(&bytes[j..], b"SYSTEM")
                                || starts_with_keyword_ignore_ascii_case(&bytes[j..], b"PUBLIC"))
                        {
                            return Err(AppError::client(
                                "Cannot read XML: external DTD (SYSTEM/PUBLIC) is disallowed",
                            ));
                        }
                    }
                }
                j += 1;
            }
            if j >= len {
                return Err(AppError::client("Cannot read XML: unclosed DOCTYPE"));
            }
            i = j + 1;
            continue;
        }
        i += 1;
    }

    Ok(())
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn starts_with_ignore_ascii_case(haystack: &[u8], prefix: &[u8]) -> bool {
    haystack.len() >= prefix.len() && haystack[..prefix.len()].eq_ignore_ascii_case(prefix)
}

fn starts_with_keyword_ignore_ascii_case(haystack: &[u8], kw: &[u8]) -> bool {
    starts_with_ignore_ascii_case(haystack, kw)
        && haystack
            .get(kw.len())
            .is_some_and(|b| b.is_ascii_whitespace() || *b == b'"' || *b == b'\'')
}
