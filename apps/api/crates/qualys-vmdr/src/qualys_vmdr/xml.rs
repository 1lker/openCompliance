//! Zero-dependency, depth-aware, fail-closed XML reader for Qualys VM API v2 responses.
//!
//! Security properties:
//! - Performs markup-aware declaration scanning that skips `<!-- ... -->` comments and
//!   `<![CDATA[...]]>` sections so literal HTML/text such as `<!DOCTYPE html>` inside CDATA does
//!   not break parsing.
//! - In [`root_element`], allows and ignores at most one bare external-DTD-only prolog declaration
//!   `<!DOCTYPE <NAME> SYSTEM "<url>">` before the root element (as emitted by Qualys VM API v2
//!   responses) without ever fetching external URLs.
//! - Rejects any internal DTD subset (`[...]`), any `<!DOCTYPE` after root start or in fragments,
//!   and any `<!ENTITY`, `<!ELEMENT`, `<!ATTLIST`, or `<!NOTATION` declaration (ASCII
//!   case-insensitive) outside CDATA/comments to prevent XXE and billion-laughs entity expansion.
//! - Rejects any other unknown `<!...>` declaration.
//! - Caps nesting depth ([`MAX_DEPTH`]) and total elements parsed ([`MAX_ELEMENTS`]).
//! - Validates balanced opening/closing tags across the entire parsed slice.
//! - Decodes standard XML entities (`&amp;`, `&lt;`, `&gt;`, `&quot;`, `&apos;`) and numeric
//!   character references (`&#...;`, `&#x...;`) in a single pass without double-unescaping,
//!   rejecting unknown entities and NUL/invalid scalar values.

/// Maximum permitted XML element nesting depth.
pub const MAX_DEPTH: usize = 64;

/// Maximum permitted XML elements parsed in one document or fragment.
pub const MAX_ELEMENTS: usize = 250_000;

/// Why an XML payload was rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum XmlError {
    /// Payload contained a forbidden DTD/entity declaration (internal DTD subset, non-prolog
    /// `<!DOCTYPE`, or any `<!ENTITY`/`<!ELEMENT`/`<!ATTLIST`/`<!NOTATION` outside CDATA/comments).
    ForbiddenDtdOrEntity,
    /// Nesting depth exceeded [`MAX_DEPTH`].
    MaxDepthExceeded,
    /// Total element count exceeded [`MAX_ELEMENTS`].
    MaxElementsExceeded,
    /// Malformed, unclosed, mismatched, or invalid XML syntax/entity.
    Malformed,
}

/// Performs markup-aware scanning over `xml` (skipping `<!--...-->` comments, `<![CDATA[...]]>`
/// sections, and `<?...?>` processing instructions) and rejects any `<!DOCTYPE`, `<!ENTITY`,
/// `<!ELEMENT`, `<!ATTLIST`, or `<!NOTATION` declaration (ASCII case-insensitive).
pub fn reject_dtd_or_entity(xml: &str) -> Result<(), XmlError> {
    scan_markup_declarations(xml, false)
}

fn is_forbidden_declaration(tail: &[u8]) -> bool {
    starts_with_ignore_ascii_case(tail, b"<!doctype")
        || starts_with_ignore_ascii_case(tail, b"<!entity")
        || starts_with_ignore_ascii_case(tail, b"<!element")
        || starts_with_ignore_ascii_case(tail, b"<!attlist")
        || starts_with_ignore_ascii_case(tail, b"<!notation")
}

/// Validates and consumes a bare external-DTD-only `<!DOCTYPE <NAME> SYSTEM "<url>">` prolog
/// declaration (with `"` or `'` quotes and no `[` internal DTD subset). Never fetches the URL.
fn parse_prolog_external_doctype(tail: &str) -> Result<usize, XmlError> {
    let after_keyword = tail
        .strip_prefix("<!DOCTYPE")
        .ok_or(XmlError::ForbiddenDtdOrEntity)?;
    let bytes = after_keyword.as_bytes();
    let mut idx = 0usize;

    let ws_start = idx;
    while idx < bytes.len() && bytes[idx].is_ascii_whitespace() {
        idx += 1;
    }
    if idx == ws_start {
        return Err(XmlError::ForbiddenDtdOrEntity);
    }

    let name_start = idx;
    while idx < bytes.len() && !bytes[idx].is_ascii_whitespace() {
        idx += 1;
    }
    let name = &after_keyword[name_start..idx];
    if !is_valid_tag_name(name) {
        return Err(XmlError::ForbiddenDtdOrEntity);
    }

    let ws_start = idx;
    while idx < bytes.len() && bytes[idx].is_ascii_whitespace() {
        idx += 1;
    }
    if idx == ws_start {
        return Err(XmlError::ForbiddenDtdOrEntity);
    }

    if !after_keyword[idx..].starts_with("SYSTEM") {
        return Err(XmlError::ForbiddenDtdOrEntity);
    }
    idx += "SYSTEM".len();

    let ws_start = idx;
    while idx < bytes.len() && bytes[idx].is_ascii_whitespace() {
        idx += 1;
    }
    if idx == ws_start {
        return Err(XmlError::ForbiddenDtdOrEntity);
    }

    let quote = *bytes.get(idx).ok_or(XmlError::ForbiddenDtdOrEntity)?;
    if quote != b'"' && quote != b'\'' {
        return Err(XmlError::ForbiddenDtdOrEntity);
    }
    idx += 1;
    let literal_start = idx;
    while idx < bytes.len() && bytes[idx] != quote {
        let byte = bytes[idx];
        if matches!(byte, b'<' | b'>' | b'[' | b']') || byte < 0x20 || byte == 0x7f {
            return Err(XmlError::ForbiddenDtdOrEntity);
        }
        idx += 1;
    }
    if idx >= bytes.len() || idx == literal_start {
        return Err(XmlError::ForbiddenDtdOrEntity);
    }
    idx += 1;

    while idx < bytes.len() && bytes[idx].is_ascii_whitespace() {
        idx += 1;
    }
    if bytes.get(idx) != Some(&b'>') {
        return Err(XmlError::ForbiddenDtdOrEntity);
    }
    Ok("<!DOCTYPE".len() + idx + 1)
}

fn scan_markup_declarations(
    xml: &str,
    allow_prolog_external_doctype: bool,
) -> Result<(), XmlError> {
    let mut cursor = 0usize;
    let mut seen_root = false;
    let mut seen_doctype = false;

    while cursor < xml.len() {
        let Some(rel_lt) = xml[cursor..].find('<') else {
            break;
        };
        let open_start = cursor + rel_lt;
        let tail = &xml[open_start..];

        if let Some(rest) = tail.strip_prefix("<!--") {
            let rel_end = rest.find("-->").ok_or(XmlError::Malformed)?;
            cursor = open_start + 4 + rel_end + 3;
            continue;
        }
        if let Some(rest) = tail.strip_prefix("<![CDATA[") {
            let rel_end = rest.find("]]>").ok_or(XmlError::Malformed)?;
            cursor = open_start + 9 + rel_end + 3;
            continue;
        }
        if let Some(rest) = tail.strip_prefix("<?") {
            let rel_end = rest.find("?>").ok_or(XmlError::Malformed)?;
            cursor = open_start + 2 + rel_end + 2;
            continue;
        }
        if tail.starts_with("<!") {
            if allow_prolog_external_doctype
                && !seen_root
                && !seen_doctype
                && starts_with_ignore_ascii_case(tail.as_bytes(), b"<!doctype")
            {
                let consumed = parse_prolog_external_doctype(tail)?;
                seen_doctype = true;
                cursor = open_start + consumed;
                continue;
            }
            if is_forbidden_declaration(tail.as_bytes()) {
                return Err(XmlError::ForbiddenDtdOrEntity);
            }
            return Err(XmlError::Malformed);
        }

        seen_root = true;
        let open_end = find_tag_end(xml, open_start + 1).ok_or(XmlError::Malformed)?;
        cursor = open_end + 1;
    }
    Ok(())
}

fn starts_with_ignore_ascii_case(haystack: &[u8], needle_lower: &[u8]) -> bool {
    haystack.len() >= needle_lower.len()
        && haystack[..needle_lower.len()]
            .iter()
            .zip(needle_lower.iter())
            .all(|(h, n)| h.to_ascii_lowercase() == *n)
}

/// Decodes XML character entities (`&amp;`, `&lt;`, `&gt;`, `&quot;`, `&apos;`, decimal `&#...;`,
/// and hexadecimal `&#x...;` / `&#X...;`) in a single pass without double-unescaping.
pub fn unescape(text: &str) -> Result<String, XmlError> {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after_amp = &rest[amp + 1..];
        let Some(semi) = after_amp.find(';') else {
            return Err(XmlError::Malformed);
        };
        let entity = &after_amp[..semi];
        match entity {
            "amp" => out.push('&'),
            "lt" => out.push('<'),
            "gt" => out.push('>'),
            "quot" => out.push('"'),
            "apos" => out.push('\''),
            other => {
                let Some(num) = other.strip_prefix('#') else {
                    return Err(XmlError::Malformed);
                };
                let code =
                    if let Some(hex) = num.strip_prefix('x').or_else(|| num.strip_prefix('X')) {
                        if hex.is_empty() || hex.len() > 8 {
                            return Err(XmlError::Malformed);
                        }
                        u32::from_str_radix(hex, 16).map_err(|_| XmlError::Malformed)?
                    } else {
                        if num.is_empty() || num.len() > 10 {
                            return Err(XmlError::Malformed);
                        }
                        num.parse::<u32>().map_err(|_| XmlError::Malformed)?
                    };
                if code == 0 {
                    return Err(XmlError::Malformed);
                }
                let ch = char::from_u32(code).ok_or(XmlError::Malformed)?;
                out.push(ch);
            }
        }
        rest = &after_amp[semi + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

fn local_name(raw: &str) -> &str {
    raw.rsplit(':').next().unwrap_or(raw)
}

fn is_valid_tag_name(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    let first_ok = first.is_ascii_alphabetic() || first == '_' || first == ':';
    first_ok && chars.all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.' | ':'))
}

/// Finds the closing `>` of a tag starting at `start` (pointing just past `<`), ignoring `>`
/// inside quoted attribute values and rejecting nested unquoted `<`.
fn find_tag_end(xml: &str, start: usize) -> Option<usize> {
    let mut quote: Option<u8> = None;
    for (offset, byte) in xml[start..].bytes().enumerate() {
        match quote {
            Some(q) if byte == q => quote = None,
            Some(_) => {}
            None if byte == b'"' || byte == b'\'' => quote = Some(byte),
            None if byte == b'<' => return None,
            None if byte == b'>' => return Some(start + offset),
            None => {}
        }
    }
    None
}

/// Validates balanced tags, depth limit, element limit, and absence of DTD/ENTITY across `xml`,
/// extracting all direct child elements whose local tag name equals `target_tag`.
///
/// Each matched child returns `Some(inner)` for `<TAG>inner</TAG>` or `None` for `<TAG/>`.
pub fn direct_children<'a>(
    xml: &'a str,
    target_tag: &str,
) -> Result<Vec<Option<&'a str>>, XmlError> {
    direct_children_with_limits(xml, target_tag, MAX_DEPTH, MAX_ELEMENTS)
}

pub(crate) fn direct_children_with_limits<'a>(
    xml: &'a str,
    target_tag: &str,
    max_depth: usize,
    max_elements: usize,
) -> Result<Vec<Option<&'a str>>, XmlError> {
    reject_dtd_or_entity(xml)?;

    let mut results = Vec::new();
    let mut stack: Vec<&'a str> = Vec::new();
    let mut capture_start: Option<usize> = None;
    let mut element_count = 0usize;
    let mut cursor = 0usize;

    while cursor < xml.len() {
        let Some(rel_lt) = xml[cursor..].find('<') else {
            break;
        };
        let open_start = cursor + rel_lt;
        let tail = &xml[open_start..];

        if let Some(rest) = tail.strip_prefix("<!--") {
            let rel_end = rest.find("-->").ok_or(XmlError::Malformed)?;
            cursor = open_start + 4 + rel_end + 3;
            continue;
        }
        if let Some(rest) = tail.strip_prefix("<![CDATA[") {
            let rel_end = rest.find("]]>").ok_or(XmlError::Malformed)?;
            cursor = open_start + 9 + rel_end + 3;
            continue;
        }
        if let Some(rest) = tail.strip_prefix("<?") {
            let rel_end = rest.find("?>").ok_or(XmlError::Malformed)?;
            cursor = open_start + 2 + rel_end + 2;
            continue;
        }
        if tail.starts_with("<!") {
            return Err(XmlError::Malformed);
        }

        let open_end = find_tag_end(xml, open_start + 1).ok_or(XmlError::Malformed)?;
        let raw_tag = xml[open_start + 1..open_end].trim();
        if raw_tag.is_empty() {
            return Err(XmlError::Malformed);
        }

        if let Some(close_rest) = raw_tag.strip_prefix('/') {
            let close_trimmed = close_rest.trim();
            if close_trimmed.is_empty() || close_trimmed.contains(char::is_whitespace) {
                return Err(XmlError::Malformed);
            }
            let close_name = local_name(close_trimmed);
            if stack.pop() != Some(close_name) {
                return Err(XmlError::Malformed);
            }
            if stack.is_empty()
                && let Some(content_start) = capture_start.take()
            {
                results.push(Some(&xml[content_start..open_start]));
            }
        } else if let Some(self_closing_rest) = raw_tag.strip_suffix('/') {
            let name_token = self_closing_rest.split_whitespace().next().unwrap_or("");
            if !is_valid_tag_name(name_token) {
                return Err(XmlError::Malformed);
            }
            element_count = element_count.saturating_add(1);
            if element_count > max_elements {
                return Err(XmlError::MaxElementsExceeded);
            }
            if stack.len() + 1 > max_depth {
                return Err(XmlError::MaxDepthExceeded);
            }
            let tag_name = local_name(name_token);
            if stack.is_empty() && tag_name == target_tag {
                results.push(None);
            }
        } else {
            let name_token = raw_tag.split_whitespace().next().unwrap_or("");
            if !is_valid_tag_name(name_token) {
                return Err(XmlError::Malformed);
            }
            element_count = element_count.saturating_add(1);
            if element_count > max_elements {
                return Err(XmlError::MaxElementsExceeded);
            }
            if stack.len() + 1 > max_depth {
                return Err(XmlError::MaxDepthExceeded);
            }
            let tag_name = local_name(name_token);
            if stack.is_empty() && tag_name == target_tag {
                capture_start = Some(open_end + 1);
            }
            stack.push(tag_name);
        }

        cursor = open_end + 1;
    }

    if !stack.is_empty() {
        return Err(XmlError::Malformed);
    }
    Ok(results)
}

/// Requires exactly one root element in `xml`, returning `(root_local_name, inner_or_none)` after
/// enforcing DTD/entity restrictions (allowing at most one bare external-DTD-only prolog
/// `<!DOCTYPE <NAME> SYSTEM "<url>">`), balanced tags, nesting depth, and element count limits.
pub fn root_element(xml: &str) -> Result<(&str, Option<&str>), XmlError> {
    scan_markup_declarations(xml, true)?;

    let mut root: Option<(&str, Option<&str>)> = None;
    let mut stack: Vec<&str> = Vec::new();
    let mut root_capture_start: Option<usize> = None;
    let mut seen_doctype = false;
    let mut element_count = 0usize;
    let mut cursor = 0usize;

    while cursor < xml.len() {
        let Some(rel_lt) = xml[cursor..].find('<') else {
            if stack.is_empty() && !xml[cursor..].trim().is_empty() {
                return Err(XmlError::Malformed);
            }
            break;
        };
        let open_start = cursor + rel_lt;
        if stack.is_empty() && !xml[cursor..open_start].trim().is_empty() {
            return Err(XmlError::Malformed);
        }
        let tail = &xml[open_start..];

        if let Some(rest) = tail.strip_prefix("<!--") {
            let rel_end = rest.find("-->").ok_or(XmlError::Malformed)?;
            cursor = open_start + 4 + rel_end + 3;
            continue;
        }
        if let Some(rest) = tail.strip_prefix("<![CDATA[") {
            if stack.is_empty() {
                return Err(XmlError::Malformed);
            }
            let rel_end = rest.find("]]>").ok_or(XmlError::Malformed)?;
            cursor = open_start + 9 + rel_end + 3;
            continue;
        }
        if let Some(rest) = tail.strip_prefix("<?") {
            let rel_end = rest.find("?>").ok_or(XmlError::Malformed)?;
            cursor = open_start + 2 + rel_end + 2;
            continue;
        }
        if tail.starts_with("<!") {
            if root.is_none()
                && stack.is_empty()
                && !seen_doctype
                && starts_with_ignore_ascii_case(tail.as_bytes(), b"<!doctype")
            {
                let consumed = parse_prolog_external_doctype(tail)?;
                seen_doctype = true;
                cursor = open_start + consumed;
                continue;
            }
            return Err(XmlError::Malformed);
        }

        let open_end = find_tag_end(xml, open_start + 1).ok_or(XmlError::Malformed)?;
        let raw_tag = xml[open_start + 1..open_end].trim();
        if raw_tag.is_empty() {
            return Err(XmlError::Malformed);
        }

        if let Some(close_rest) = raw_tag.strip_prefix('/') {
            let close_trimmed = close_rest.trim();
            if close_trimmed.is_empty() || close_trimmed.contains(char::is_whitespace) {
                return Err(XmlError::Malformed);
            }
            let close_name = local_name(close_trimmed);
            if stack.pop() != Some(close_name) {
                return Err(XmlError::Malformed);
            }
            if stack.is_empty() {
                let content_start = root_capture_start.take().ok_or(XmlError::Malformed)?;
                if let Some((name, inner)) = root.as_mut() {
                    debug_assert_eq!(*name, close_name);
                    *inner = Some(&xml[content_start..open_start]);
                }
            }
        } else if let Some(self_closing_rest) = raw_tag.strip_suffix('/') {
            let name_token = self_closing_rest.split_whitespace().next().unwrap_or("");
            if !is_valid_tag_name(name_token) {
                return Err(XmlError::Malformed);
            }
            element_count = element_count.saturating_add(1);
            if element_count > MAX_ELEMENTS {
                return Err(XmlError::MaxElementsExceeded);
            }
            if stack.len() + 1 > MAX_DEPTH {
                return Err(XmlError::MaxDepthExceeded);
            }
            let tag_name = local_name(name_token);
            if stack.is_empty() {
                if root.is_some() {
                    return Err(XmlError::Malformed);
                }
                root = Some((tag_name, None));
            }
        } else {
            let name_token = raw_tag.split_whitespace().next().unwrap_or("");
            if !is_valid_tag_name(name_token) {
                return Err(XmlError::Malformed);
            }
            element_count = element_count.saturating_add(1);
            if element_count > MAX_ELEMENTS {
                return Err(XmlError::MaxElementsExceeded);
            }
            if stack.len() + 1 > MAX_DEPTH {
                return Err(XmlError::MaxDepthExceeded);
            }
            let tag_name = local_name(name_token);
            if stack.is_empty() {
                if root.is_some() {
                    return Err(XmlError::Malformed);
                }
                root = Some((tag_name, None));
                root_capture_start = Some(open_end + 1);
            }
            stack.push(tag_name);
        }

        cursor = open_end + 1;
    }

    if !stack.is_empty() {
        return Err(XmlError::Malformed);
    }
    root.ok_or(XmlError::Malformed)
}

/// Requires at most one direct child with local name `tag`, returning `Ok(None)` when absent or
/// self-closing (`<TAG/>`), `Ok(Some(inner))` for `<TAG>inner</TAG>`, or `Err` if duplicated or
/// malformed.
pub fn optional_single_direct_child<'a>(
    xml: &'a str,
    tag: &str,
) -> Result<Option<&'a str>, XmlError> {
    let children = direct_children(xml, tag)?;
    if children.len() > 1 {
        return Err(XmlError::Malformed);
    }
    Ok(children.into_iter().next().flatten())
}

/// Decodes text inside a leaf XML element, supporting comments and CDATA sections while rejecting
/// unexpected nested child tags.
pub fn leaf_text(inner: &str) -> Result<String, XmlError> {
    reject_dtd_or_entity(inner)?;
    let mut out = String::with_capacity(inner.len());
    let mut cursor = 0usize;
    while cursor < inner.len() {
        let Some(rel_lt) = inner[cursor..].find('<') else {
            out.push_str(&unescape(&inner[cursor..])?);
            break;
        };
        let pos = cursor + rel_lt;
        if pos > cursor {
            out.push_str(&unescape(&inner[cursor..pos])?);
        }
        let tail = &inner[pos..];
        if let Some(rest) = tail.strip_prefix("<![CDATA[") {
            let rel_end = rest.find("]]>").ok_or(XmlError::Malformed)?;
            out.push_str(&rest[..rel_end]);
            cursor = pos + 9 + rel_end + 3;
        } else if let Some(rest) = tail.strip_prefix("<!--") {
            let rel_end = rest.find("-->").ok_or(XmlError::Malformed)?;
            cursor = pos + 4 + rel_end + 3;
        } else {
            return Err(XmlError::Malformed);
        }
    }
    Ok(out)
}

/// Reads trimmed non-empty text of the first direct child named `tag`.
pub fn direct_text(xml: &str, tag: &str) -> Result<Option<String>, XmlError> {
    let children = direct_children(xml, tag)?;
    let Some(Some(inner)) = children.first() else {
        return Ok(None);
    };
    let decoded = leaf_text(inner)?;
    let trimmed = decoded.trim();
    if trimmed.is_empty() {
        Ok(None)
    } else {
        Ok(Some(trimmed.to_owned()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_doctype_and_entity_case_insensitively() {
        assert_eq!(
            root_element(
                r#"<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><A/>"#
            ),
            Err(XmlError::ForbiddenDtdOrEntity)
        );
        assert_eq!(
            root_element("<!doctype ROOT><ROOT/>"),
            Err(XmlError::ForbiddenDtdOrEntity)
        );
        assert_eq!(
            direct_children("<!EnTiTy lol \"lol\"><a>1</a>", "a"),
            Err(XmlError::ForbiddenDtdOrEntity)
        );
    }

    #[test]
    fn enforces_max_depth_and_max_elements() {
        let mut deep = String::new();
        for _ in 0..=MAX_DEPTH {
            deep.push_str("<A>");
        }
        for _ in 0..=MAX_DEPTH {
            deep.push_str("</A>");
        }
        assert_eq!(root_element(&deep), Err(XmlError::MaxDepthExceeded));

        let many = "<Item/>".repeat(12);
        assert_eq!(
            direct_children_with_limits(&many, "Item", MAX_DEPTH, 10),
            Err(XmlError::MaxElementsExceeded)
        );
        assert_eq!(
            direct_children_with_limits(&many, "Item", MAX_DEPTH, 12)
                .unwrap()
                .len(),
            12
        );
    }

    #[test]
    fn unescape_single_pass_and_rejects_unknown_or_nul() {
        assert_eq!(unescape("&amp;lt;tag&amp;gt;").unwrap(), "&lt;tag&gt;");
        assert_eq!(
            unescape("a&#x2F;b&#38;c&quot;d&apos;").unwrap(),
            "a/b&c\"d'"
        );
        assert_eq!(unescape("dangling&amp"), Err(XmlError::Malformed));
        assert_eq!(unescape("&xxe;"), Err(XmlError::Malformed));
        assert_eq!(unescape("&#0;"), Err(XmlError::Malformed));
        assert_eq!(unescape("&#x00;"), Err(XmlError::Malformed));
    }

    #[test]
    fn parses_cdata_comments_attributes_and_nested_same_tags() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<!-- <HOST>ignored</HOST> -->
<HOST_LIST_OUTPUT>
  <RESPONSE>
    <HOST_LIST>
      <HOST attr="a>b">
        <ID>1001</ID>
        <DNS><![CDATA[web-01.corp.example & raw]]></DNS>
        <QDS severity="CRITICAL">95</QDS>
      </HOST>
      <HOST/>
    </HOST_LIST>
  </RESPONSE>
</HOST_LIST_OUTPUT>"#;
        let (root_name, root_inner) = root_element(xml).unwrap();
        assert_eq!(root_name, "HOST_LIST_OUTPUT");
        let resp = optional_single_direct_child(root_inner.unwrap(), "RESPONSE")
            .unwrap()
            .unwrap();
        let list = optional_single_direct_child(resp, "HOST_LIST")
            .unwrap()
            .unwrap();
        let hosts = direct_children(list, "HOST").unwrap();
        assert_eq!(hosts.len(), 2);
        assert_eq!(
            direct_text(hosts[0].unwrap(), "ID").unwrap().as_deref(),
            Some("1001")
        );
        assert_eq!(
            direct_text(hosts[0].unwrap(), "DNS").unwrap().as_deref(),
            Some("web-01.corp.example & raw")
        );
        assert_eq!(
            direct_text(hosts[0].unwrap(), "QDS").unwrap().as_deref(),
            Some("95")
        );
        assert_eq!(hosts[1], None);
    }

    #[test]
    fn rejects_mismatched_unclosed_and_multi_root() {
        assert_eq!(root_element("<A></B>"), Err(XmlError::Malformed));
        assert_eq!(root_element("<A><B></A>"), Err(XmlError::Malformed));
        assert_eq!(root_element("<A/><B/>"), Err(XmlError::Malformed));
        assert_eq!(root_element("   "), Err(XmlError::Malformed));
        assert_eq!(leaf_text("text<nested/>"), Err(XmlError::Malformed));
    }

    #[test]
    fn allows_qualys_prolog_external_dtd_and_cdata_doctype_while_rejecting_internal_subsets() {
        let host_list = r#"<?xml version="1.0" encoding="UTF-8" ?>
<!DOCTYPE HOST_LIST_OUTPUT SYSTEM "https://qualysapi.qualys.com/api/2.0/fo/asset/host/dtd/list/output.dtd">
<HOST_LIST_OUTPUT>
  <RESPONSE>
    <HOST_LIST>
      <HOST>
        <ID>1001</ID>
        <OS><![CDATA[Ubuntu 24.04 <!DOCTYPE note>]]></OS>
      </HOST>
    </HOST_LIST>
  </RESPONSE>
</HOST_LIST_OUTPUT>"#;
        let (root_name, root_inner) = root_element(host_list).unwrap();
        assert_eq!(root_name, "HOST_LIST_OUTPUT");
        let resp = optional_single_direct_child(root_inner.unwrap(), "RESPONSE")
            .unwrap()
            .unwrap();
        let list = optional_single_direct_child(resp, "HOST_LIST")
            .unwrap()
            .unwrap();
        let hosts = direct_children(list, "HOST").unwrap();
        assert_eq!(
            direct_text(hosts[0].unwrap(), "OS").unwrap().as_deref(),
            Some("Ubuntu 24.04 <!DOCTYPE note>")
        );

        let detection_list = r#"<?xml version="1.0" encoding="UTF-8" ?>
<!DOCTYPE HOST_LIST_VM_DETECTION_OUTPUT SYSTEM "https://qualysapi.qualys.com/api/2.0/fo/asset/host/vm/detection/dtd/output.dtd">
<!-- <!DOCTYPE ignored-in-comment> <!ENTITY ignored-in-comment "x"> -->
<HOST_LIST_VM_DETECTION_OUTPUT>
  <RESPONSE>
    <!-- keep-alive for HOST_LIST_VM_DETECTION_OUTPUT  -->
    <HOST_LIST>
      <HOST>
        <ID>1001</ID>
        <DETECTION_LIST>
          <DETECTION>
            <QID>38611</QID>
            <RESULTS><![CDATA[<!DOCTYPE html><!ENTITY xxe SYSTEM "file:///etc/passwd"><html>ok</html>]]></RESULTS>
          </DETECTION>
        </DETECTION_LIST>
      </HOST>
    </HOST_LIST>
  </RESPONSE>
</HOST_LIST_VM_DETECTION_OUTPUT>"#;
        let (det_root, det_inner) = root_element(detection_list).unwrap();
        assert_eq!(det_root, "HOST_LIST_VM_DETECTION_OUTPUT");
        let det_resp = optional_single_direct_child(det_inner.unwrap(), "RESPONSE")
            .unwrap()
            .unwrap();
        let det_hosts = direct_children(
            optional_single_direct_child(det_resp, "HOST_LIST")
                .unwrap()
                .unwrap(),
            "HOST",
        )
        .unwrap();
        assert_eq!(det_hosts.len(), 1);

        let simple_return = r#"<?xml version="1.0" encoding="UTF-8" ?>
<!DOCTYPE SIMPLE_RETURN SYSTEM 'https://qualysapi.qualys.com/api/2.0/simple_return.dtd'>
<SIMPLE_RETURN><RESPONSE><CODE>1901</CODE></RESPONSE></SIMPLE_RETURN>"#;
        assert_eq!(root_element(simple_return).unwrap().0, "SIMPLE_RETURN");

        for forbidden in [
            r#"<?xml version="1.0"?><!DOCTYPE HOST_LIST_OUTPUT SYSTEM "https://qualysapi.qualys.com/api/2.0/output.dtd" [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><HOST_LIST_OUTPUT/>"#,
            r#"<?xml version="1.0"?><!DOCTYPE HOST_LIST_OUTPUT []><HOST_LIST_OUTPUT/>"#,
            r#"<?xml version="1.0"?><!DOCTYPE HOST_LIST_OUTPUT PUBLIC "-//Qualys//DTD//EN" "https://qualysapi.qualys.com/api/2.0/output.dtd"><HOST_LIST_OUTPUT/>"#,
            r#"<?xml version="1.0"?><!DOCTYPE A SYSTEM "https://qualysapi.qualys.com/a.dtd"><!DOCTYPE A SYSTEM "https://qualysapi.qualys.com/b.dtd"><A/>"#,
            r#"<A><!DOCTYPE B SYSTEM "https://qualysapi.qualys.com/b.dtd"></A>"#,
            r#"<A/><!DOCTYPE B SYSTEM "https://qualysapi.qualys.com/b.dtd">"#,
            r#"<?xml version="1.0"?><!ELEMENT foo ANY><foo/>"#,
            r#"<?xml version="1.0"?><!attlist foo id ID #IMPLIED><foo/>"#,
            r#"<?xml version="1.0"?><!NOTATION gif SYSTEM "gif"><foo/>"#,
        ] {
            assert_eq!(
                root_element(forbidden),
                Err(XmlError::ForbiddenDtdOrEntity),
                "must reject {forbidden}"
            );
        }

        assert_eq!(
            direct_children(
                r#"<!DOCTYPE A SYSTEM "https://qualysapi.qualys.com/a.dtd"><A/>"#,
                "A"
            ),
            Err(XmlError::ForbiddenDtdOrEntity)
        );
    }
}
