//! Shared depth-aware XML reader for AWS Query XML and S3 REST-XML responses
//! (CloudWatch `DescribeAlarms`, S3 bucket listings/subresources, and Elastic Load Balancing
//! `DescribeLoadBalancers` / `DescribeTargetGroups` / `DescribeTargetHealth`).
//!
//! Uses a tag stack so nested elements sharing a name (such as `<member>` inside `<AlarmActions>`
//! or `<Metrics>`) never prematurely close an outer element, validates balanced tags throughout,
//! and decodes XML character references in a single pass without double-unescaping.

/// Decodes XML character entities (`&amp;`, `&lt;`, `&gt;`, `&quot;`, `&apos;`, decimal `&#...;`,
/// and hexadecimal `&#x...;` / `&#X...;`) in a single pass without double-unescaping.
pub(super) fn unescape(text: &str) -> Result<String, ()> {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after_amp = &rest[amp + 1..];
        let Some(semi) = after_amp.find(';') else {
            return Err(());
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
                    return Err(());
                };
                let code =
                    if let Some(hex) = num.strip_prefix('x').or_else(|| num.strip_prefix('X')) {
                        u32::from_str_radix(hex, 16).map_err(|_| ())?
                    } else {
                        num.parse::<u32>().map_err(|_| ())?
                    };
                let ch = char::from_u32(code).ok_or(())?;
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

/// Finds the closing `>` of a tag starting at `start` (pointing just past `<`), ignoring `>`
/// inside quoted attribute values.
fn find_tag_end(xml: &str, start: usize) -> Option<usize> {
    let mut quote: Option<u8> = None;
    for (offset, byte) in xml[start..].bytes().enumerate() {
        match quote {
            Some(q) if byte == q => quote = None,
            Some(_) => {}
            None if byte == b'"' || byte == b'\'' => quote = Some(byte),
            None if byte == b'>' => return Some(start + offset),
            None => {}
        }
    }
    None
}

/// Extracts all direct child elements of `xml` whose local tag name equals `target_tag`, using a
/// tag stack so nested elements sharing the same name never prematurely close an outer element.
///
/// Each matched child returns `Some(inner)` for `<tag>inner</tag>` or `None` for `<tag/>`.
/// Returns `Err(())` if any tag in `xml` is unclosed, malformed, or mismatched.
pub(super) fn direct_children<'a>(
    xml: &'a str,
    target_tag: &str,
) -> Result<Vec<Option<&'a str>>, ()> {
    let mut results = Vec::new();
    let mut stack: Vec<&'a str> = Vec::new();
    let mut capture_start: Option<usize> = None;
    let mut cursor = 0_usize;

    while cursor < xml.len() {
        let Some(rel_lt) = xml[cursor..].find('<') else {
            break;
        };
        let open_start = cursor + rel_lt;
        let tail = &xml[open_start..];

        if let Some(rest) = tail.strip_prefix("<!--") {
            let rel_end = rest.find("-->").ok_or(())?;
            cursor = open_start + 4 + rel_end + 3;
            continue;
        }
        if let Some(rest) = tail.strip_prefix("<![CDATA[") {
            let rel_end = rest.find("]]>").ok_or(())?;
            cursor = open_start + 9 + rel_end + 3;
            continue;
        }
        if let Some(rest) = tail.strip_prefix("<?") {
            let rel_end = rest.find("?>").ok_or(())?;
            cursor = open_start + 2 + rel_end + 2;
            continue;
        }
        if tail.starts_with("<!") {
            let end = find_tag_end(xml, open_start + 2).ok_or(())?;
            cursor = end + 1;
            continue;
        }

        let open_end = find_tag_end(xml, open_start + 1).ok_or(())?;
        let raw_tag = xml[open_start + 1..open_end].trim();
        if raw_tag.is_empty() {
            return Err(());
        }

        if let Some(close_rest) = raw_tag.strip_prefix('/') {
            let close_token = close_rest.split_whitespace().next().unwrap_or("");
            if close_token.is_empty() {
                return Err(());
            }
            let close_name = local_name(close_token);
            if stack.pop() != Some(close_name) {
                return Err(());
            }
            if stack.is_empty()
                && let Some(content_start) = capture_start.take()
            {
                results.push(Some(&xml[content_start..open_start]));
            }
        } else if let Some(self_closing_rest) = raw_tag.strip_suffix('/') {
            let name_token = self_closing_rest.split_whitespace().next().unwrap_or("");
            if name_token.is_empty() {
                return Err(());
            }
            let tag_name = local_name(name_token);
            if stack.is_empty() && tag_name == target_tag {
                results.push(None);
            }
        } else {
            let name_token = raw_tag.split_whitespace().next().unwrap_or("");
            if name_token.is_empty() {
                return Err(());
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
        return Err(());
    }
    Ok(results)
}

/// Extracts all elements at any depth in `xml` whose local tag name equals `target_tag`, in
/// opening-tag order, validating balanced tags across the entire document.
///
/// Each matched element returns `Some(inner)` for `<tag>inner</tag>` or `None` for `<tag/>`.
/// Returns `Err(())` if any tag in `xml` is unclosed, malformed, or mismatched.
pub(super) fn find_all_elements<'a>(
    xml: &'a str,
    target_tag: &str,
) -> Result<Vec<Option<&'a str>>, ()> {
    let mut results: Vec<Option<&'a str>> = Vec::new();
    let mut stack: Vec<(&'a str, Option<(usize, usize)>)> = Vec::new();
    let mut cursor = 0_usize;

    while cursor < xml.len() {
        let Some(rel_lt) = xml[cursor..].find('<') else {
            break;
        };
        let open_start = cursor + rel_lt;
        let tail = &xml[open_start..];

        if let Some(rest) = tail.strip_prefix("<!--") {
            let rel_end = rest.find("-->").ok_or(())?;
            cursor = open_start + 4 + rel_end + 3;
            continue;
        }
        if let Some(rest) = tail.strip_prefix("<![CDATA[") {
            let rel_end = rest.find("]]>").ok_or(())?;
            cursor = open_start + 9 + rel_end + 3;
            continue;
        }
        if let Some(rest) = tail.strip_prefix("<?") {
            let rel_end = rest.find("?>").ok_or(())?;
            cursor = open_start + 2 + rel_end + 2;
            continue;
        }
        if tail.starts_with("<!") {
            let end = find_tag_end(xml, open_start + 2).ok_or(())?;
            cursor = end + 1;
            continue;
        }

        let open_end = find_tag_end(xml, open_start + 1).ok_or(())?;
        let raw_tag = xml[open_start + 1..open_end].trim();
        if raw_tag.is_empty() {
            return Err(());
        }

        if let Some(close_rest) = raw_tag.strip_prefix('/') {
            let close_token = close_rest.split_whitespace().next().unwrap_or("");
            if close_token.is_empty() {
                return Err(());
            }
            let close_name = local_name(close_token);
            let Some((open_name, capture)) = stack.pop() else {
                return Err(());
            };
            if open_name != close_name {
                return Err(());
            }
            if let Some((idx, content_start)) = capture {
                results[idx] = Some(&xml[content_start..open_start]);
            }
        } else if let Some(self_closing_rest) = raw_tag.strip_suffix('/') {
            let name_token = self_closing_rest.split_whitespace().next().unwrap_or("");
            if name_token.is_empty() {
                return Err(());
            }
            let tag_name = local_name(name_token);
            if tag_name == target_tag {
                results.push(None);
            }
        } else {
            let name_token = raw_tag.split_whitespace().next().unwrap_or("");
            if name_token.is_empty() {
                return Err(());
            }
            let tag_name = local_name(name_token);
            let capture = if tag_name == target_tag {
                let idx = results.len();
                results.push(None);
                Some((idx, open_end + 1))
            } else {
                None
            };
            stack.push((tag_name, capture));
        }

        cursor = open_end + 1;
    }

    if !stack.is_empty() {
        return Err(());
    }
    Ok(results)
}

/// Requires exactly one direct child with local name `tag`, returning `Ok(Some(inner))` for
/// `<tag>inner</tag>` or `Ok(None)` for `<tag/>`. Fails with `Err(())` if missing, duplicated, or
/// malformed.
pub(super) fn single_direct_child<'a>(xml: &'a str, tag: &str) -> Result<Option<&'a str>, ()> {
    let children = direct_children(xml, tag)?;
    if children.len() != 1 {
        return Err(());
    }
    Ok(children[0])
}

/// Decodes text inside a leaf XML element, supporting comments and CDATA sections while rejecting
/// unexpected nested child tags.
pub(super) fn leaf_text(inner: &str) -> Result<String, ()> {
    let mut out = String::with_capacity(inner.len());
    let mut cursor = 0_usize;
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
            let rel_end = rest.find("]]>").ok_or(())?;
            out.push_str(&rest[..rel_end]);
            cursor = pos + 9 + rel_end + 3;
        } else if let Some(rest) = tail.strip_prefix("<!--") {
            let rel_end = rest.find("-->").ok_or(())?;
            cursor = pos + 4 + rel_end + 3;
        } else {
            return Err(());
        }
    }
    Ok(out)
}

/// Reads trimmed non-empty text of the first direct child named `tag`.
pub(super) fn direct_text(xml: &str, tag: &str) -> Result<Option<String>, ()> {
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

/// Reads trimmed non-empty text of a direct child named `tag`, failing if more than one direct
/// child with that name is present.
pub(super) fn unique_direct_text(xml: &str, tag: &str) -> Result<Option<String>, ()> {
    let children = direct_children(xml, tag)?;
    if children.len() > 1 {
        return Err(());
    }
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

/// Reads raw (untrimmed) non-blank text of the first direct child named `tag`, preserving exact
/// pagination token bytes (`NextToken`, `NextMarker`, `ContinuationToken`).
pub(super) fn direct_raw_token(xml: &str, tag: &str) -> Result<Option<String>, ()> {
    let children = direct_children(xml, tag)?;
    let Some(Some(inner)) = children.first() else {
        return Ok(None);
    };
    let decoded = leaf_text(inner)?;
    if decoded.trim().is_empty() {
        Ok(None)
    } else {
        Ok(Some(decoded))
    }
}

/// Reads trimmed non-empty text of the first element at any depth named `tag`, validating balanced
/// XML throughout `xml`.
pub(super) fn first_text(xml: &str, tag: &str) -> Result<Option<String>, ()> {
    let matches = find_all_elements(xml, tag)?;
    let Some(Some(inner)) = matches.first() else {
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

/// Parses an XML boolean strictly (`true` or `false`, case-sensitive).
pub(super) fn parse_bool_strict(raw: &str) -> Result<bool, ()> {
    match raw {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(()),
    }
}

/// Parses an XML boolean case-insensitively (`true` or `false`).
pub(super) fn parse_bool_ascii_case(raw: &str) -> Result<bool, ()> {
    if raw.eq_ignore_ascii_case("true") {
        Ok(true)
    } else if raw.eq_ignore_ascii_case("false") {
        Ok(false)
    } else {
        Err(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unescape_decodes_named_and_numeric_entities_without_double_decoding() {
        assert_eq!(unescape("&amp;lt;tag&amp;gt;").unwrap(), "&lt;tag&gt;");
        assert_eq!(
            unescape("a&#x2F;b&#38;c&quot;d&apos;").unwrap(),
            "a/b&c\"d'"
        );
        assert!(unescape("dangling&amp").is_err());
        assert!(unescape("&unknown;").is_err());
    }

    #[test]
    fn direct_children_respects_nesting_depth_namespaces_comments_and_cdata() {
        let xml = r#"<?xml version="1.0"?>
<!-- <member>commented</member> -->
<member attr="a>b">
  <Name>outer</Name>
  <Nested><member>inner</member></Nested>
</member>
<ns:member/>"#;
        let kids = direct_children(xml, "member").unwrap();
        assert_eq!(kids.len(), 2);
        assert_eq!(
            direct_text(kids[0].unwrap(), "Name").unwrap().as_deref(),
            Some("outer")
        );
        assert_eq!(kids[1], None);

        assert_eq!(
            leaf_text("a<!-- skip --><![CDATA[<raw>&amp;]]>b").unwrap(),
            "a<raw>&amp;b"
        );
        assert!(leaf_text("<unexpected/>").is_err());
        assert!(direct_children("<a/><b", "a").is_err());
        assert!(direct_children("<a></b>", "a").is_err());
    }

    #[test]
    fn find_all_elements_preserves_order_and_handles_nested_same_name() {
        let xml = "<Root><Item><Name>one</Name><Item><Name>two</Name></Item></Item></Root>";
        let items = find_all_elements(xml, "Item").unwrap();
        assert_eq!(items.len(), 2);
        assert_eq!(
            direct_text(items[0].unwrap(), "Name").unwrap().as_deref(),
            Some("one")
        );
        assert_eq!(
            direct_text(items[1].unwrap(), "Name").unwrap().as_deref(),
            Some("two")
        );
        assert_eq!(first_text(xml, "Name").unwrap().as_deref(), Some("one"));
        assert!(find_all_elements("<Root><Item></Root>", "Item").is_err());
    }
}
