//! Splits Terraform code into its blocks and settings without understanding them: which words a
//! block starts with, and the text of each expression. Text it cannot split gives None, and
//! whoever asks then knows nothing instead of something wrong.
//! https://github.com/hashicorp/hcl/blob/main/hclsyntax/spec.md

/// How deep templates and brackets may lie inside each other.
const MAX_DEPTH: usize = 64;

/// One entry of a body.
#[derive(Debug)]
pub struct Item<'t> {
    /// The words before `=` or `{`, without quotes: `resource`, `aws_s3_bucket`, `logs`.
    pub words: Vec<&'t str>,
    /// Where it starts in the text.
    pub at: usize,
    /// The expression of a setting, or what stands between the braces of a block.
    pub text: &'t str,
    pub block: bool,
}

fn word(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-') || byte >= 0x80
}

/// The end of the comment, text or heredoc that starts at `at`, or of the one byte there.
pub fn jump(text: &str, at: usize, depth: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    let rest = &bytes[at..];
    let line_end = |from: usize| {
        bytes[from..]
            .iter()
            .position(|byte| *byte == b'\n')
            .map_or(bytes.len(), |end| from + end)
    };
    if rest.starts_with(b"#") || rest.starts_with(b"//") {
        Some(line_end(at))
    } else if rest.starts_with(b"/*") {
        text[at + 2..].find("*/").map(|end| at + 2 + end + 2)
    } else if rest.starts_with(b"\"") {
        quoted(text, at, depth)
    } else if rest.starts_with(b"<<") {
        let first = line_end(at);
        let marker = text[at + 2..first].trim_start_matches('-').trim();
        if marker.is_empty() || !marker.bytes().all(word) {
            return None;
        }
        let mut from = first + 1;
        while from < bytes.len() {
            let end = line_end(from);
            if text[from..end].trim() == marker {
                return Some(end);
            }
            from = end + 1;
        }
        None
    } else {
        Some(at + 1)
    }
}

/// The end of the quoted text that starts at `at`, past the templates in it.
fn quoted(text: &str, at: usize, depth: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut at = at + 1;
    loop {
        match bytes.get(at)? {
            b'"' => return Some(at + 1),
            b'\\' => at += 2,
            b'\n' => return None,
            // `$${` and `%%{` are written out as they are.
            sign @ (b'$' | b'%') if bytes.get(at + 1) == Some(sign) => at += 2,
            b'$' | b'%' if bytes.get(at + 1) == Some(&b'{') => {
                at = closed(text, at + 2, depth + 1)?;
            }
            _ => at += 1,
        }
    }
}

/// The end of the brackets whose inside starts at `at`.
pub fn closed(text: &str, mut at: usize, depth: usize) -> Option<usize> {
    if depth > MAX_DEPTH {
        return None;
    }
    let mut open = 1;
    while let Some(byte) = text.as_bytes().get(at) {
        match byte {
            b'{' | b'(' | b'[' => open += 1,
            b'}' | b')' | b']' => {
                open -= 1;
                if open == 0 {
                    return Some(at + 1);
                }
            }
            _ => {}
        }
        at = jump(text, at, depth)?;
    }
    None
}

/// The entries of a body, or of a whole file.
pub fn items(text: &str) -> Option<Vec<Item<'_>>> {
    let bytes = text.as_bytes();
    let mut found = Vec::new();
    let mut at = 0;
    while let Some(byte) = bytes.get(at) {
        if byte.is_ascii_whitespace() {
            at += 1;
            continue;
        }
        if matches!(byte, b'#' | b'/') {
            let end = jump(text, at, 0)?;
            if end == at + 1 && *byte == b'/' {
                return None;
            }
            at = end;
            continue;
        }
        let start = at;
        let mut words = Vec::new();
        loop {
            match bytes.get(at)? {
                b' ' | b'\t' => at += 1,
                b'"' => {
                    let end = quoted(text, at, 0)?;
                    words.push(&text[at + 1..end - 1]);
                    at = end;
                }
                byte if word(*byte) => {
                    let end = bytes[at..]
                        .iter()
                        .position(|byte| !word(*byte))
                        .map_or(bytes.len(), |end| at + end);
                    words.push(&text[at..end]);
                    at = end;
                }
                sign @ (b'=' | b'{') if !words.is_empty() => {
                    let block = *sign == b'{';
                    let from = at + 1;
                    let end = if block {
                        at = closed(text, from, 0)?;
                        at - 1
                    } else {
                        at = expression(text, from)?;
                        at
                    };
                    found.push(Item {
                        words,
                        at: start,
                        text: text[from..end].trim(),
                        block,
                    });
                    break;
                }
                _ => return None,
            }
        }
    }
    Some(found)
}

/// The end of the expression that starts at `at`: the end of the line outside of any brackets.
fn expression(text: &str, mut at: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    while let Some(byte) = bytes.get(at) {
        at = match byte {
            b'\n' | b'#' => return Some(at),
            b'/' if matches!(bytes.get(at + 1), Some(b'/')) => return Some(at),
            b'{' | b'(' | b'[' => closed(text, at + 1, 0)?,
            _ => jump(text, at, 0)?,
        };
    }
    Some(at)
}

/// Splits an expression at the bytes `split` picks outside of brackets and texts.
pub fn parts(text: &str, split: impl Fn(&[u8], usize) -> bool) -> Option<Vec<&str>> {
    let bytes = text.as_bytes();
    let (mut found, mut from, mut at) = (Vec::new(), 0, 0);
    while let Some(byte) = bytes.get(at) {
        if split(bytes, at) {
            found.push(text[from..at].trim());
            from = at + 1;
        }
        at = match byte {
            b'{' | b'(' | b'[' => closed(text, at + 1, 0)?,
            _ => jump(text, at, 0)?,
        };
    }
    found.push(text[from..].trim());
    Some(found)
}

/// The arguments of `name(…)` when the whole expression is that call.
pub fn arguments<'t>(text: &'t str, name: &str) -> Option<Vec<&'t str>> {
    let inside = text.strip_prefix(name)?.trim_start().strip_prefix('(')?;
    if closed(inside, 0, 0)? != inside.len() {
        return None;
    }
    let mut found = parts(&inside[..inside.len() - 1], |bytes, at| bytes[at] == b',')?;
    if found.last() == Some(&"") {
        found.pop();
    }
    Some(found)
}

/// The two answers of `condition ? yes : no`.
pub fn answers(text: &str) -> Option<[&str; 2]> {
    let found = parts(text, |bytes, at| matches!(bytes[at], b'?' | b':'))?;
    // A condition inside another one is not followed.
    match found.as_slice() {
        [_, yes, no] if text.contains('?') => Some([yes, no]),
        _ => None,
    }
}

/// The expression inside `"${…}"`, when the text holds nothing else.
pub fn template(text: &str) -> Option<&str> {
    let inside = text.strip_prefix("\"${")?;
    let end = closed(inside, 0, 0)?;
    (inside[end..] == *"\"").then(|| inside[..end - 1].trim())
}
