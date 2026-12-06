//! Converts source policy HTML into Open Compliance plain text, enforcing the 16,000-character
//! ceiling, allowed control characters, and plain-text rules (no raw `#` heading lines, `**`, or
//! backticks).

use crate::control_register::policies;

use super::constants::POLICY_CONTENT_MAX;

/// Outcome of converting a source policy body to Open Compliance plain text.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PolicyTextOutcome {
    /// Clean plain text accepted by `program_policy_revisions`.
    Valid { text: String, char_count: usize },
    /// Text had no visible characters after HTML conversion.
    Empty,
    /// Converted plain text exceeded Open Compliance's 16,000-character limit.
    ExceedsCharLimit { char_count: usize },
    /// Source contained disallowed control characters.
    DisallowedCharacters,
    /// Source retained Markdown syntax disallowed in Open Compliance policies (`#`, `**`, or `` ` ``).
    UnsupportedMarkup,
}

/// Conversion result plus metadata on stripped non-text HTML elements.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PolicyTextConversion {
    pub outcome: PolicyTextOutcome,
    pub stripped_images: usize,
}

/// Converts HTML or plain text into Open Compliance plain text and checks every constraint.
pub fn convert_policy_html(raw: &str) -> PolicyTextConversion {
    let (extracted, stripped_images) = extract_plain_text(raw);
    let normalized = normalize_whitespace(&extracted);
    if normalized.is_empty() {
        return PolicyTextConversion {
            outcome: PolicyTextOutcome::Empty,
            stripped_images,
        };
    }
    if normalized
        .chars()
        .any(|ch| !policies::allowed_content_char(ch))
    {
        return PolicyTextConversion {
            outcome: PolicyTextOutcome::DisallowedCharacters,
            stripped_images,
        };
    }
    if normalized
        .lines()
        .any(|line| line.trim_start().starts_with('#'))
        || normalized.contains("**")
        || normalized.contains('`')
    {
        return PolicyTextConversion {
            outcome: PolicyTextOutcome::UnsupportedMarkup,
            stripped_images,
        };
    }
    let char_count = normalized.chars().count();
    if char_count > POLICY_CONTENT_MAX {
        return PolicyTextConversion {
            outcome: PolicyTextOutcome::ExceedsCharLimit { char_count },
            stripped_images,
        };
    }
    PolicyTextConversion {
        outcome: PolicyTextOutcome::Valid {
            text: normalized,
            char_count,
        },
        stripped_images,
    }
}

fn extract_plain_text(raw: &str) -> (String, usize) {
    let mut out = String::with_capacity(raw.len());
    let mut stripped_images: usize = 0;
    let bytes = raw.as_bytes();
    let mut index = 0;
    let mut skipping_tag: Option<&'static str> = None;

    while index < bytes.len() {
        if let Some(target) = skipping_tag {
            if let Some(rel) = find_closing_tag(&raw[index..], target) {
                index = index.saturating_add(rel);
                skipping_tag = None;
                continue;
            } else {
                break;
            }
        }

        if bytes[index] == b'<' {
            if raw[index..].starts_with("<!--") {
                if let Some(end) = raw[index + 4..].find("-->") {
                    index = index
                        .saturating_add(4)
                        .saturating_add(end)
                        .saturating_add(3);
                    continue;
                }
                break;
            }
            if let Some(tag_end_rel) = raw[index..].find('>') {
                let tag_inner = raw[index + 1..index + tag_end_rel].trim();
                let is_closing = tag_inner.starts_with('/');
                let name_slice = tag_inner.trim_start_matches('/').trim_start();
                let name: String = name_slice
                    .chars()
                    .take_while(|ch| ch.is_ascii_alphanumeric())
                    .collect::<String>()
                    .to_ascii_lowercase();

                if !name.is_empty() {
                    if !is_closing && (name == "script" || name == "style") {
                        let self_closing = tag_inner.ends_with('/');
                        if !self_closing {
                            skipping_tag = Some(if name == "script" { "script" } else { "style" });
                        }
                    } else if !is_closing && name == "img" {
                        stripped_images = stripped_images.saturating_add(1);
                    } else if name == "br" {
                        out.push('\n');
                    } else if name == "li" {
                        if !is_closing {
                            if !out.is_empty() && !out.ends_with('\n') {
                                out.push('\n');
                            }
                            out.push_str("- ");
                        } else if !out.ends_with('\n') {
                            out.push('\n');
                        }
                    } else if matches!(
                        name.as_str(),
                        "p" | "div"
                            | "section"
                            | "article"
                            | "header"
                            | "footer"
                            | "blockquote"
                            | "pre"
                            | "ul"
                            | "ol"
                            | "table"
                            | "tr"
                            | "hr"
                            | "h1"
                            | "h2"
                            | "h3"
                            | "h4"
                            | "h5"
                            | "h6"
                    ) {
                        if !out.is_empty() && !out.ends_with("\n\n") {
                            if out.ends_with('\n') {
                                out.push('\n');
                            } else {
                                out.push_str("\n\n");
                            }
                        }
                    } else if matches!(name.as_str(), "td" | "th") && is_closing {
                        out.push(' ');
                    }
                    index = index.saturating_add(tag_end_rel).saturating_add(1);
                    continue;
                }
            }
        }

        if bytes[index] == b'&'
            && let Some((decoded, consumed)) = decode_entity(&raw[index..])
        {
            out.push(decoded);
            index = index.saturating_add(consumed);
            continue;
        }

        let Some(ch) = raw[index..].chars().next() else {
            break;
        };
        out.push(ch);
        index = index.saturating_add(ch.len_utf8());
    }

    (out, stripped_images)
}

fn find_closing_tag(slice: &str, tag: &str) -> Option<usize> {
    let lower = slice.to_ascii_lowercase();
    let needle = format!("</{tag}");
    let mut search_from = 0;
    while let Some(pos) = lower[search_from..].find(&needle) {
        let abs = search_from + pos;
        let after = abs + needle.len();
        if let Some(gt) = lower[after..].find('>') {
            let between = &lower[after..after + gt];
            if between.chars().all(|ch| ch.is_ascii_whitespace()) {
                return Some(after + gt + 1);
            }
        }
        search_from = after;
    }
    None
}

fn decode_entity(slice: &str) -> Option<(char, usize)> {
    let semi = slice[1..].find(';')?;
    if semi == 0 || semi > 12 {
        return None;
    }
    let body = &slice[1..1 + semi];
    let consumed = semi + 2;
    let decoded = match body {
        "amp" => '&',
        "lt" => '<',
        "gt" => '>',
        "quot" => '"',
        "apos" => '\'',
        "nbsp" => ' ',
        _ if body.starts_with("#x") || body.starts_with("#X") => {
            let code = u32::from_str_radix(&body[2..], 16).ok()?;
            char::from_u32(code)?
        }
        _ if body.starts_with('#') => {
            let code = body[1..].parse::<u32>().ok()?;
            char::from_u32(code)?
        }
        _ => return None,
    };
    Some((decoded, consumed))
}

fn normalize_whitespace(text: &str) -> String {
    let unified = text.replace("\r\n", "\n").replace('\r', "\n");
    let mut lines = Vec::new();
    let mut blank_run: usize = 0;

    for raw_line in unified.split('\n') {
        let trimmed = raw_line.trim_end();
        if trimmed.trim().is_empty() {
            if !lines.is_empty() && blank_run == 0 {
                lines.push(String::new());
                blank_run = 1;
            }
        } else {
            blank_run = 0;
            lines.push(trimmed.to_owned());
        }
    }

    while lines.last().is_some_and(|line| line.is_empty()) {
        lines.pop();
    }

    lines.join("\n")
}
