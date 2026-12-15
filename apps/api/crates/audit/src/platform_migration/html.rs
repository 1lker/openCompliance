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
    let (out, stripped_images, _) = extract_plain_text_with_work(raw);
    (out, stripped_images)
}

/// Converts HTML into plain text and returns `(text, stripped_images, bytes_scanned)`.
/// `bytes_scanned` counts raw input bytes examined so tests can verify strict linear work without
/// wall-clock timing bounds.
fn extract_plain_text_with_work(raw: &str) -> (String, usize, usize) {
    let mut out = String::with_capacity(raw.len());
    let mut stripped_images: usize = 0;
    let mut bytes_scanned: usize = 0;
    let bytes = raw.as_bytes();
    let mut index = 0;
    let mut skipping_tag: Option<&'static str> = None;
    let mut next_gt: Option<Option<usize>> = None;

    while index < bytes.len() {
        if let Some(target) = skipping_tag {
            let (found, scanned) = find_closing_tag_with_work(&raw[index..], target);
            bytes_scanned = bytes_scanned.saturating_add(scanned);
            if let Some(rel) = found {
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
                    let consumed = 4usize.saturating_add(end).saturating_add(3);
                    bytes_scanned = bytes_scanned.saturating_add(consumed);
                    index = index.saturating_add(consumed);
                    continue;
                }
                bytes_scanned = bytes_scanned.saturating_add(bytes.len() - index);
                break;
            }

            let gt_abs = match next_gt {
                Some(Some(pos)) if pos >= index => Some(pos),
                Some(None) => None,
                _ => {
                    let found = raw[index..].find('>').map(|rel| index + rel);
                    bytes_scanned = bytes_scanned
                        .saturating_add(found.map_or(bytes.len() - index, |pos| pos - index + 1));
                    next_gt = Some(found);
                    found
                }
            };

            if let Some(gt) = gt_abs {
                let tag_inner_start = raw[index + 1..gt].trim_start();
                let is_closing = tag_inner_start.starts_with('/');
                let name_slice = tag_inner_start.trim_start_matches('/').trim_start();
                let name_len = name_slice
                    .bytes()
                    .take_while(u8::is_ascii_alphanumeric)
                    .count();
                let name = &name_slice[..name_len];
                let inspected = (raw[index..gt].len() - name_slice.len()).saturating_add(name_len);
                bytes_scanned = bytes_scanned.saturating_add(inspected);

                if !name.is_empty() {
                    if !is_closing
                        && (name.eq_ignore_ascii_case("script")
                            || name.eq_ignore_ascii_case("style"))
                    {
                        let self_closing = tag_inner_start.trim_end().ends_with('/');
                        if !self_closing {
                            skipping_tag = Some(if name.eq_ignore_ascii_case("script") {
                                "script"
                            } else {
                                "style"
                            });
                        }
                    } else if !is_closing && name.eq_ignore_ascii_case("img") {
                        stripped_images = stripped_images.saturating_add(1);
                    } else if name.eq_ignore_ascii_case("br") {
                        out.push('\n');
                    } else if name.eq_ignore_ascii_case("li") {
                        if !is_closing {
                            if !out.is_empty() && !out.ends_with('\n') {
                                out.push('\n');
                            }
                            out.push_str("- ");
                        } else if !out.ends_with('\n') {
                            out.push('\n');
                        }
                    } else if is_block_tag(name) {
                        if !out.is_empty() && !out.ends_with("\n\n") {
                            if out.ends_with('\n') {
                                out.push('\n');
                            } else {
                                out.push_str("\n\n");
                            }
                        }
                    } else if (name.eq_ignore_ascii_case("td") || name.eq_ignore_ascii_case("th"))
                        && is_closing
                    {
                        out.push(' ');
                    }
                    index = gt.saturating_add(1);
                    continue;
                }
            }
        }

        if bytes[index] == b'&' {
            let (entity, entity_scanned) = decode_entity(&raw[index..]);
            bytes_scanned = bytes_scanned.saturating_add(entity_scanned);
            if let Some((decoded, consumed)) = entity {
                out.push(decoded);
                index = index.saturating_add(consumed);
                continue;
            }
            out.push('&');
            index = index.saturating_add(1);
            continue;
        }

        let Some(ch) = raw[index..].chars().next() else {
            break;
        };
        bytes_scanned = bytes_scanned.saturating_add(ch.len_utf8());
        out.push(ch);
        index = index.saturating_add(ch.len_utf8());
    }

    (out, stripped_images, bytes_scanned)
}

fn is_block_tag(name: &str) -> bool {
    [
        "p",
        "div",
        "section",
        "article",
        "header",
        "footer",
        "blockquote",
        "pre",
        "ul",
        "ol",
        "table",
        "tr",
        "hr",
        "h1",
        "h2",
        "h3",
        "h4",
        "h5",
        "h6",
    ]
    .iter()
    .any(|tag| name.eq_ignore_ascii_case(tag))
}

/// Scans `slice` in linear time with no heap allocations for an ASCII case-insensitive closing tag
/// `</tag>` (with optional ASCII whitespace before `>`), returning `(offset_after_gt, bytes_scanned)`.
fn find_closing_tag_with_work(slice: &str, tag: &str) -> (Option<usize>, usize) {
    let bytes = slice.as_bytes();
    let tag_bytes = tag.as_bytes();
    let prefix_len = 2 + tag_bytes.len();
    let mut pos = 0;
    let mut scanned: usize = 0;

    while pos + prefix_len < bytes.len() {
        let Some(rel_lt) = bytes[pos..].iter().position(|&b| b == b'<') else {
            scanned = scanned.saturating_add(bytes.len() - pos);
            return (None, scanned);
        };
        scanned = scanned.saturating_add(rel_lt + 1);
        let lt = pos + rel_lt;
        let after = lt + prefix_len;
        if after < bytes.len() {
            scanned = scanned.saturating_add(1);
            if bytes[lt + 1] == b'/' {
                let mut matched = true;
                for (&actual, &expected) in bytes[lt + 2..after].iter().zip(tag_bytes) {
                    scanned = scanned.saturating_add(1);
                    if !actual.eq_ignore_ascii_case(&expected) {
                        matched = false;
                        break;
                    }
                }
                if matched {
                    let mut ws = after;
                    while ws < bytes.len() {
                        scanned = scanned.saturating_add(1);
                        if !bytes[ws].is_ascii_whitespace() {
                            break;
                        }
                        ws += 1;
                    }
                    if ws < bytes.len() && bytes[ws] == b'>' {
                        return (Some(ws + 1), scanned);
                    }
                    // None of `bytes[lt + 1..ws]` can be `<` (only `/`, ASCII tag letters, and
                    // ASCII whitespace), so resuming at `ws` visits every byte at most twice.
                    pos = ws;
                    continue;
                }
            }
        }
        pos = lt + 1;
    }

    (None, scanned)
}

fn decode_entity(slice: &str) -> (Option<(char, usize)>, usize) {
    // Longest valid entity body is 12 ASCII bytes (`&...;` -> 14 bytes total).
    let search_end = slice.len().min(14);
    let mut scanned: usize = 1; // leading '&'
    let mut semi = None;
    for (offset, &byte) in slice.as_bytes()[1..search_end].iter().enumerate() {
        scanned = scanned.saturating_add(1);
        if byte == b';' {
            semi = Some(offset);
            break;
        }
    }
    let Some(semi) = semi else {
        return (None, scanned);
    };
    if semi == 0 || semi > 12 {
        return (None, scanned);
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
            let Some(code) = u32::from_str_radix(&body[2..], 16).ok() else {
                return (None, scanned);
            };
            let Some(ch) = char::from_u32(code) else {
                return (None, scanned);
            };
            ch
        }
        _ if body.starts_with('#') => {
            let Some(code) = body[1..].parse::<u32>().ok() else {
                return (None, scanned);
            };
            let Some(ch) = char::from_u32(code) else {
                return (None, scanned);
            };
            ch
        }
        _ => return (None, scanned),
    };
    (Some((decoded, consumed)), scanned)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repeated_script_and_style_tags_scan_in_linear_work() {
        let make_scripts =
            |count: usize| format!("{}<p>Policy body</p>", "<script></script>".repeat(count));

        let small = make_scripts(1_000);
        let (text_small, _, work_small) = extract_plain_text_with_work(&small);
        assert_eq!(normalize_whitespace(&text_small), "Policy body");
        assert!(
            work_small <= small.len() * 2,
            "expected linear scan count for 1,000 script tags, got {work_small} on {} bytes",
            small.len()
        );

        let medium = make_scripts(4_000);
        let (text_medium, _, work_medium) = extract_plain_text_with_work(&medium);
        assert_eq!(normalize_whitespace(&text_medium), "Policy body");
        assert!(
            work_medium <= medium.len() * 2,
            "expected linear scan count for 4,000 script tags, got {work_medium} on {} bytes",
            medium.len()
        );
        // 4x input size must stay linear (~4x work), never quadratic (~16x work).
        assert!(
            work_medium <= work_small * 5,
            "work grew super-linearly: 1k={work_small}, 4k={work_medium}"
        );

        // 60,000 repeated script tags (~1.02 MiB, matching the A6-01 fuzz trigger).
        let large = make_scripts(60_000);
        let (text_large, _, work_large) = extract_plain_text_with_work(&large);
        assert_eq!(normalize_whitespace(&text_large), "Policy body");
        assert!(
            work_large <= large.len() * 2,
            "expected linear scan count for 60,000 script tags, got {work_large} on {} bytes",
            large.len()
        );

        // Case-insensitive closing tags, whitespace before `>`, decoy `</scriptx>`, adjacent
        // `</script</script>`, and adversarial `<` / `&` runs also stay linear and exact.
        let mixed = "<ScRiPt>bad</scriptx></script</ScRiPt \t\n><STYLE>css</StYlE \r><p>Safe &amp; &unknown; clean &</p>";
        let converted = convert_policy_html(mixed);
        assert_eq!(
            converted.outcome,
            PolicyTextOutcome::Valid {
                text: "Safe & &unknown; clean &".to_owned(),
                char_count: 24,
            }
        );

        struct ScalingCase {
            label: &'static str,
            build: fn(usize) -> String,
            min_factor: usize,
            max_factor: usize,
        }

        let cases = [
            ScalingCase {
                label: "repeated_lt",
                build: |n| "<".repeat(n),
                min_factor: 1,
                max_factor: 3,
            },
            ScalingCase {
                label: "repeated_non_tag_lt_with_gt",
                build: |n| format!("{}>", "<!".repeat(n)),
                min_factor: 1,
                max_factor: 3,
            },
            ScalingCase {
                label: "repeated_amp",
                build: |n| "&".repeat(n),
                min_factor: 10,
                max_factor: 15,
            },
            ScalingCase {
                label: "repeated_amp_with_trailing_semicolon",
                build: |n| format!("{};", "&".repeat(n)),
                min_factor: 10,
                max_factor: 15,
            },
            ScalingCase {
                label: "repeated_decoy_closing_script",
                build: |n| format!("<script>{}>", "</scriptx".repeat(n)),
                min_factor: 1,
                max_factor: 3,
            },
        ];

        for case in cases {
            let input_1k = (case.build)(1_000);
            let (text_1k, _, work_1k) = extract_plain_text_with_work(&input_1k);
            if case.label == "repeated_amp" {
                assert_eq!(text_1k, input_1k);
            }
            assert!(
                work_1k >= input_1k.len() * case.min_factor,
                "{}: expected work counter to measure scanned bytes, got {work_1k} on {} bytes",
                case.label,
                input_1k.len()
            );
            assert!(
                work_1k <= input_1k.len() * case.max_factor,
                "{}: expected linear work at 1k, got {work_1k} on {} bytes",
                case.label,
                input_1k.len()
            );

            let input_4k = (case.build)(4_000);
            let (_, _, work_4k) = extract_plain_text_with_work(&input_4k);
            assert!(
                work_4k <= input_4k.len() * case.max_factor,
                "{}: expected linear work at 4k, got {work_4k} on {} bytes",
                case.label,
                input_4k.len()
            );
            assert!(
                work_4k <= work_1k * 5,
                "{}: work grew super-linearly: 1k={work_1k}, 4k={work_4k}",
                case.label
            );
        }
    }
}
