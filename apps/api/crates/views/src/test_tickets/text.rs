//! The text of a ticket, as each tracker takes it. The person writes plain text: one paragraph per
//! line, and lines that start with `- ` are a list. Nothing else is formatting, so a resource name
//! full of asterisks or brackets reaches the tracker exactly as it was shown before sending.

use serde_json::{Value, json};
use url::Url;

const BULLET: &str = "- ";

enum Block<'a> {
    Paragraph(&'a str),
    List(Vec<&'a str>),
}

fn blocks(text: &str) -> Vec<Block<'_>> {
    let mut blocks = Vec::new();
    for line in text.lines().map(str::trim).filter(|line| !line.is_empty()) {
        match (line.strip_prefix(BULLET), blocks.last_mut()) {
            (Some(item), Some(Block::List(items))) => items.push(item),
            (Some(item), _) => blocks.push(Block::List(vec![item])),
            (None, _) => blocks.push(Block::Paragraph(line)),
        }
    }
    blocks
}

/// A web address standing alone between spaces, which both trackers show as a link.
fn is_link(word: &str) -> bool {
    (word.starts_with("https://") || word.starts_with("http://"))
        && word
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && !b"<>[]()*`\\\"|".contains(&byte))
        && Url::parse(word).is_ok()
}

/// Punctuation that means something in Markdown only at the start of a line.
const PLAIN_INSIDE: &str = ".,'\"/?;%:()-+=";

/// The line with every mark Markdown could read as formatting escaped.
fn escaped(line: &str) -> String {
    line.split(' ')
        .enumerate()
        .map(|(index, word)| {
            if is_link(word) {
                return word.to_owned();
            }
            word.chars().fold(String::new(), |mut out, ch| {
                if ch.is_ascii_punctuation() && (index == 0 || !PLAIN_INSIDE.contains(ch)) {
                    out.push('\\');
                }
                out.push(ch);
                out
            })
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Linear reads Markdown, where a backslash before a punctuation mark means the mark itself.
pub(super) fn markdown(text: &str) -> String {
    blocks(text)
        .iter()
        .map(|block| match block {
            Block::Paragraph(line) => escaped(line),
            Block::List(items) => items
                .iter()
                .map(|item| format!("{BULLET}{}", escaped(item)))
                .collect::<Vec<_>>()
                .join("\n"),
        })
        .collect::<Vec<_>>()
        .join("\n\n")
}

fn paragraph(line: &str) -> Value {
    let mut content: Vec<Value> = Vec::new();
    let mut plain = String::new();
    for (index, word) in line.split(' ').enumerate() {
        if index > 0 {
            plain.push(' ');
        }
        if is_link(word) {
            if !plain.is_empty() {
                content.push(json!({"type": "text", "text": std::mem::take(&mut plain)}));
            }
            content.push(json!({
                "type": "text", "text": word,
                "marks": [{"type": "link", "attrs": {"href": word}}],
            }));
        } else {
            plain.push_str(word);
        }
    }
    if !plain.is_empty() {
        content.push(json!({"type": "text", "text": plain}));
    }
    json!({"type": "paragraph", "content": content})
}

/// Jira reads the Atlassian Document Format, where plain text needs no escaping.
pub(super) fn atlassian_document(text: &str) -> Value {
    let content: Vec<Value> = blocks(text)
        .iter()
        .map(|block| match block {
            Block::Paragraph(line) => paragraph(line),
            Block::List(items) => json!({
                "type": "bulletList",
                "content": items.iter().map(|item| json!({
                    "type": "listItem", "content": [paragraph(item)],
                })).collect::<Vec<_>>(),
            }),
        })
        .collect();
    json!({"type": "doc", "version": 1, "content": content})
}
