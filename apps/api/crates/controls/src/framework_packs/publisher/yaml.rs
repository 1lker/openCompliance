//! A YAML reader for publisher files. It builds a plain tree from the parser's events and keeps
//! an alias as a marker instead of copying the anchored node, so a file can never grow past its
//! own size however its aliases nest.

use yaml_rust2::parser::{Event, MarkedEventReceiver, Parser};
use yaml_rust2::scanner::Marker;

/// Deeper nesting than this is refused; publisher files nest a few levels.
const DEPTH_MAX: usize = 32;

#[derive(Debug, PartialEq)]
pub(super) enum Node {
    Scalar(String),
    List(Vec<Node>),
    Map(Vec<(String, Node)>),
    /// A reference to an anchored node, left unresolved.
    Alias,
}

impl Node {
    pub(super) fn get(&self, key: &str) -> Option<&Node> {
        match self {
            Self::Map(entries) => entries
                .iter()
                .find(|(name, _)| name == key)
                .map(|(_, value)| value),
            _ => None,
        }
    }

    /// The value under the first key that `matches`, for files whose key names vary by language.
    pub(super) fn find(&self, matches: impl Fn(&str) -> bool) -> Option<&Node> {
        match self {
            Self::Map(entries) => entries
                .iter()
                .find(|(name, _)| matches(&name.to_lowercase()))
                .map(|(_, value)| value),
            _ => None,
        }
    }

    pub(super) fn text(&self) -> Option<&str> {
        match self {
            Self::Scalar(text) => Some(text),
            _ => None,
        }
    }

    pub(super) fn items(&self) -> &[Node] {
        match self {
            Self::List(items) => items,
            _ => &[],
        }
    }

    /// Every scalar under this node, in file order, joined by single spaces.
    pub(super) fn flat_text(&self) -> String {
        fn collect<'a>(node: &'a Node, out: &mut Vec<&'a str>) {
            match node {
                Node::Scalar(text) => out.push(text),
                Node::List(items) => items.iter().for_each(|item| collect(item, out)),
                Node::Map(entries) => entries.iter().for_each(|(_, value)| collect(value, out)),
                Node::Alias => {}
            }
        }
        let mut parts = Vec::new();
        collect(self, &mut parts);
        parts.join(" ")
    }
}

enum Frame {
    List(Vec<Node>),
    Map(Vec<(String, Node)>, Option<String>),
}

#[derive(Default)]
struct Builder {
    stack: Vec<Frame>,
    root: Option<Node>,
    documents: usize,
    failed: bool,
}

impl Builder {
    fn finish(&mut self, node: Node) {
        match self.stack.last_mut() {
            None => {
                if self.root.is_none() {
                    self.root = Some(node);
                }
            }
            Some(Frame::List(items)) => items.push(node),
            Some(Frame::Map(entries, key)) => match key.take() {
                Some(name) => entries.push((name, node)),
                None => match node {
                    Node::Scalar(name) => *key = Some(name),
                    _ => self.failed = true,
                },
            },
        }
    }

    fn open(&mut self, frame: Frame) {
        if self.stack.len() >= DEPTH_MAX {
            self.failed = true;
        }
        self.stack.push(frame);
    }
}

impl MarkedEventReceiver for Builder {
    fn on_event(&mut self, event: Event, _mark: Marker) {
        if self.failed {
            return;
        }
        match event {
            Event::DocumentStart => self.documents += 1,
            Event::Scalar(value, ..) => self.finish(Node::Scalar(value)),
            Event::Alias(_) => self.finish(Node::Alias),
            Event::SequenceStart(..) => self.open(Frame::List(Vec::new())),
            Event::MappingStart(..) => self.open(Frame::Map(Vec::new(), None)),
            Event::SequenceEnd | Event::MappingEnd => match self.stack.pop() {
                Some(Frame::List(items)) => self.finish(Node::List(items)),
                Some(Frame::Map(entries, None)) => self.finish(Node::Map(entries)),
                _ => self.failed = true,
            },
            Event::Nothing | Event::StreamStart | Event::StreamEnd | Event::DocumentEnd => {}
        }
    }
}

/// Where a quoted scalar's text starts on `line`: after `- ` items and a `key: `, the position of
/// its opening quote and the column its key starts at.
fn quoted_value_start(line: &str) -> Option<(usize, usize)> {
    let mut rest = line.trim_start_matches(' ');
    let mut column = line.len() - rest.len();
    let mut item = false;
    while let Some(after) = rest.strip_prefix("- ") {
        let trimmed = after.trim_start_matches(' ');
        column += rest.len() - trimmed.len();
        rest = trimmed;
        item = true;
    }
    let key_column = column;
    if rest.starts_with(['\'', '"']) {
        // With neither a `- ` nor a key before it, a quote is no value's start (a lone closing
        // quote, say).
        return item.then_some((column, key_column));
    }
    let colon = rest.find(": ")?;
    if rest[..colon].contains(['\'', '"', '#', '{', '[']) {
        return None;
    }
    let value = rest[colon + 2..].trim_start_matches(' ');
    column += rest.len() - value.len();
    value
        .starts_with(['\'', '"'])
        .then_some((column, key_column))
}

/// Whether a quoted scalar opened with `quote` is still open after `text`.
fn still_open(quote: char, text: &str) -> bool {
    let mut characters = text.chars().peekable();
    while let Some(character) = characters.next() {
        match (quote, character) {
            ('"', '\\') => {
                characters.next();
            }
            ('\'', '\'') if characters.peek() == Some(&'\'') => {
                characters.next();
            }
            (open, close) if open == close => return false,
            _ => {}
        }
    }
    true
}

/// Indents the continuation lines of multi-line quoted scalars past their key. Some publishers
/// (the BSI's C5 files among them) start those lines at column 0, which YAML parsers that follow
/// the specification refuse; a scalar's continuation lines lose their leading spaces when it is
/// folded, so its value does not change. Line endings become `\n`.
fn indent_quoted_continuations(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + text.len() / 8);
    // The quote of the scalar still open, and the indentation its continuation lines need.
    let mut open: Option<(char, usize)> = None;
    // The indentation of the key whose block scalar (`|` or `>`) is being read, if any.
    let mut block: Option<usize> = None;
    for line in text.lines() {
        let indent = line.len() - line.trim_start_matches(' ').len();
        if let Some(key_indent) = block {
            if line.trim().is_empty() || indent > key_indent {
                out.push_str(line);
                out.push('\n');
                continue;
            }
            block = None;
        }
        match open {
            Some((quote, indent)) => {
                let content = line.trim_start_matches([' ', '\t']);
                if !content.is_empty() {
                    out.extend(std::iter::repeat_n(' ', indent));
                }
                out.push_str(content);
                if !still_open(quote, content) {
                    open = None;
                }
            }
            None => {
                out.push_str(line);
                // A quoted value comes first: its first line may end with `:` or `|` as text
                // (`criterion: 'The following:` and a numbered list below it).
                if let Some((start, key_column)) = quoted_value_start(line) {
                    let quote = line[start..].chars().next().unwrap_or('\'');
                    if still_open(quote, &line[start + 1..]) {
                        open = Some((quote, key_column + 1));
                    }
                } else {
                    let value = line.split(" #").next().unwrap_or(line).trim_end();
                    block = value
                        .rsplit(' ')
                        .next()
                        .filter(|last| last.starts_with(['|', '>']) && last.len() <= 3)
                        .map(|_| indent);
                }
            }
        }
        out.push('\n');
    }
    out
}

/// The single document of `text`, or `None` when it is not YAML this reader accepts.
pub(super) fn load(text: &str) -> Option<Node> {
    let text = indent_quoted_continuations(text);
    let mut builder = Builder::default();
    Parser::new_from_str(&text).load(&mut builder, true).ok()?;
    if builder.failed || builder.documents > 1 {
        return None;
    }
    builder.root
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_maps_lists_and_keeps_aliases_as_markers() {
        let node = load(
            "- identifier: '01'\n  basic:\n    - &a {identifier: 01B, criterion: Text}\n  sharp:\n    - ref: *a\n",
        )
        .unwrap();
        let first = &node.items()[0];
        assert_eq!(first.get("identifier").and_then(Node::text), Some("01"));
        assert_eq!(
            first.get("basic").unwrap().items()[0]
                .get("criterion")
                .and_then(Node::text),
            Some("Text")
        );
        assert_eq!(
            first.get("sharp").unwrap().items()[0].get("ref"),
            Some(&Node::Alias)
        );
    }

    #[test]
    fn quoted_values_continued_at_column_zero_read_as_folded_text() {
        let text = "source: 'Example Office\r\nPost box 1\r\n\r\n  It''s here'\r\nlist:\r\n  - identifier: 01B\r\n    criterion: 'The provider\r\nkeeps \"a\" record: always.'\r\n  - text: \"two\\\" \r\nlines\"\r\n";
        let node = load(text).unwrap();
        assert_eq!(
            node.get("source").and_then(Node::text),
            Some("Example Office Post box 1\nIt's here")
        );
        let items = node.get("list").unwrap().items();
        assert_eq!(
            items[0].get("criterion").and_then(Node::text),
            Some("The provider keeps \"a\" record: always.")
        );
        assert_eq!(
            items[1].get("text").and_then(Node::text),
            Some("two\" lines")
        );
        let block = load("a: |\n  b: 'not a quote\n  c\nd: 'x\ny'\n").unwrap();
        assert_eq!(
            block.get("a").and_then(Node::text),
            Some("b: 'not a quote\nc\n")
        );
        assert_eq!(block.get("d").and_then(Node::text), Some("x y"));
        assert_eq!(quoted_value_start("  - name: 'x"), Some((10, 4)));
        assert_eq!(quoted_value_start("key: plain"), None);
        // A lone quote, or a quoted key, starts no value.
        assert_eq!(quoted_value_start("'"), None);
        assert_eq!(quoted_value_start("'quoted key': x"), None);
        assert_eq!(quoted_value_start("- 'item"), Some((2, 2)));
        // A first line that ends with a colon is still a quoted value, not a nested block.
        let listed = load(
            "a:
  b: 'Intro:

1. one

2. two
'
  c: d
",
        )
        .unwrap();
        let a = listed.get("a").unwrap();
        assert_eq!(
            a.get("b").and_then(Node::text),
            Some("Intro:\n1. one\n2. two ")
        );
        assert_eq!(a.get("c").and_then(Node::text), Some("d"));
    }

    #[test]
    fn a_billion_aliases_stay_small_and_bad_yaml_is_refused() {
        let mut text = String::from("a0: &a0 [x, x, x, x, x, x, x, x, x, x]\n");
        for level in 1..9 {
            let previous = level - 1;
            text.push_str(&format!(
                "a{level}: &a{level} [*a{previous}, *a{previous}, *a{previous}, *a{previous}, *a{previous}, *a{previous}, *a{previous}, *a{previous}, *a{previous}, *a{previous}]\n"
            ));
        }
        let node = load(&text).unwrap();
        assert_eq!(node.get("a8").unwrap().items().len(), 10);
        assert!(load("a: [b, c").is_none());
        assert!(load("? [a]\n: b\n").is_none());
        assert!(load("a: 1\n---\nb: 2\n").is_none());
        assert!(load(&format!("{}x{}", "[".repeat(40), "]".repeat(40))).is_none());
    }
}
