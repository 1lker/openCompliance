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

/// The single document of `text`, or `None` when it is not YAML this reader accepts.
pub(super) fn load(text: &str) -> Option<Node> {
    let mut builder = Builder::default();
    Parser::new_from_str(text).load(&mut builder, true).ok()?;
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
