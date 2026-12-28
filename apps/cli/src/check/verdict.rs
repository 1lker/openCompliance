//! What a test says about one resource of a plan, and since when.
//!
//! A fault is "already there" only when the test found it before the plan too, and the plan changes
//! nothing that either answer was judged on: neither the resource nor what protects it. Everything
//! else is new. A wrong "new" costs somebody a look, a wrong "already there" lets a hole through.

use open_compliance_posture::network::EVERY_PROTOCOL;

use super::plan::{Changed, Read};

/// The settings that say what a rule of a security group opens, and to whom.
const OF_RULES: [&str; 11] = [
    "ingress",
    "protocol",
    "ip_protocol",
    "from_port",
    "to_port",
    "cidr_blocks",
    "ipv6_cidr_blocks",
    "cidr_ipv4",
    "cidr_ipv6",
    "prefix_list_ids",
    "prefix_list_id",
];

/// A reason, as a message key and the values its text takes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reason {
    pub key: &'static str,
    /// Some are not in the text: they only tell one fault from another.
    pub values: Vec<(&'static str, String)>,
}

impl From<&'static str> for Reason {
    fn from(key: &'static str) -> Self {
        Self {
            key,
            values: Vec::new(),
        }
    }
}

impl Reason {
    pub fn with(mut self, name: &'static str, value: impl Into<String>) -> Self {
        self.values.push((name, value.into()));
        self
    }

    pub fn value(&self, name: &str) -> Option<&str> {
        let (_, value) = self.values.iter().find(|(known, _)| *known == name)?;
        Some(value)
    }

    /// The ports this fault opens, one by one with their source and protocol. None for a fault of
    /// another kind.
    fn open_ports(&self) -> Option<Vec<[&str; 3]>> {
        if self.key != "whyPortsOpen" {
            return None;
        }
        let part = |name| self.value(name).unwrap_or_default();
        let ports = part("ports").split(", ");
        Some(
            ports
                .map(|port| [part("source"), part("protocol"), port])
                .collect(),
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// The code sets something the requirement does not allow.
    Broken,
    /// The plan does not say enough. Never read as in order.
    Undecided,
    InOrder,
}

impl Verdict {
    /// The word for it in the JSON output.
    pub fn code(self) -> &'static str {
        match self {
            Self::Broken => "broken",
            Self::Undecided => "undecided",
            Self::InOrder => "in_order",
        }
    }
}

/// What was seen about one resource: what breaks the requirement and what could not be told.
#[derive(Debug, Default)]
pub struct Seen {
    pub broken: Vec<Reason>,
    pub unclear: Vec<Reason>,
}

impl Seen {
    pub fn breaks(&mut self, reason: impl Into<Reason>) {
        add(&mut self.broken, reason.into());
    }

    pub fn unclear(&mut self, reason: impl Into<Reason>) {
        add(&mut self.unclear, reason.into());
    }

    /// Whether what the change of the resource itself leaves is certainly a part of what was there
    /// before: some of the same open ports, or an older version of a repaired template.
    fn is_less_than(&self, before: &Self, changed: &[String]) -> bool {
        if self.broken.is_empty() {
            return self.unclear.iter().all(|one| one.key == "whyOlderVersion");
        }
        let was_open: Vec<[&str; 3]> = before
            .broken
            .iter()
            .filter_map(Reason::open_ports)
            .flatten()
            .collect();
        changed.iter().all(|name| OF_RULES.contains(&&**name))
            && self.broken.iter().all(|one| {
                one.open_ports().is_some_and(|open| {
                    open.iter().all(|[source, protocol, port]| {
                        // A rule on every protocol holds one on a single protocol.
                        [protocol, EVERY_PROTOCOL]
                            .iter()
                            .any(|protocol| was_open.contains(&[source, protocol, port]))
                    })
                })
            })
    }

    /// What breaks a requirement stands whatever else is unclear, and what is unclear is never
    /// in order.
    pub fn verdict(&self) -> Verdict {
        if !self.broken.is_empty() {
            Verdict::Broken
        } else if !self.unclear.is_empty() {
            Verdict::Undecided
        } else {
            Verdict::InOrder
        }
    }
}

/// Since when something is so.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Since {
    /// This change brings it, or makes it worse.
    New,
    /// It was so before this change.
    Before,
}

impl Since {
    /// `before` is what the test found before the plan, None for a resource the plan makes, and
    /// `changed` what the plan changes of all that was read for both answers.
    pub fn of(now: &Seen, before: Option<&Seen>, changed: &Changed) -> Self {
        let Some(before) = before else {
            return Self::New;
        };
        let was_there = match now.verdict() {
            Verdict::Broken => !before.broken.is_empty(),
            _ => before.verdict() != Verdict::InOrder,
        };
        let same = changed.own.is_empty() || now.is_less_than(before, &changed.own);
        if was_there && same && !changed.others {
            Self::Before
        } else {
            Self::New
        }
    }

    /// The word for it in the JSON output.
    pub fn code(self) -> &'static str {
        match self {
            Self::New => "this_change",
            Self::Before => "before",
        }
    }
}

fn add(reasons: &mut Vec<Reason>, reason: Reason) {
    if !reasons.contains(&reason) {
        reasons.push(reason);
    }
}

/// One test's answer for one resource.
#[derive(Debug)]
pub struct Finding {
    pub rule: &'static str,
    /// Its place among the plan's resources.
    pub resource: usize,
    pub seen: Seen,
    /// All that was read to find it out.
    pub reads: Vec<Read>,
}
