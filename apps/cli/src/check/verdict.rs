//! What a test says about one resource of a plan.

/// A reason, as a message key and the values its text takes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reason {
    pub key: &'static str,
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
}
