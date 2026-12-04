//! The multi-step reads: following SPF `include` and `redirect` terms and walking up a
//! domain's parents for its DMARC record. Each walk reads only from [`Reads`]; when it needs a
//! name nobody has read yet it says so, and the collector reads that name and walks again.
//! Evaluation runs the same walks over the finished reads, so what is fetched and what is
//! judged cannot disagree.

use std::collections::{HashMap, HashSet};

use chrono::{DateTime, Utc};

use super::{
    DMARC_TREE_WALK_QUERIES, MAX_SPF_LOOKUPS,
    records::{self, Dmarc, Qualifier, Spf},
    resolver::{Answer, Read, Reason},
};

/// One name's TXT answer and when it was read.
#[derive(Clone, Debug)]
pub(crate) struct Entry {
    pub(crate) read: Read,
    pub(crate) at: DateTime<Utc>,
}

#[derive(Debug, Default)]
pub(crate) struct Reads(HashMap<String, Entry>);

impl Reads {
    pub(crate) fn insert(&mut self, name: String, read: Read, at: DateTime<Utc>) {
        self.0.insert(name, Entry { read, at });
    }

    pub(crate) fn get(&self, name: &str) -> Option<&Entry> {
        self.0.get(name)
    }

    pub(crate) fn contains(&self, name: &str) -> bool {
        self.0.contains_key(name)
    }
}

/// A walk's result, or the name it still needs read.
pub(crate) enum Step<T> {
    Need(String),
    Done(T),
}

macro_rules! need {
    ($reads:expr, $name:expr) => {
        match $reads.get($name) {
            Some(entry) => entry,
            None => return Step::Need($name.to_owned()),
        }
    };
}

pub(crate) fn spf_records(answer: &Answer) -> Vec<&str> {
    answer
        .texts
        .iter()
        .map(String::as_str)
        .filter(|text| records::is_spf(text))
        .collect()
}

/// What a name's SPF records amount to.
enum SpfAt {
    One(Spf),
    None,
    Several,
    Unreadable(Reason),
}

fn spf_at(entry: &Entry) -> SpfAt {
    match &entry.read {
        Err(reason) => SpfAt::Unreadable(*reason),
        Ok(answer) => match spf_records(answer).as_slice() {
            [] => SpfAt::None,
            [one] => SpfAt::One(records::parse_spf(one)),
            _ => SpfAt::Several,
        },
    }
}

/// How the final `all` of a domain's SPF policy reads, following `redirect`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum SpfAll {
    /// The final `all` and the names read to reach it, the domain first.
    Qualifier(Qualifier, Vec<String>),
    /// Neither an `all` nor a `redirect`: receivers return neutral.
    NoAll(String),
    NoRecord(String),
    Several(String),
    Unreadable(String, Reason),
    /// A redirect that loops, is too long, or names a domain through a macro.
    Unresolvable(String),
}

pub(crate) fn spf_all(reads: &Reads, domain: &str) -> Step<SpfAll> {
    let mut name = domain.to_owned();
    let mut visited = vec![name.clone()];
    loop {
        let entry = need!(reads, &name);
        match spf_at(entry) {
            SpfAt::Unreadable(reason) => return Step::Done(SpfAll::Unreadable(name, reason)),
            SpfAt::None => return Step::Done(SpfAll::NoRecord(name)),
            SpfAt::Several => return Step::Done(SpfAll::Several(name)),
            SpfAt::One(spf) => {
                if let Some(qualifier) = spf.all() {
                    return Step::Done(SpfAll::Qualifier(qualifier, visited));
                }
                let Some(target) = spf.redirect else {
                    return Step::Done(SpfAll::NoAll(name));
                };
                if target.contains('%')
                    || visited.contains(&target)
                    || visited.len() > MAX_SPF_LOOKUPS
                {
                    return Step::Done(SpfAll::Unresolvable(target));
                }
                visited.push(target.clone());
                name = target;
            }
        }
    }
}

/// The DNS-lookup terms an SPF policy needs, counted through every include and redirect.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum SpfCount {
    Within(usize),
    /// More than the limit; counting stopped there.
    Over(usize),
    /// The domain publishes no SPF record at all.
    NoRecord,
    /// An include or redirect target publishes none: a permanent error for receivers.
    MissingTarget(String),
    Several(String),
    Unreadable(String, Reason),
    /// A target written through a macro, which cannot be expanded without a message.
    Unexpandable(String),
}

pub(crate) fn spf_lookups(reads: &Reads, domain: &str) -> Step<SpfCount> {
    let mut pending = vec![domain.to_owned()];
    let mut count = 0;
    while let Some(name) = pending.pop() {
        let entry = need!(reads, &name);
        match spf_at(entry) {
            SpfAt::Unreadable(reason) => return Step::Done(SpfCount::Unreadable(name, reason)),
            SpfAt::None if name == domain => return Step::Done(SpfCount::NoRecord),
            SpfAt::None => return Step::Done(SpfCount::MissingTarget(name)),
            SpfAt::Several => return Step::Done(SpfCount::Several(name)),
            SpfAt::One(spf) => {
                count += spf.lookup_terms();
                if count > MAX_SPF_LOOKUPS {
                    return Step::Done(SpfCount::Over(count));
                }
                for target in spf.targets() {
                    if target.contains('%') {
                        return Step::Done(SpfCount::Unexpandable(name));
                    }
                    pending.push(target.to_owned());
                }
            }
        }
    }
    Step::Done(SpfCount::Within(count))
}

/// The names `_dmarc.<candidate>` a DMARC lookup reads, in the order of RFC 9989's DNS tree
/// walk (section 4.10): the domain first; then, from a name of [`DMARC_TREE_WALK_QUERIES`] or
/// more labels, straight to its last seven labels; then one label fewer each time, down to the
/// top-level domain. That is at most [`DMARC_TREE_WALK_QUERIES`] names.
pub(crate) fn dmarc_candidates(domain: &str) -> Vec<String> {
    let mut names = vec![domain.to_owned()];
    let mut current = domain;
    loop {
        let labels = current.split('.').count();
        let next = if labels >= DMARC_TREE_WALK_QUERIES {
            current
                .match_indices('.')
                .nth(labels - DMARC_TREE_WALK_QUERIES)
                .map(|(dot, _)| &current[dot + 1..])
        } else {
            current.split_once('.').map(|(_, rest)| rest)
        };
        let Some(next) = next else {
            return names;
        };
        names.push(next.to_owned());
        current = next;
    }
}

pub(crate) fn dmarc_name(candidate: &str) -> String {
    format!("{}{candidate}", records::DMARC_PREFIX)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum DmarcLookup {
    /// The one record that applies, the domain it was found at, and the `_dmarc` names read.
    Found {
        at: String,
        text: String,
        record: Dmarc,
        read: Vec<String>,
    },
    /// Several records at one name: receivers discard them all.
    Several {
        at: String,
        read: Vec<String>,
    },
    Missing {
        read: Vec<String>,
    },
    Unreadable {
        name: String,
        reason: Reason,
        read: Vec<String>,
    },
}

pub(crate) fn dmarc_walk(reads: &Reads, domain: &str) -> Step<DmarcLookup> {
    let mut read = Vec::new();
    for candidate in dmarc_candidates(domain) {
        let name = dmarc_name(&candidate);
        let entry = need!(reads, &name);
        read.push(name.clone());
        match &entry.read {
            Err(reason) => {
                return Step::Done(DmarcLookup::Unreadable {
                    name,
                    reason: *reason,
                    read,
                });
            }
            Ok(answer) => {
                let valid: Vec<&String> = answer
                    .texts
                    .iter()
                    .filter(|text| records::is_dmarc(text))
                    .collect();
                match valid.as_slice() {
                    [] => {}
                    [text] => {
                        return Step::Done(DmarcLookup::Found {
                            at: candidate,
                            text: (*text).clone(),
                            record: Dmarc::parse(text),
                            read,
                        });
                    }
                    _ => {
                        return Step::Done(DmarcLookup::Several {
                            at: candidate,
                            read,
                        });
                    }
                }
            }
        }
    }
    Step::Done(DmarcLookup::Missing { read })
}

/// The name that authorises one domain's reports at another, and the wildcard form.
pub(crate) fn authorisation_names(policy_domain: &str, address_domain: &str) -> [String; 2] {
    [
        format!("{policy_domain}._report._dmarc.{address_domain}"),
        format!("*._report._dmarc.{address_domain}"),
    ]
}

/// Whether two domains belong together for reports: the same, or one under the other.
pub(crate) fn same_organisation(left: &str, right: &str) -> bool {
    left == right || left.ends_with(&format!(".{right}")) || right.ends_with(&format!(".{left}"))
}

/// A report address and whether its domain authorises reports from the policy domain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Destination {
    pub(crate) address: String,
    pub(crate) status: Authorisation,
    pub(crate) names: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Authorisation {
    /// The address is on the policy domain (or one of its subdomains), so none is needed.
    Internal,
    Authorised,
    Missing,
    Unreadable(Reason),
}

pub(crate) fn destinations(reads: &Reads, lookup: &DmarcLookup) -> Step<Vec<Destination>> {
    let DmarcLookup::Found { at, record, .. } = lookup else {
        return Step::Done(Vec::new());
    };
    let mut seen = HashSet::new();
    let mut found = Vec::new();
    let addresses = record
        .aggregate_addresses()
        .into_iter()
        .chain(record.failure_addresses());
    for address in addresses {
        if !seen.insert(address.clone()) {
            continue;
        }
        let domain = records::address_domain(&address).to_owned();
        if same_organisation(at, &domain) {
            found.push(Destination {
                address,
                status: Authorisation::Internal,
                names: Vec::new(),
            });
            continue;
        }
        let names = authorisation_names(at, &domain);
        let mut status = Authorisation::Missing;
        let mut unreadable = None;
        for name in &names {
            let entry = need!(reads, name);
            match &entry.read {
                Err(reason) => unreadable = Some(*reason),
                Ok(answer) if answer.texts.iter().any(|text| records::is_dmarc(text)) => {
                    status = Authorisation::Authorised;
                }
                Ok(_) => {}
            }
        }
        if status == Authorisation::Missing
            && let Some(reason) = unreadable
        {
            status = Authorisation::Unreadable(reason);
        }
        found.push(Destination {
            address,
            status,
            names: names.to_vec(),
        });
    }
    Step::Done(found)
}
