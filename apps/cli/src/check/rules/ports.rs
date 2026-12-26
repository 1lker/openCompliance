//! Whether the code opens a remote administration port, or another high-risk port, to the whole
//! internet.

use open_compliance_posture::network::{
    ADMIN_PORTS, ANYWHERE_IPV4, DescribedRule, EVERY_PROTOCOL, HIGH_RISK_PORTS, Opens, Part,
    cover_internet, described_opens, whole_internet,
};
use serde_json::Value;

use super::{Answers, NO_ADMIN_PORTS, NO_HIGH_RISK_PORTS, set_outside, unknown};
use crate::check::{
    plan::{Plan, Resource, Setting},
    verdict::{Reason, Seen},
};

/// Security groups that hold their rules themselves.
const GROUPS: [&str; 2] = ["aws_security_group", "aws_default_security_group"];
const RULE: &str = "aws_security_group_rule";
/// The setting of a group that holds its rules.
const INGRESS: &str = "ingress";
const INGRESS_RULE: &str = "aws_vpc_security_group_ingress_rule";

fn part(setting: Setting<'_>) -> Part<&Value> {
    match setting {
        Setting::Known(value) => Part::Known(value),
        Setting::Unset => Part::Unset,
        Setting::AtApply | Setting::Sensitive => Part::Unknown,
    }
}

/// A source range: `None` when it is not known.
type Range = Option<String>;

struct Inbound<'a> {
    protocol: Part<&'a Value>,
    from: Part<&'a Value>,
    to: Part<&'a Value>,
    ranges: Vec<Range>,
    /// The prefix lists it lets in, `None` when not known. Their entries are not read.
    lists: Vec<Range>,
}

pub fn judge(answers: &mut Answers) {
    watch(answers, NO_ADMIN_PORTS, ADMIN_PORTS);
    watch(answers, NO_HIGH_RISK_PORTS, HIGH_RISK_PORTS);
}

fn watch(answers: &mut Answers, test: &'static str, watched: &[i32]) {
    let plan = answers.plan;
    for resource in plan.each() {
        let mut seen = Seen::default();
        match resource.kind {
            kind if GROUPS.contains(&kind) => {
                let blocks = match resource.setting(INGRESS) {
                    // Rules that stand on their own are judged by themselves.
                    Setting::Unset => continue,
                    Setting::Known(blocks) => blocks.as_array().map(Vec::as_slice).unwrap_or(&[]),
                    setting => {
                        seen.unclear.extend(unknown(setting, INGRESS));
                        &[]
                    }
                };
                if blocks.is_empty() && seen.unclear.is_empty() {
                    continue;
                }
                let repeats = resource.repeats(INGRESS);
                let mut rules = Vec::new();
                for (at, block) in blocks.iter().enumerate() {
                    let marks = [resource.unknown(INGRESS), resource.sensitive(INGRESS)];
                    let mut rule = inline(block, marks.map(|marks| &marks[at]));
                    if repeats {
                        left_outside(plan, resource, watched, &mut rule);
                    }
                    rules.push(rule);
                }
                weigh(&rules, watched, &mut seen);
                read_lists(plan, &rules);
                if repeats && !seen.broken.is_empty() {
                    seen.unclear.append(&mut seen.broken);
                    seen.unclear(set_outside(INGRESS));
                }
            }
            RULE => match resource.setting("type") {
                Setting::Known(kind) if kind == "ingress" => {
                    let rules = [rule(resource)];
                    weigh(&rules, watched, &mut seen);
                    read_lists(plan, &rules);
                }
                Setting::Known(_) => continue,
                setting => seen.unclear.extend(unknown(setting, "type")),
            },
            INGRESS_RULE => {
                let rules = [rule(resource)];
                weigh(&rules, watched, &mut seen);
                read_lists(plan, &rules);
            }
            _ => continue,
        }
        answers.add(test, resource, seen);
    }
}

/// Reads the prefix lists the rules let in. What is in a list is not judged, but a rule does not
/// let in the same when it changes.
fn read_lists(plan: &Plan, rules: &[Inbound]) {
    let named: Vec<&Range> = rules.iter().flat_map(|rule| &rule.lists).collect();
    if named.is_empty() {
        return;
    }
    for (kind, id) in [
        ("aws_ec2_managed_prefix_list", "id"),
        ("aws_ec2_managed_prefix_list_entry", "prefix_list_id"),
    ] {
        let another = |own: &Value| {
            let own = own.as_str().map(str::to_owned);
            own.is_some() && !named.iter().any(|name| name.is_none() || **name == own)
        };
        for list in plan.of(&[kind]) {
            if !matches!(list.peek(id), Setting::Known(own) if another(own)) {
                list.setting("entry");
                list.setting("cidr");
            }
        }
        for list in plan.earlier.iter().filter(|list| list.kind == kind) {
            if !another(list.peek(id)) {
                list.read("entry");
                list.read("cidr");
            }
        }
    }
}

fn inline<'a>(block: &'a Value, marks: [&Value; 2]) -> Inbound<'a> {
    let own = |name: &str| {
        if marks
            .iter()
            .any(|marks| **marks == true || marks[name] == true)
        {
            Part::Unknown
        } else if block[name].is_null() {
            Part::Unset
        } else {
            Part::Known(&block[name])
        }
    };
    let list = |name: &str| ranges(own(name), marks.map(|marks| &marks[name]));
    Inbound {
        protocol: own("protocol"),
        from: own("from_port"),
        to: own("to_port"),
        ranges: [list("cidr_blocks"), list("ipv6_cidr_blocks")].concat(),
        lists: list("prefix_list_ids"),
    }
}

/// Takes out of a rule the running group has what a rule of its own in the code gave it, also
/// when this plan changes or removes that one.
fn left_outside(plan: &Plan, group: &Resource, watched: &[i32], rule: &mut Inbound) {
    let Setting::Known(id) = group.setting("id") else {
        return;
    };
    let given: Vec<Inbound> = plan
        .earlier
        .iter()
        .filter(|other| {
            [RULE, INGRESS_RULE].contains(&other.kind) && other.peek("security_group_id") == id
        })
        .filter(|other| other.kind != RULE || other.read("type") == "ingress")
        .map(|other| {
            let read = |name: &str| match other.read(name) {
                Value::Null => Part::Unset,
                value => Part::Known(value),
            };
            single(other.kind, read, |_| [&Value::Null; 2])
        })
        .collect();
    // A rule in the code clears what it gave and nothing else: the same source, over the same
    // protocol, on every watched port this one opens.
    let one = Inbound {
        protocol: rule.protocol,
        from: rule.from,
        to: rule.to,
        ranges: Vec::new(),
        lists: Vec::new(),
    };
    let everywhere = Some(ANYWHERE_IPV4.to_owned());
    let covers = |given: &Inbound| {
        let [Opens::Ports(open), Opens::Ports(gave)] =
            [&one, given].map(|rule| opens(rule, &everywhere, watched))
        else {
            return false;
        };
        let [own, theirs] = [&one, given].map(protocol);
        (own == theirs || theirs.is_some_and(|name| name == EVERY_PROTOCOL))
            && open.iter().all(|port| gave.contains(port))
    };
    rule.ranges.retain(|range| {
        !given
            .iter()
            .any(|given| given.ranges.contains(range) && covers(given))
    });
    rule.lists.retain(|list| {
        !given
            .iter()
            .any(|given| given.lists.contains(list) && covers(given))
    });
}

fn protocol(rule: &Inbound) -> Option<String> {
    match rule.protocol {
        Part::Known(name) => name.as_str().map(|name| match name {
            // The numbers of the two protocols that have ports.
            "6" => "tcp".to_owned(),
            "17" => "udp".to_owned(),
            name => name.to_ascii_lowercase(),
        }),
        _ => None,
    }
}

fn rule<'a>(resource: &Resource<'a>) -> Inbound<'a> {
    single(
        resource.kind,
        |name| part(resource.setting(name)),
        |name| [resource.unknown(name), resource.sensitive(name)],
    )
}

/// The rule a resource of its own holds.
fn single<'a>(
    kind: &str,
    read: impl Fn(&str) -> Part<&'a Value>,
    marks: impl Fn(&str) -> [&'a Value; 2],
) -> Inbound<'a> {
    let list = |name: &str| ranges(read(name), marks(name));
    let one = |name: &str| match read(name) {
        Part::Known(value) => vec![value.as_str().map(str::to_owned)],
        Part::Unset => Vec::new(),
        Part::Unknown => vec![None],
    };
    let (protocol, ranges, lists) = if kind == INGRESS_RULE {
        let ranges = [one("cidr_ipv4"), one("cidr_ipv6")];
        ("ip_protocol", ranges, one("prefix_list_id"))
    } else {
        let ranges = [list("cidr_blocks"), list("ipv6_cidr_blocks")];
        ("protocol", ranges, list("prefix_list_ids"))
    };
    Inbound {
        protocol: read(protocol),
        from: read("from_port"),
        to: read("to_port"),
        ranges: ranges.concat(),
        lists,
    }
}

fn ranges(list: Part<&Value>, marks: [&Value; 2]) -> Vec<Range> {
    match list {
        Part::Unset => Vec::new(),
        Part::Known(Value::Array(ranges)) => ranges
            .iter()
            .enumerate()
            .map(|(at, range)| {
                let hidden = marks.iter().any(|marks| marks[at] == true);
                range.as_str().filter(|_| !hidden).map(str::to_owned)
            })
            .collect(),
        Part::Known(_) | Part::Unknown => vec![None],
    }
}

/// Which watched ports a rule opens to one of its ranges.
fn opens(rule: &Inbound, range: &Range, watched: &[i32]) -> Opens {
    let protocol = match rule.protocol {
        Part::Known(value) => value.as_str().map_or(Part::Unknown, Part::Known),
        Part::Unset => Part::Unset,
        Part::Unknown => Part::Unknown,
    };
    let port = |part: Part<&Value>| match part {
        Part::Known(value) => value
            .as_i64()
            .and_then(|port| i32::try_from(port).ok())
            .map_or(Part::Unknown, Part::Known),
        Part::Unset => Part::Unset,
        Part::Unknown => Part::Unknown,
    };
    let described = DescribedRule {
        protocol,
        from_port: port(rule.from),
        to_port: port(rule.to),
        source: range.as_deref().map_or(Part::Unknown, Part::Known),
    };
    described_opens(described, watched)
}

/// Weighs the rules a resource holds, each by itself and then together: two halves of the
/// internet are all of it.
fn weigh(rules: &[Inbound], watched: &[i32], seen: &mut Seen) {
    let everywhere = Some(ANYWHERE_IPV4.to_owned());
    for rule in rules {
        for range in &rule.ranges {
            match opens(rule, range, watched) {
                Opens::Nothing => {}
                Opens::UnknownSource => seen.unclear("whySourceUnknown"),
                Opens::UnknownPorts => seen.unclear("whyPortsUnknown"),
                Opens::Ports(ports) => {
                    let ports: Vec<String> = ports.iter().map(i32::to_string).collect();
                    seen.breaks(
                        Reason::from("whyPortsOpen")
                            .with("ports", ports.join(", "))
                            .with("source", range.as_deref().unwrap_or_default())
                            .with("protocol", protocol(rule).unwrap_or_default()),
                    );
                }
            }
        }
        if !rule.lists.is_empty() && opens(rule, &None, watched) != Opens::Nothing {
            seen.unclear("whyPrefixList");
        }
    }
    for port in watched {
        let parts: Vec<&str> = rules
            .iter()
            .filter(|rule| matches!(opens(rule, &everywhere, watched), Opens::Ports(open) if open.contains(port)))
            .flat_map(|rule| rule.ranges.iter().flatten())
            .map(String::as_str)
            .filter(|range| whole_internet(range).is_none())
            .collect();
        if cover_internet(&parts) {
            let mut protocols: Vec<String> = rules.iter().filter_map(protocol).collect();
            protocols.sort_unstable();
            protocols.dedup();
            seen.breaks(
                Reason::from("whyPortsOpen")
                    .with("ports", port.to_string())
                    .with("source", parts.join(", "))
                    .with("protocol", protocols.join(", ")),
            );
        }
    }
}
