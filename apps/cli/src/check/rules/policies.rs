//! Policies in a plan: who a queue or a topic lets in, and which permissions an identity policy
//! gives. The buckets take their policy reader from here.

use open_compliance_posture::{
    identity_policy::{full_admin_statements, is_every_action},
    resource_policy::{Exposure, global_exposure, statements},
};
use serde_json::{Map, Value, json};

use super::{
    Answers, NO_FULL_ADMIN, QUEUES_NOT_PUBLIC, TOPICS_NOT_PUBLIC, given, set_outside, unknown,
};
use crate::check::{
    links::{self, Link, document},
    plan::{Earlier, Plan, Resource, Setting, marked},
    verdict::{Reason, Seen, Verdict},
    written_policy,
};

const POLICY_DOCUMENT: &str = "aws_iam_policy_document";
/// The version a policy document has when it sets none.
const DEFAULT_VERSION: &str = "2012-10-17";
/// The settings of a policy document that hold its text.
const POLICY_TEXTS: [&str; 2] = ["json", "minified_json"];
const POLICY: &str = "policy";
/// A resource that gives another one its policy, its setting that names that one, and the setting
/// of that one it names.
pub type GivenBy = (&'static str, &'static str, &'static str);
const QUEUE: &str = "aws_sqs_queue";
const QUEUE_POLICY: GivenBy = ("aws_sqs_queue_policy", "queue_url", "id");
const TOPIC: &str = "aws_sns_topic";
const TOPIC_POLICY: GivenBy = ("aws_sns_topic_policy", "arn", "arn");
const IDENTITY_POLICIES: [&str; 4] = [
    "aws_iam_policy",
    "aws_iam_role_policy",
    "aws_iam_user_policy",
    "aws_iam_group_policy",
];
const ROLE: &str = "aws_iam_role";
const ROLE_POLICY: GivenBy = ("aws_iam_role_policy", "role", "name");
/// The setting of a role that holds its inline policies.
const INLINE_POLICIES: &str = "inline_policy";

/// The parts of a policy document that say who it lets in, and what it allows.
const WHO: [&str; 4] = ["effect", "principals", "not_principals", CONDITION];
const WHAT: [&str; 6] = [
    "effect",
    "actions",
    "not_actions",
    "resources",
    "not_resources",
    CONDITION,
];
const CONDITION: &str = "condition";

pub fn judge(answers: &mut Answers) {
    let plan = answers.plan;
    for resource in plan.each() {
        for (rule, kind, given_by) in [
            (QUEUES_NOT_PUBLIC, QUEUE, QUEUE_POLICY),
            (TOPICS_NOT_PUBLIC, TOPIC, TOPIC_POLICY),
        ] {
            if [kind, given_by.0].contains(&resource.kind) {
                let mut seen = Seen::default();
                match everyone(plan, resource, POLICY, Some(given_by)) {
                    Openness::Closed => {}
                    Openness::Open => seen.breaks("whyPolicyOpen"),
                    Openness::Unclear(reason) => seen.unclear(reason),
                }
                answers.add(rule, resource, seen);
            }
        }
        if IDENTITY_POLICIES.contains(&resource.kind) {
            let mut seen = Seen::default();
            match text(plan, resource, POLICY, &WHAT) {
                Ok(document) => weigh(document.as_deref(), &mut seen),
                Err(reason) => seen.unclear(reason),
            }
            answers.add(NO_FULL_ADMIN, resource, seen);
        } else if resource.kind == ROLE && !resource.setting(INLINE_POLICIES).is_empty() {
            answers.add(NO_FULL_ADMIN, resource, inline(plan, resource));
        }
    }
}

fn weigh(document: Option<&str>, seen: &mut Seen) {
    let read = |text: &str| {
        written_policy::has_single_keys(text)
            .then(|| full_admin_statements(text))
            .flatten()
    };
    match document.map(read) {
        None => {}
        Some(None) => seen.unclear("whyFullAdminUnclear"),
        Some(Some(found)) if found.is_empty() => {}
        Some(Some(_)) => seen.breaks("whyFullAdmin"),
    }
}

fn inline(plan: &Plan, role: &Resource) -> Seen {
    let mut seen = Seen::default();
    match role.setting(INLINE_POLICIES) {
        _ if marked(role.sensitive(INLINE_POLICIES)) => {
            seen.unclear
                .extend(unknown(Setting::Sensitive, INLINE_POLICIES));
        }
        Setting::Known(Value::Array(policies)) => {
            let marks = role.unknown(INLINE_POLICIES);
            for (at, policy) in policies.iter().enumerate() {
                if marks[at] == true || marked(&marks[at][POLICY]) {
                    seen.unclear
                        .extend(unknown(Setting::AtApply, INLINE_POLICIES));
                } else if !role.repeats(INLINE_POLICIES) {
                    weigh(policy[POLICY].as_str(), &mut seen);
                } else if !given(plan, role, ROLE_POLICY, |other| {
                    // A role has its name only within its account.
                    let account = match other.provider {
                        Some(key) => {
                            role.provider() == Some(key) && plan.sources.is_one_account(key)
                        }
                        None => plan.has_one_provider(),
                    };
                    account && other.read("name") == &policy["name"]
                }) {
                    let mut own = Seen::default();
                    weigh(policy[POLICY].as_str(), &mut own);
                    if own.verdict() != Verdict::InOrder {
                        seen.unclear(set_outside(INLINE_POLICIES));
                    }
                }
            }
        }
        setting => seen.unclear.extend(unknown(setting, INLINE_POLICIES)),
    }
    seen
}

/// Whether a resource policy lets everyone in.
pub enum Openness {
    Closed,
    Open,
    Unclear(Reason),
}

/// Reads who the policy in `setting` lets in. One that the resource's own code does not set is
/// what the running resource has: the resource it was `given_by` answers for it, also when this
/// plan changes or removes that one. What is left was set outside the code.
pub fn everyone(
    plan: &Plan,
    resource: &Resource,
    setting: &'static str,
    given_by: Option<GivenBy>,
) -> Openness {
    let document = match text(plan, resource, setting, &WHO) {
        Ok(Some(document)) => document,
        // Without a policy only the owner's account gets in.
        Ok(None) => return Openness::Closed,
        Err(reason) => return Openness::Unclear(reason),
    };
    let Some(read) = statements(&document) else {
        return Openness::Unclear(Reason::from("whyUnreadable").with("setting", setting));
    };
    let Exposure { public, unjudged } = global_exposure(&read);
    if public.is_empty() && unjudged.is_empty() {
        return Openness::Closed;
    }
    if resource.repeats(setting) {
        let parse = |text: &str| serde_json::from_str::<Value>(text).ok();
        let running = parse(&document);
        let same = |other: &Earlier| other.read(setting).as_str().and_then(parse) == running;
        if given_by.is_some_and(|given_by| given(plan, resource, given_by, same)) {
            return Openness::Closed;
        }
        if !public.is_empty() {
            return Openness::Unclear(set_outside(setting));
        }
    }
    if public.is_empty() {
        Openness::Unclear("whyPolicyCondition".into())
    } else {
        Openness::Open
    }
}

/// The text of a policy, None when the code sets none. A policy that exists only at apply is
/// read from the `aws_iam_policy_document` it comes from, or from the code when it is written out
/// there, as far as `parts` of it are known.
fn text(
    plan: &Plan,
    resource: &Resource,
    setting: &'static str,
    parts: &[&str],
) -> Result<Option<String>, Reason> {
    let value = resource.setting(setting);
    let Some(why) = unknown(value, setting) else {
        let Setting::Known(Value::String(text)) = value else {
            return Err(Reason::from("whyUnreadable").with("setting", setting));
        };
        if !text.is_empty() && !written_policy::has_single_keys(text) {
            return Err(Reason::from("whyUnreadable").with("setting", setting));
        }
        return Ok((!text.is_empty()).then(|| text.clone()));
    };
    match value {
        Setting::Unset => Ok(None),
        Setting::Sensitive => Err(why),
        _ => match document(plan, resource, setting, POLICY_DOCUMENT, &POLICY_TEXTS) {
            Link::To(source) => written(source, parts).map(Some).ok_or(why),
            _ => links::text(plan, resource, setting)
                .and_then(|text| written_policy::policy(&text, parts))
                .map(Some)
                .ok_or(why),
        },
    }
}

/// The policy an `aws_iam_policy_document` writes. The document itself exists only at apply when
/// it names a resource that does not exist yet, but its statements are in the plan. None when
/// one of `parts` is not known, or when it takes in other documents.
fn written(document: &Resource, parts: &[&str]) -> Option<String> {
    const OTHER_DOCUMENTS: [&str; 4] = [
        "source_policy_documents",
        "override_policy_documents",
        "source_json",
        "override_json",
    ];
    if OTHER_DOCUMENTS
        .iter()
        .any(|name| !document.setting(name).is_empty())
        || marked(document.sensitive("statement"))
    {
        return None;
    }
    let Setting::Known(Value::Array(blocks)) = document.setting("statement") else {
        return None;
    };
    let unknown = document.unknown("statement");
    let denies = |block: &Value| block["effect"] == "Deny";
    let names = |block: &Value, part: &str| !is_empty(&block[part]);
    let all_but = blocks.iter().any(|block| {
        !denies(block) && (names(block, "not_actions") || names(block, "not_resources"))
    });
    let written = blocks
        .iter()
        .enumerate()
        .map(|(at, block)| {
            // A resource that is known only at apply is an ARN, never every resource, but that is
            // decided only where every action is allowed, or all but some.
            let every_action = names_every_action(&block["actions"]) || names(block, "not_actions");
            // What a `Deny` takes away counts where another statement allows all but what it names.
            let takes_away = all_but && denies(block);
            // Which condition limits a permission is not judged, only that one does.
            let any_condition =
                parts.contains(&"actions") && !(takes_away && unknown[at][CONDITION] == true);
            let hidden = |part: &str| {
                let needed = match part {
                    "resources" => every_action || takes_away,
                    CONDITION => !any_condition,
                    _ => true,
                };
                needed && marked(&unknown[at][part])
            };
            if *unknown == true || unknown[at] == true || parts.iter().any(|part| hidden(part)) {
                return None;
            }
            statement(block, &unknown[at], any_condition)
        })
        .collect::<Option<Vec<_>>>()?;
    let mut policy = json!({ "Statement": written });
    // It decides whether the policy may use variables.
    match document.setting("version") {
        Setting::Known(version) => policy["Version"] = version.clone(),
        Setting::Unset => policy["Version"] = DEFAULT_VERSION.into(),
        _ => {}
    }
    Some(policy.to_string())
}

fn names_every_action(actions: &Value) -> bool {
    actions
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .any(|action| is_every_action(&action))
}

fn is_empty(list: &Value) -> bool {
    list.as_array().is_none_or(Vec::is_empty)
}

/// Writes one statement. With `any_condition`, one that is `unknown` stands as a condition that no
/// test can judge.
fn statement(block: &Value, unknown: &Value, any_condition: bool) -> Option<Value> {
    let mut statement = Map::new();
    // The document's default.
    let effect = block["effect"].as_str().unwrap_or("Allow");
    statement.insert("Effect".into(), effect.into());
    for (from, to) in [
        ("actions", "Action"),
        ("not_actions", "NotAction"),
        ("resources", "Resource"),
        ("not_resources", "NotResource"),
    ] {
        // One that is known only at apply stands in the list as null.
        let mut named: Vec<Value> = block[from]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            // How a policy document writes a variable of the policy itself.
            .map(|one| one.replace("&{", "${").into())
            .collect();
        if to == "Resource" && marked(&unknown[from]) {
            named.push(written_policy::unknown_resource());
        }
        if !named.is_empty() {
            statement.insert(to.into(), json!(named));
        }
    }
    for (from, to) in [
        ("principals", "Principal"),
        ("not_principals", "NotPrincipal"),
    ] {
        let mut kinds: Map<String, Value> = Map::new();
        for principal in block[from].as_array().into_iter().flatten() {
            let named = kinds
                .entry(principal["type"].as_str()?)
                .or_insert_with(|| json!([]));
            named
                .as_array_mut()?
                .extend(principal["identifiers"].as_array()?.iter().cloned());
        }
        if !kinds.is_empty() {
            statement.insert(to.into(), kinds.into());
        }
    }
    if any_condition && marked(&unknown[CONDITION]) {
        statement.insert("Condition".into(), written_policy::unknown_condition());
        return Some(statement.into());
    }
    let mut operators: Map<String, Value> = Map::new();
    for condition in block["condition"].as_array().into_iter().flatten() {
        let keys = operators
            .entry(condition["test"].as_str()?)
            .or_insert_with(|| json!({}));
        let values = keys
            .as_object_mut()?
            .entry(condition["variable"].as_str()?)
            .or_insert_with(|| json!([]));
        values
            .as_array_mut()?
            .extend(condition["values"].as_array()?.iter().cloned());
    }
    if !operators.is_empty() {
        statement.insert("Condition".into(), operators.into());
    }
    Some(statement.into())
}
