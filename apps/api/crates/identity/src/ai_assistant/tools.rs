//! The MCP server's tools: each reads one of the workspace's own read routes, as the member the
//! AI assistant token belongs to. A tool names the route's path and the query parameters an
//! assistant may set; nothing else reaches the route.

use serde_json::{Map, Value, json};

/// What an argument holds.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Kind {
    /// Free text, at most [`TEXT_MAX`] characters.
    Text,
    /// One of these values.
    OneOf(&'static [&'static str]),
    /// A whole number, written as digits.
    Number,
    /// true or false.
    Flag,
}

/// Where an argument goes in the route's address.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Place {
    /// The path parameter of this name, which must be set.
    Path,
    /// The query parameter of this name.
    Query(&'static str),
    /// The query parameter of this name, which must be set.
    RequiredQuery(&'static str),
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Argument {
    pub name: &'static str,
    pub description: &'static str,
    pub kind: Kind,
    pub place: Place,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Tool {
    pub name: &'static str,
    pub title: &'static str,
    pub description: &'static str,
    /// The route under `/api`, with `{name}` for each path argument.
    pub path: &'static str,
    pub arguments: &'static [Argument],
}

/// The longest text argument an assistant may pass.
const TEXT_MAX: usize = 160;

const fn text(name: &'static str, query: &'static str, description: &'static str) -> Argument {
    Argument {
        name,
        description,
        kind: Kind::Text,
        place: Place::Query(query),
    }
}

const fn one_of(
    name: &'static str,
    query: &'static str,
    values: &'static [&'static str],
    description: &'static str,
) -> Argument {
    Argument {
        name,
        description,
        kind: Kind::OneOf(values),
        place: Place::Query(query),
    }
}

const fn path(name: &'static str, description: &'static str) -> Argument {
    Argument {
        name,
        description,
        kind: Kind::Text,
        place: Place::Path,
    }
}

const BEFORE: Argument = text(
    "before",
    "before",
    "Cursor for the next page: copy nextBefore from the previous answer.",
);
const PAGE: Argument = Argument {
    name: "page",
    description: "1-based page number; not together with before.",
    kind: Kind::Number,
    place: Place::Query("page"),
};

const SCOPE: Argument = one_of(
    "scope",
    "scope",
    &["mine", "everyone", "no_owner"],
    "Whose tasks to list. Defaults to your own.",
);

/// Every tool the server offers, in the order `tools/list` names them.
pub(crate) const TOOLS: &[Tool] = &[
    Tool {
        name: "get_control",
        title: "Control",
        description: "Current control and its earlier revisions, newest first. Use the first revision for updates.",
        path: "/controls/{control_id}/revisions",
        arguments: &[path("control_id", "The control ID."), BEFORE],
    },
    Tool {
        name: "list_tasks",
        title: "Tasks",
        description: "Open ad hoc tasks grouped by due date. For more results use list_task_page with the group and its nextCursor.",
        path: "/my-work?kind=ad_hoc_task",
        arguments: &[SCOPE],
    },
    Tool {
        name: "list_task_page",
        title: "Tasks in a group",
        description: "One group from list_tasks. Keep the same scope when paging.",
        path: "/my-work/{group}?kind=ad_hoc_task",
        arguments: &[
            Argument {
                name: "group",
                description: "Due date group.",
                kind: Kind::OneOf(&[
                    "overdue",
                    "due_today",
                    "due_soon",
                    "upcoming",
                    "waiting",
                    "no_date",
                ]),
                place: Place::Path,
            },
            SCOPE,
            text("cursor", "cursor", "The group’s nextCursor."),
        ],
    },
    Tool {
        name: "get_task",
        title: "Task",
        description: "An ad hoc task, its current version and completion details.",
        path: "/work-items/ad-hoc/{task_id}",
        arguments: &[path("task_id", "The task ID.")],
    },
    Tool {
        name: "list_corrective_actions",
        title: "Corrective actions",
        description: "Nonconformities and their corrective actions.",
        path: "/nonconformities",
        arguments: &[
            BEFORE,
            one_of(
                "status",
                "status",
                &["open", "action_completed", "closed"],
                "Filter by status.",
            ),
        ],
    },
    Tool {
        name: "get_corrective_action",
        title: "Corrective action",
        description: "One nonconformity, its corrective action and effectiveness review.",
        path: "/nonconformities/{action_id}",
        arguments: &[path("action_id", "The action ID.")],
    },
    Tool {
        name: "list_evidence_requests",
        title: "Evidence requests",
        description: "Requests for evidence on one control.",
        path: "/controls/{control_id}/evidence-requests",
        arguments: &[path("control_id", "The control ID."), BEFORE],
    },
    Tool {
        name: "get_evidence_request",
        title: "Evidence request",
        description: "One request on a control, including submissions and reviews.",
        path: "/controls/{control_id}/evidence-requests/{evidence_request_id}",
        arguments: &[
            path("control_id", "The control ID."),
            path("evidence_request_id", "The evidence request ID."),
        ],
    },
    Tool {
        name: "list_audits",
        title: "Audits",
        description: "Audit engagements the member may see.",
        path: "/audit-engagements",
        arguments: &[
            text("after", "after", "The previous page’s nextAfter."),
            text("query", "q", "Search audit engagements."),
            text("state", "state", "Filter by engagement state."),
        ],
    },
    Tool {
        name: "get_audit",
        title: "Audit",
        description: "An audit engagement and its selected evidence.",
        path: "/audit-engagements/{audit_id}",
        arguments: &[path("audit_id", "The audit ID.")],
    },
    Tool {
        name: "list_access_reviews",
        title: "Access reviews",
        description: "Account access reviews the member may see.",
        path: "/access-reviews",
        arguments: &[
            BEFORE,
            one_of(
                "status",
                "status",
                &["in_review", "completed"],
                "Filter by status.",
            ),
        ],
    },
    Tool {
        name: "get_access_review",
        title: "Access review",
        description: "One review with account decisions, removals and sign-off.",
        path: "/access-reviews/{review_id}",
        arguments: &[path("review_id", "The review ID.")],
    },
    Tool {
        name: "list_frameworks",
        title: "Frameworks",
        description: "The framework packs the workspace has (such as SOC 2 or ISO 27001), with each pack's origin, framework and edition. Use them with get_framework_readiness.",
        path: "/framework-packs",
        arguments: &[BEFORE],
    },
    Tool {
        name: "get_framework_readiness",
        title: "Framework readiness",
        description: "How ready the workspace is for one framework: each requirement with the controls mapped to it and whether their tests pass and their evidence is current.",
        path: "/framework-packs/{origin}/{framework}/{edition}/readiness",
        arguments: &[
            Argument {
                name: "origin",
                description: "The pack's origin, from list_frameworks: shipped or custom.",
                kind: Kind::OneOf(&["shipped", "custom"]),
                place: Place::Path,
            },
            path(
                "framework",
                "The pack's framework identifier, from list_frameworks.",
            ),
            path("edition", "The pack's edition, from list_frameworks."),
        ],
    },
    Tool {
        name: "list_controls",
        title: "Controls",
        description: "The workspace's controls with their owner, evidence freshness, next review and test results. Filter by text, framework, owner, freshness or review state.",
        path: "/controls",
        arguments: &[
            text(
                "query",
                "q",
                "Text the control's title, objective or scope contains.",
            ),
            text(
                "framework",
                "framework",
                "Only controls mapped to this framework pack ID.",
            ),
            text("owner", "owner", "Only controls this member ID owns."),
            one_of(
                "freshness",
                "freshness",
                &["current", "due_soon", "stale", "never_provided"],
                "Only controls whose evidence is in this state.",
            ),
            one_of(
                "review",
                "review",
                &["overdue", "due_today", "due_soon", "upcoming"],
                "Only controls whose next review is in this state.",
            ),
            one_of(
                "sort",
                "sort",
                &[
                    "newest",
                    "title_asc",
                    "title_desc",
                    "next_review_asc",
                    "next_review_desc",
                ],
                "Order of the page.",
            ),
            Argument {
                name: "include_retired",
                description: "Include retired controls.",
                kind: Kind::Flag,
                place: Place::Query("includeRetired"),
            },
            BEFORE,
            PAGE,
        ],
    },
    Tool {
        name: "list_tests",
        title: "Tests",
        description: "Every automated test the workspace runs, grouped by connector, with each test's latest result (passed, failed or insufficient evidence) and the controls it supports.",
        path: "/test-catalog",
        arguments: &[],
    },
    Tool {
        name: "get_test",
        title: "Test",
        description: "One test: what it checks, its settings, and its latest runs with their results and findings.",
        path: "/test-catalog/{rule_id}",
        arguments: &[path(
            "rule_id",
            "The test's rule identifier from list_tests, such as github.change-approval.",
        )],
    },
    Tool {
        name: "list_check_results",
        title: "Check results",
        description: "The latest result of every check, newest first. Use result=failed to answer which tests fail.",
        path: "/check-summaries",
        arguments: &[
            text(
                "result",
                "result",
                "Comma-separated results to keep: passed, failed, insufficient_evidence, not_applicable.",
            ),
            text(
                "query",
                "search",
                "Text the check's title, repository, target or rule contains.",
            ),
            text(
                "provider",
                "provider",
                "Comma-separated connectors to keep, such as github, aws, google_workspace.",
            ),
            Argument {
                name: "limit",
                description: "Page size from 1 to 100; 25 when left out.",
                kind: Kind::Number,
                place: Place::Query("limit"),
            },
            text(
                "after_checked_at",
                "afterCheckedAt",
                "Next page: copy checkedAt from nextCursor of the previous answer, with after_id.",
            ),
            text(
                "after_id",
                "afterId",
                "Next page: copy id from nextCursor of the previous answer, with after_checked_at.",
            ),
        ],
    },
    Tool {
        name: "get_check",
        title: "Check",
        description: "One check result in detail: what was observed, the evidence it rests on and any exception.",
        path: "/checks/{id}",
        arguments: &[path("id", "The check's ID from list_check_results.")],
    },
    Tool {
        name: "list_policies",
        title: "Policies",
        description: "The policy library: each policy's state, owner, in-force revision and review schedule.",
        path: "/program/policies",
        arguments: &[
            text("query", "q", "Text the policy title contains."),
            text(
                "state",
                "state",
                "Comma-separated states: draft, in_review, changes_requested, approved, in_force, superseded, retired.",
            ),
            text(
                "review",
                "review",
                "Comma-separated review states: overdue, scheduled, none.",
            ),
            BEFORE,
        ],
    },
    Tool {
        name: "get_policy",
        title: "Policy",
        description: "One policy with its revisions, approvals and acknowledgement progress.",
        path: "/program/policies/{id}",
        arguments: &[path("id", "The policy's ID from list_policies.")],
    },
    Tool {
        name: "list_risks",
        title: "Risks",
        description: "The risk register: each risk's rating, treatment, owner and status.",
        path: "/program/risks",
        arguments: &[
            text("query", "q", "Text the risk's title or statement contains."),
            one_of(
                "status",
                "status",
                &[
                    "open",
                    "closed",
                    "accepted",
                    "pending_acceptance",
                    "review_due",
                    "needs_acceptance",
                ],
                "Only risks in this status.",
            ),
            one_of(
                "rating",
                "rating",
                &["high", "medium", "low", "not_assessed"],
                "Only risks with this inherent rating.",
            ),
            one_of(
                "treatment",
                "treatment",
                &["mitigate", "accept", "avoid", "transfer", "not_set"],
                "Only risks with this treatment.",
            ),
            one_of(
                "sort",
                "sort",
                &[
                    "newest",
                    "title_asc",
                    "title_desc",
                    "rating_desc",
                    "rating_asc",
                ],
                "Order of the page.",
            ),
            BEFORE,
            PAGE,
        ],
    },
    Tool {
        name: "get_risk",
        title: "Risk",
        description: "One risk with its assessment, treatment and acceptance.",
        path: "/program/risks/{id}",
        arguments: &[path("id", "The risk's ID from list_risks.")],
    },
    Tool {
        name: "list_vendors",
        title: "Vendors",
        description: "The vendor register: each vendor's status, tier, owner and next review.",
        path: "/vendors",
        arguments: &[
            text("query", "search", "Text the vendor name contains."),
            text(
                "status",
                "status",
                "Comma-separated statuses: proposed, approved, in_use, ended.",
            ),
            text(
                "tier",
                "tier",
                "Comma-separated tiers: low, medium, high, none.",
            ),
            one_of(
                "sort",
                "sort",
                &[
                    "newest",
                    "name_asc",
                    "name_desc",
                    "next_review_asc",
                    "next_review_desc",
                ],
                "Order of the page.",
            ),
            BEFORE,
            PAGE,
        ],
    },
    Tool {
        name: "get_vendor",
        title: "Vendor",
        description: "One vendor with its review, documents and findings.",
        path: "/vendors/{id}",
        arguments: &[path("id", "The vendor's ID from list_vendors.")],
    },
    Tool {
        name: "list_vendor_services",
        title: "Vendor services",
        description: "Services provided and data shared per service.",
        path: "/vendors/{id}/services",
        arguments: &[path("id", "The vendor's ID from list_vendors.")],
    },
    Tool {
        name: "list_vendor_subprocessors",
        title: "Vendor subprocessors",
        description: "Subprocessors, purposes and countries.",
        path: "/vendors/{id}/subprocessors",
        arguments: &[path("id", "The vendor's ID from list_vendors.")],
    },
    Tool {
        name: "list_vendor_agreements",
        title: "Vendor agreements",
        description: "Agreement files, signature and renewal dates.",
        path: "/vendors/{id}/agreements",
        arguments: &[path("id", "The vendor's ID from list_vendors.")],
    },
    Tool {
        name: "list_vendor_stakeholders",
        title: "Vendor stakeholders",
        description: "Business, technical and security responsibilities by member ID.",
        path: "/vendors/{id}/stakeholders",
        arguments: &[path("id", "The vendor's ID from list_vendors.")],
    },
    Tool {
        name: "list_incidents",
        title: "Incidents",
        description: "The incident register: each incident's severity, state, owner and breach deadlines. Drills are left out.",
        path: "/incidents",
        arguments: &[
            text(
                "query",
                "search",
                "Text the incident's title or reference contains.",
            ),
            text(
                "severity",
                "severity",
                "Comma-separated severities: critical, high, medium, low.",
            ),
            text(
                "state",
                "state",
                "Comma-separated states: open, investigating, contained, resolved, closed.",
            ),
            one_of(
                "sort",
                "sort",
                &["newest", "severity_desc", "severity_asc", "deadline_asc"],
                "Order of the page.",
            ),
            BEFORE,
            PAGE,
        ],
    },
    Tool {
        name: "get_incident",
        title: "Incident",
        description: "One incident with its timeline and breach assessment.",
        path: "/incidents/{id}",
        arguments: &[path("id", "The incident's ID from list_incidents.")],
    },
    Tool {
        name: "list_vulnerabilities",
        title: "Vulnerabilities",
        description: "The vulnerability register: each finding's severity, status, owner and fix deadline.",
        path: "/vulnerabilities",
        arguments: &[
            text(
                "query",
                "q",
                "Text the title, description, key or scanner contains.",
            ),
            one_of(
                "status",
                "status",
                &["open", "in_progress", "fixed", "accepted", "false_positive"],
                "Only vulnerabilities in this status.",
            ),
            one_of(
                "severity",
                "severity",
                &["critical", "high", "medium", "low"],
                "Only vulnerabilities of this severity.",
            ),
            one_of(
                "timeliness",
                "timeliness",
                &[
                    "within_deadline",
                    "due_soon",
                    "open_past_due",
                    "on_time",
                    "late",
                    "accepted",
                    "false_positive",
                ],
                "Only vulnerabilities in this deadline state.",
            ),
            one_of(
                "sort",
                "sort",
                &[
                    "newest",
                    "severity_desc",
                    "severity_asc",
                    "due_asc",
                    "due_desc",
                    "urgency",
                ],
                "Order of the page.",
            ),
            BEFORE,
            PAGE,
        ],
    },
    Tool {
        name: "get_vulnerability",
        title: "Vulnerability",
        description: "One vulnerability with its history.",
        path: "/vulnerabilities/{id}",
        arguments: &[path(
            "id",
            "The vulnerability's ID from list_vulnerabilities.",
        )],
    },
    Tool {
        name: "list_control_evidence",
        title: "Control evidence",
        description: "The evidence a control asks for, item by item: each item's state (missing, current, due_soon, stale or not_applicable), when it falls due again, its latest document and the checks that cover it. Use a control ID from list_controls.",
        path: "/controls/{id}/evidence-items",
        arguments: &[
            path("id", "The control's ID from list_controls."),
            text(
                "after",
                "after",
                "Cursor for the next page: copy nextAfter from the previous answer.",
            ),
        ],
    },
    Tool {
        name: "list_comments",
        title: "Comments",
        description: "The comment threads on one control, policy, risk, evidence request, vendor or test, newest first: each thread's opening comment, its replies, and who resolved it, if anyone. The opening comment's id names the thread to the tools that reply to, resolve or reopen it.",
        path: "/comments",
        arguments: &[
            Argument {
                name: "record_kind",
                description: "The kind of the record.",
                kind: Kind::OneOf(&[
                    "control",
                    "policy",
                    "risk",
                    "evidence_request",
                    "vendor",
                    "test",
                ]),
                place: Place::RequiredQuery("recordKind"),
            },
            Argument {
                name: "record_id",
                description: "The record's ID, from the tool that read it, such as get_risk; for a test, its rule identifier from list_tests.",
                kind: Kind::Text,
                place: Place::RequiredQuery("recordId"),
            },
            BEFORE,
        ],
    },
    Tool {
        name: "list_evidence_documents",
        title: "Evidence documents",
        description: "The private evidence document library, newest first: each document's title, classification, owner, current version and retention date. Metadata only; the file itself is not returned.",
        path: "/documents",
        arguments: &[
            text("query", "search", "Text the document title contains."),
            one_of(
                "classification",
                "classification",
                &["internal", "confidential", "restricted"],
                "Only documents with this classification.",
            ),
            BEFORE,
        ],
    },
    Tool {
        name: "get_connector_coverage",
        title: "Connector coverage",
        description: "Which connectors are set up and what their tests cover: per connector its state (not_set_up, never_run, healthy, degraded or failing), last complete run and tests, with whether each test covers its whole scope now; per active framework how many requirements a shipped test maps to, how many have manual evidence only and how many a working test covers now.",
        path: "/connector-coverage",
        arguments: &[],
    },
    Tool {
        name: "my_work",
        title: "My work",
        description: "The open work assigned to the member: evidence requests, reviews, remediation tasks, policy acknowledgements and approvals, with due dates.",
        path: "/my-work",
        arguments: &[
            one_of(
                "scope",
                "scope",
                &["mine", "everyone", "no_owner"],
                "Whose work: mine (the default), everyone or no_owner. Only program managers read everyone's.",
            ),
            text("kind", "kind", "Comma-separated kinds of work to include."),
        ],
    },
    Tool {
        name: "needs_attention",
        title: "Needs attention",
        description: "What needs attention across the program now: failing tests, stale evidence, overdue reviews and open exceptions.",
        path: "/workspace/readiness/needs-attention",
        arguments: &[],
    },
];

/// Why the arguments of a call were refused, as the assistant reads it.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct ArgumentError(pub String);

pub(crate) fn find(name: &str) -> Option<&'static Tool> {
    TOOLS.iter().find(|tool| tool.name == name)
}

/// The tool as `tools/list` describes it.
pub(crate) fn describe(tool: &Tool) -> Value {
    let mut properties = Map::new();
    let mut required = Vec::new();
    for argument in tool.arguments {
        let schema = match argument.kind {
            Kind::Text => json!({"type": "string", "maxLength": TEXT_MAX}),
            Kind::OneOf(values) => json!({"type": "string", "enum": values}),
            Kind::Number => json!({"type": "integer", "minimum": 1, "maximum": 1_000_000}),
            Kind::Flag => json!({"type": "boolean"}),
        };
        let mut schema = schema;
        schema["description"] = Value::from(argument.description);
        properties.insert(argument.name.to_owned(), schema);
        if matches!(argument.place, Place::Path | Place::RequiredQuery(_)) {
            required.push(argument.name);
        }
    }
    json!({
        "name": tool.name,
        "title": tool.title,
        "description": tool.description,
        "inputSchema": {
            "type": "object",
            "properties": properties,
            "required": required,
            "additionalProperties": false,
        },
        "annotations": {
            "title": tool.title,
            "readOnlyHint": true,
            "destructiveHint": false,
            "idempotentHint": true,
            "openWorldHint": false,
        },
    })
}

/// Percent-encodes everything but letters, digits, `-` and `_`, so a value is one path segment
/// and never a dot segment.
pub(crate) fn encode(value: &str) -> String {
    let mut encoded = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_') {
            encoded.push(char::from(byte));
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }
    encoded
}

/// The value of one argument as the route reads it, or why it is refused.
fn value(argument: &Argument, given: &Value) -> Result<String, ArgumentError> {
    let refuse = |why: &str| Err(ArgumentError(format!("{}: {why}", argument.name)));
    match (argument.kind, given) {
        (Kind::Text, Value::String(text)) => {
            let text = text.trim();
            if text.is_empty() {
                refuse("must not be empty")
            } else if text.chars().count() > TEXT_MAX || text.chars().any(char::is_control) {
                refuse(&format!(
                    "must be one line of at most {TEXT_MAX} characters"
                ))
            } else {
                Ok(text.to_owned())
            }
        }
        (Kind::OneOf(values), Value::String(text)) => {
            if values.contains(&text.as_str()) {
                Ok(text.clone())
            } else {
                refuse(&format!("must be one of {}", values.join(", ")))
            }
        }
        (Kind::Number, Value::Number(number)) => match number.as_u64() {
            Some(number) if (1..=1_000_000).contains(&number) => Ok(number.to_string()),
            _ => refuse("must be a whole number from 1 to 1000000"),
        },
        (Kind::Number, Value::String(text))
            if !text.is_empty() && text.len() <= 7 && text.bytes().all(|b| b.is_ascii_digit()) =>
        {
            match text.parse::<u64>() {
                Ok(number) if (1..=1_000_000).contains(&number) => Ok(number.to_string()),
                _ => refuse("must be a whole number from 1 to 1000000"),
            }
        }
        (Kind::Flag, Value::Bool(flag)) => Ok(flag.to_string()),
        (Kind::Text | Kind::OneOf(_), _) => refuse("must be a string"),
        (Kind::Number, _) => refuse("must be a whole number from 1 to 1000000"),
        (Kind::Flag, _) => refuse("must be true or false"),
    }
}

/// The address under `/api` the call reads, from its arguments. An unknown argument, a missing
/// path argument or a value of the wrong kind is refused; nothing the tool does not name reaches
/// the route.
pub(crate) fn address(tool: &Tool, arguments: Option<&Value>) -> Result<String, ArgumentError> {
    let empty = Map::new();
    let given = match arguments {
        None | Some(Value::Null) => &empty,
        Some(Value::Object(given)) => given,
        Some(_) => return Err(ArgumentError("arguments must be an object".to_owned())),
    };
    if let Some(unknown) = given
        .keys()
        .find(|name| !tool.arguments.iter().any(|argument| argument.name == *name))
    {
        return Err(ArgumentError(format!(
            "{unknown}: not an argument of {}",
            tool.name
        )));
    }
    let mut path = tool.path.to_owned();
    let mut query = Vec::new();
    for argument in tool.arguments {
        let given = given.get(argument.name).filter(|value| !value.is_null());
        match (argument.place, given) {
            (Place::Path, Some(given)) => {
                let value = value(argument, given)?;
                path = path.replace(&format!("{{{}}}", argument.name), &encode(&value));
            }
            (Place::Path | Place::RequiredQuery(_), None) => {
                return Err(ArgumentError(format!("{}: required", argument.name)));
            }
            (Place::Query(name) | Place::RequiredQuery(name), Some(given)) => {
                query.push(format!("{name}={}", encode(&value(argument, given)?)));
            }
            (Place::Query(_), None) => {}
        }
    }
    if query.is_empty() {
        Ok(path)
    } else {
        let separator = if path.contains('?') { '&' } else { '?' };
        Ok(format!("{path}{separator}{}", query.join("&")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_tool_has_a_distinct_name_and_names_each_path_argument_once() {
        let mut names = std::collections::BTreeSet::new();
        for tool in TOOLS {
            assert!(names.insert(tool.name), "{} is listed twice", tool.name);
            assert!(
                tool.name.len() <= 64
                    && tool
                        .name
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b == b'_')
            );
            let placeholders = tool.path.matches('{').count();
            let path_arguments = tool
                .arguments
                .iter()
                .filter(|argument| matches!(argument.place, Place::Path))
                .inspect(|argument| {
                    assert!(
                        tool.path.contains(&format!("{{{}}}", argument.name)),
                        "{} does not place {}",
                        tool.name,
                        argument.name
                    );
                })
                .count();
            assert_eq!(placeholders, path_arguments, "{}", tool.name);
            assert!(describe(tool)["inputSchema"]["properties"].is_object());
        }
    }

    #[test]
    fn arguments_become_an_encoded_address_and_nothing_else_reaches_the_route() {
        let controls = find("list_controls").unwrap();
        assert_eq!(address(controls, None).unwrap(), "/controls");
        assert_eq!(
            address(
                controls,
                Some(&json!({"query": " access & review ", "freshness": "stale", "include_retired": true, "page": 2}))
            )
            .unwrap(),
            "/controls?q=access%20%26%20review&freshness=stale&includeRetired=true&page=2"
        );
        let refused = |arguments: Value| address(controls, Some(&arguments)).unwrap_err();
        assert!(refused(json!({"q": "x"})).0.contains("not an argument"));
        assert!(refused(json!({"freshness": "fresh"})).0.contains("one of"));
        assert!(refused(json!({"page": 0})).0.contains("whole number"));
        assert!(refused(json!({"query": "a\nb"})).0.contains("one line"));
        assert!(refused(json!({"query": "x".repeat(161)})).0.contains("160"));
        assert!(address(controls, Some(&json!(["x"]))).is_err());

        let risk = find("get_risk").unwrap();
        assert!(
            address(risk, Some(&json!({})))
                .unwrap_err()
                .0
                .contains("required")
        );
        assert_eq!(
            address(risk, Some(&json!({"id": "../members"}))).unwrap(),
            "/program/risks/%2E%2E%2Fmembers"
        );
        let readiness = find("get_framework_readiness").unwrap();
        assert_eq!(
            address(
                readiness,
                Some(&json!({"origin": "shipped", "framework": "soc2", "edition": "2017"}))
            )
            .unwrap(),
            "/framework-packs/shipped/soc2/2017/readiness"
        );
    }

    #[test]
    fn the_evidence_and_comment_tools_read_their_routes_and_name_only_their_own_arguments() {
        let evidence = find("list_control_evidence").unwrap();
        assert_eq!(
            address(evidence, Some(&json!({"id": "12", "after": "30"}))).unwrap(),
            "/controls/12/evidence-items?after=30"
        );
        assert_eq!(
            address(evidence, Some(&json!({"id": "../12"}))).unwrap(),
            "/controls/%2E%2E%2F12/evidence-items"
        );
        assert!(address(evidence, None).unwrap_err().0.contains("required"));
        assert!(
            address(evidence, Some(&json!({"id": "12", "page": 2})))
                .unwrap_err()
                .0
                .contains("not an argument")
        );

        let documents = find("list_evidence_documents").unwrap();
        assert_eq!(address(documents, None).unwrap(), "/documents");
        assert_eq!(
            address(
                documents,
                Some(
                    &json!({"query": " audit log ", "classification": "restricted", "before": "9"})
                )
            )
            .unwrap(),
            "/documents?search=audit%20log&classification=restricted&before=9"
        );
        assert!(
            address(documents, Some(&json!({"classification": "public"})))
                .unwrap_err()
                .0
                .contains("one of")
        );

        let comments = find("list_comments").unwrap();
        assert_eq!(
            address(
                comments,
                Some(&json!({"record_kind": "test", "record_id": "github.change-approval", "before": "9"}))
            )
            .unwrap(),
            "/comments?recordKind=test&recordId=github%2Echange-approval&before=9"
        );
        assert_eq!(
            describe(comments)["inputSchema"]["required"],
            json!(["record_kind", "record_id"])
        );
        for arguments in [json!({"record_kind": "risk"}), json!({"record_id": "1"})] {
            assert!(
                address(comments, Some(&arguments))
                    .unwrap_err()
                    .0
                    .contains("required"),
                "{arguments}"
            );
        }
        assert!(
            address(
                comments,
                Some(&json!({"record_kind": "member", "record_id": "1"}))
            )
            .unwrap_err()
            .0
            .contains("one of")
        );

        let coverage = find("get_connector_coverage").unwrap();
        assert_eq!(address(coverage, None).unwrap(), "/connector-coverage");
        assert!(
            address(coverage, Some(&json!({"provider": "github"})))
                .unwrap_err()
                .0
                .contains("not an argument")
        );
    }
}
