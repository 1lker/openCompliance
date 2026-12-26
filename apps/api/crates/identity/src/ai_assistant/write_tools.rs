//! The MCP server's tools that change the workspace, offered only to a connection whose member
//! allowed changes, and only those the member's role may use. Each sends one of the workspace's own
//! write routes as the member the AI assistant token belongs to, through the same guard and role
//! checks as the browser. A tool names the route's path and the body fields an assistant may set;
//! the server adds the member's own workspace and member IDs and a request ID it draws, and nothing
//! else reaches the route.

use chrono::NaiveDate;
use open_compliance_core::{
    access::Member,
    limits::{TEXT_MAX, TITLE_MAX},
    route_guard::{self, Admits},
};
use serde_json::{Map, Value, json};

use super::tools::{ArgumentError, encode};

/// What an argument holds.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Kind {
    /// One line of text, at most this many characters.
    Line(usize),
    /// Text, line breaks included, at most this many characters.
    Text(usize),
    /// A calendar date, written YYYY-MM-DD.
    Date,
    /// One of these values.
    OneOf(&'static [&'static str]),
    Integer,
    Number,
    Flag,
    Array(&'static Kind),
    Object(&'static [Argument]),
    Alternatives(&'static [Kind]),
}

/// Where an argument goes in the route's request.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Place {
    /// The path parameter of this name.
    Path,
    /// The JSON body field of this name.
    Body(&'static str),
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Argument {
    pub name: &'static str,
    pub description: &'static str,
    pub kind: Kind,
    pub place: Place,
    pub required: bool,
}

/// A body field the server sets from the call itself, never from the assistant's arguments.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Filled {
    /// `workspaceId`: the token's workspace.
    Workspace,
    /// `memberId`: the token's member.
    Member,
    /// `requestId`: drawn for each call, so each call adds its own record.
    Request,
    /// Saving an answer never approves it.
    Unapproved,
}

impl Filled {
    pub(crate) const fn field(self) -> &'static str {
        match self {
            Self::Workspace => "workspaceId",
            Self::Member => "memberId",
            Self::Unapproved => "approved",
            Self::Request => "requestId",
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct WriteTool {
    pub name: &'static str,
    pub title: &'static str,
    pub description: &'static str,
    /// The route under `/api`, with `{name}` for each path argument.
    pub put: bool,
    /// Requires explicit consent beyond the original comment and task grant.
    pub record_change: bool,
    pub extended: bool,
    pub path: &'static str,
    pub arguments: &'static [Argument],
    pub filled: &'static [Filled],
    /// Calling it again with the same arguments changes nothing more.
    pub idempotent: bool,
    /// Who the route admits, as it is registered.
    pub admits: &'static Admits,
}

/// The longest identifier an argument names.
const LINE_MAX: usize = 160;
/// The longest comment: the comment route's own limit, `record_comments::BODY_MAX`.
const COMMENT_MAX: usize = 4000;

const THREAD: Argument = Argument {
    name: "comment_id",
    description: "The ID of the comment that opened the thread: the id add_comment answered, or a thread's comment id from list_comments.",
    kind: Kind::Line(LINE_MAX),
    place: Place::Path,
    required: true,
};

mod records;

/// The complete set available before separate record consent. Keep this set closed.
const ORIGINAL: &[WriteTool] = &[
    WriteTool {
        name: "add_comment",
        title: "Add a comment",
        description: "Adds a comment as the member on a control, policy, risk, evidence request or vendor, which opens a thread, or replies in an open thread. The member's role must let them take part in the record's discussion. It mentions no one. Recorded in Activity.",
        record_change: false,
        extended: false,
        put: false,
        path: "/comments",
        arguments: &[
            Argument {
                name: "record_kind",
                description: "The kind of the record.",
                kind: Kind::OneOf(&["control", "policy", "risk", "evidence_request", "vendor"]),
                place: Place::Body("recordKind"),
                required: true,
            },
            Argument {
                name: "record_id",
                description: "The record's ID, from the tool that read it, such as get_risk.",
                kind: Kind::Line(LINE_MAX),
                place: Place::Body("recordId"),
                required: true,
            },
            Argument {
                name: "body",
                description: "The comment, up to 4,000 characters of plain text; line breaks are kept.",
                kind: Kind::Text(COMMENT_MAX),
                place: Place::Body("body"),
                required: true,
            },
            Argument {
                name: "reply_to_id",
                description: "To reply in a thread: the ID of the comment that opened it, on the same record. Leave it out to open a thread.",
                kind: Kind::Line(LINE_MAX),
                place: Place::Body("replyToId"),
                required: false,
            },
        ],
        filled: &[Filled::Workspace, Filled::Member, Filled::Request],
        idempotent: false,
        admits: &route_guard::COMMENTERS,
    },
    WriteTool {
        name: "resolve_comment_thread",
        title: "Resolve a comment thread",
        description: "Resolves a comment thread as the member. It stays readable, and takes no reply until it is reopened. Resolving a resolved thread changes nothing. Recorded in Activity.",
        record_change: false,
        extended: false,
        put: false,
        path: "/comments/{comment_id}/resolve",
        arguments: &[THREAD],
        filled: &[Filled::Workspace, Filled::Member],
        idempotent: true,
        admits: &route_guard::COMMENTERS,
    },
    WriteTool {
        name: "reopen_comment_thread",
        title: "Reopen a comment thread",
        description: "Reopens a resolved comment thread as the member, so it takes replies again. Reopening an open thread changes nothing. Recorded in Activity.",
        record_change: false,
        extended: false,
        put: false,
        path: "/comments/{comment_id}/reopen",
        arguments: &[THREAD],
        filled: &[Filled::Workspace, Filled::Member],
        idempotent: true,
        admits: &route_guard::COMMENTERS,
    },
    WriteTool {
        name: "create_task",
        title: "Create a task",
        description: "Creates a task as the member: work outside any check, finding or review, for one owner, with a due date and an optional repeat. The owner finds it in My work and completes it there. Recorded in Activity.",
        record_change: false,
        extended: false,
        put: false,
        path: "/work-items/ad-hoc",
        arguments: &[
            Argument {
                name: "title",
                description: "What is to be done, in one line.",
                kind: Kind::Line(TITLE_MAX),
                place: Place::Body("title"),
                required: true,
            },
            Argument {
                name: "details",
                description: "More about the task, in plain text; line breaks are kept.",
                kind: Kind::Text(TEXT_MAX),
                place: Place::Body("details"),
                required: false,
            },
            Argument {
                name: "owner_member_id",
                description: "The member ID of who owns and completes it: the member's own memberId from an answer's access, or the id of a person an earlier answer names, such as a control's owner. They must be able to hold assigned work.",
                kind: Kind::Line(LINE_MAX),
                place: Place::Body("ownerMemberId"),
                required: true,
            },
            Argument {
                name: "due_on",
                description: "The due date, today or later.",
                kind: Kind::Date,
                place: Place::Body("dueOn"),
                required: true,
            },
            Argument {
                name: "repeat",
                description: "How often the task comes back once it is completed; none for a task done once.",
                kind: Kind::OneOf(&["none", "weekly", "monthly", "quarterly", "yearly"]),
                place: Place::Body("repeat"),
                required: true,
            },
        ],
        filled: &[Filled::Workspace, Filled::Member, Filled::Request],
        idempotent: false,
        admits: &route_guard::MANAGE_PROGRAM,
    },
];

pub(crate) fn all() -> impl Iterator<Item = &'static WriteTool> {
    ORIGINAL
        .iter()
        .chain(records::TOOLS)
        .chain(records::EXTENDED)
}

pub(crate) fn find(name: &str) -> Option<&'static WriteTool> {
    all().find(|tool| tool.name == name)
}

impl WriteTool {
    // Require a stable operation identity for creates, submissions and sends.
    // A route without a request ID uses a receipt inside its own transaction.
    fn requires_key(&self) -> bool {
        self.name.starts_with("create_")
            || self.name.starts_with("publish_")
            || self.name.starts_with("record_")
            || self.name.starts_with("submit_")
            || self.name.starts_with("respond_")
            || matches!(
                self.name,
                "add_comment"
                    | "add_evidence_item"
                    | "append_incident_timeline_entry"
                    | "propose_exception"
                    | "place_legal_hold"
                    | "assign_remediation"
                    | "assign_audit_request"
                    | "update_trust_center_document"
                    | "update_training"
                    | "set_framework_activation"
            )
    }

    fn accepts_key(&self) -> bool {
        self.requires_key() || self.filled.contains(&Filled::Request)
    }

    pub(super) fn direct_only(&self) -> bool {
        *self.admits == route_guard::ADMINISTER || self.name == "update_trust_center_document"
    }

    pub(super) fn permits(&self, member: &Member) -> bool {
        may_change(member)
            && self.admits.admits(member)
            && (!self.direct_only() || member.embedded_origin.is_none())
    }
}

/// The tools `member`'s role may use, in registry order.
pub(crate) fn usable_by(
    member: &Member,
    records: bool,
    extended: bool,
) -> impl Iterator<Item = &'static WriteTool> {
    all().filter(move |tool| {
        (!tool.record_change || records) && (!tool.extended || extended) && tool.permits(member)
    })
}

/// Whether `member`'s role may use at least one tool that changes the workspace: only then may a
/// connection of theirs be allowed changes.
pub(crate) fn may_change(member: &Member) -> bool {
    route_guard::COMMENTERS.admits(member)
}

impl Kind {
    /// The fields of the objects it can hold, one list for each shape.
    fn fields(self) -> Vec<&'static [Argument]> {
        match self {
            Self::Object(fields) => vec![fields],
            Self::Array(item) => item.fields(),
            Self::Alternatives(options) => options.iter().flat_map(|kind| kind.fields()).collect(),
            _ => Vec::new(),
        }
    }

    fn schema(self) -> Value {
        match self {
            Self::Line(max) => json!({"type": "string", "minLength": 1, "maxLength": max}),
            Self::Text(max) => json!({"type": "string", "maxLength": max}),
            Self::Date => json!({"type": "string", "format": "date"}),
            Self::OneOf(values) => json!({"type": "string", "enum": values}),
            Self::Number => json!({"type":"number"}),
            Self::Integer => json!({"type":"integer"}),
            Self::Flag => json!({"type":"boolean"}),
            Self::Array(item) => json!({"type":"array", "items":item.schema()}),
            Self::Object(fields) => object_schema(fields),
            Self::Alternatives(options) => {
                json!({"oneOf":options.iter().map(|kind|kind.schema()).collect::<Vec<_>>()})
            }
        }
    }
}

fn object_schema(arguments: &[Argument]) -> Value {
    let mut properties = Map::new();
    let mut required = Vec::new();
    for argument in arguments {
        let mut schema = argument.kind.schema();
        let description = match argument.name {
            "expected_revision" => "Current revision from the record. Read again on conflict.",
            "expected_updated_at" => {
                "The record's updatedAt exactly as read. Read again on conflict."
            }
            "expected_changed_at" => {
                "The record's changedAt exactly as read. Read again on conflict."
            }
            "expected_version" => "Current version from get_task.",
            "period_until" => "First excluded date of the operating period.",
            "detected_at" | "reported_at" | "resolved_at" | "aware_at" => {
                "RFC 3339 timestamp including the offset."
            }
            "confirmation" => "Confirmation of how the vendor returned or deleted the data.",
            _ => argument.description,
        };
        if !description.is_empty() {
            schema["description"] = Value::from(description);
        }
        properties.insert(argument.name.to_owned(), schema);
        if argument.required {
            required.push(argument.name);
        }
    }
    json!({"type":"object","properties":properties,"required":required,"additionalProperties":false})
}

/// The tool as tools/list describes it.
pub(crate) fn describe(tool: &WriteTool, extended: bool) -> Value {
    let mut schema = object_schema(tool.arguments);
    if !extended {
        schema["properties"]
            .as_object_mut()
            .expect("object schema")
            .remove("contacts");
    }
    if tool.requires_key() {
        schema["required"]
            .as_array_mut()
            .expect("object schema")
            .push(json!("idempotency_key"));
    }
    if tool.accepts_key() {
        schema["properties"]["idempotency_key"] = json!({
            "type": "string", "minLength": 1, "maxLength": LINE_MAX,
            "description": "Repeat the same key for retries of this change only."
        });
    }
    // Webhook destinations and notification settings vary per workspace.
    // Never promise that a write is confined to the caller's local session.
    json!({
        "name": tool.name,
        "title": tool.title,
        "description": super::tools::description(tool.path, tool.description),
        "inputSchema": schema,
        "annotations": {
            "title": tool.title,
            "readOnlyHint": false,
            "destructiveHint": tool.record_change,
            "idempotentHint": tool.idempotent,
            "openWorldHint": true,
        },
    })
}

/// The value of one argument as the route reads it, or why it is refused.
fn value(name: &str, kind: Kind, given: &Value) -> Result<Value, ArgumentError> {
    let refuse = |why: &str| Err(ArgumentError(format!("{name}: {why}")));
    match (kind, given) {
        (Kind::Number, Value::Number(_)) => Ok(given.clone()),
        (Kind::Number, _) => refuse("expected a number"),
        (Kind::Integer, _) if given.as_i64().and_then(|n| i32::try_from(n).ok()).is_some() => {
            Ok(given.clone())
        }
        (Kind::Integer, _) => refuse("expected a 32-bit integer"),
        (Kind::Flag, Value::Bool(_)) => Ok(given.clone()),
        (Kind::Flag, _) => refuse("expected true or false"),
        (Kind::Array(item), Value::Array(items)) => items
            .iter()
            .map(|v| value(name, *item, v))
            .collect::<Result<Vec<_>, _>>()
            .map(Value::Array),
        (Kind::Array(_), _) => refuse("expected an array"),
        (Kind::Object(fields), Value::Object(input)) => {
            let mut body = Map::new();
            for (key, item) in input {
                let Some(field) = fields.iter().find(|f| f.name == key) else {
                    return refuse(&format!("unknown field {key}"));
                };
                let Place::Body(target) = field.place else {
                    return refuse("unexpected path field");
                };
                body.insert(target.to_owned(), value(key, field.kind, item)?);
            }
            if let Some(field) = fields
                .iter()
                .find(|f| f.required && !input.contains_key(f.name))
            {
                return refuse(&format!("missing {}", field.name));
            }
            Ok(Value::Object(body))
        }
        (Kind::Object(_), _) => refuse("expected an object"),
        (Kind::Alternatives(options), _) => options
            .iter()
            .find_map(|option| value(name, *option, given).ok())
            .ok_or_else(|| {
                ArgumentError(format!("{name}: fields do not match any supported variant"))
            }),
        (Kind::Line(max), Value::String(text)) => {
            let text = text.trim();
            if text.is_empty() {
                refuse("must not be empty")
            } else if text.chars().count() > max || text.chars().any(char::is_control) {
                refuse(&format!("must be one line of at most {max} characters"))
            } else {
                Ok(Value::from(text))
            }
        }
        (Kind::Text(max), Value::String(text)) => {
            let text = text.trim();
            if text.is_empty() {
                refuse("must not be empty")
            } else if text.chars().count() > max
                || text
                    .chars()
                    .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
            {
                refuse(&format!("must be text of at most {max} characters"))
            } else {
                Ok(Value::from(text))
            }
        }
        (Kind::Date, Value::String(text)) => {
            let text = text.trim();
            let written = text.len() == 10
                && text.bytes().enumerate().all(|(index, byte)| match index {
                    4 | 7 => byte == b'-',
                    _ => byte.is_ascii_digit(),
                });
            if written && NaiveDate::parse_from_str(text, "%Y-%m-%d").is_ok() {
                Ok(Value::from(text))
            } else {
                refuse("must be a date written YYYY-MM-DD")
            }
        }
        (Kind::OneOf(values), Value::String(text)) => {
            if values.contains(&text.as_str()) {
                Ok(Value::from(text.as_str()))
            } else {
                refuse(&format!("must be one of {}", values.join(", ")))
            }
        }
        (Kind::Line(_) | Kind::Text(_) | Kind::Date | Kind::OneOf(_), _) => {
            refuse("must be a string")
        }
    }
}

/// Who a call is made as, for the body fields the server fills.
pub(crate) struct Caller<'a> {
    pub workspace_id: &'a str,
    pub member_id: &'a str,
    pub request_id: &'a str,
    pub token_id: i64,
    pub extended: bool,
}

/// What a call sends: the path under `/api` and the JSON body.
#[derive(Debug, PartialEq)]
pub(crate) struct Sent {
    pub path: String,
    pub body: Value,
    pub receipt_key: Option<String>,
}

/// The path of a refused body field, such as `ownerMemberId` or `contacts[1].email`, in the names of
/// the tool's own arguments. A part that no argument fills keeps the route's name.
pub(crate) fn own_name(arguments: &[Argument], path: &str) -> String {
    let mut within = vec![arguments];
    let mut own = Vec::new();
    for part in path.split('.') {
        let (field, index) = part.split_at(part.find('[').unwrap_or(part.len()));
        let argument = within
            .iter()
            .flat_map(|arguments| arguments.iter())
            .find(|argument| matches!(argument.place, Place::Body(name) if name == field));
        own.push(format!("{}{index}", argument.map_or(field, |a| a.name)));
        within = argument.map_or_else(Vec::new, |argument| argument.kind.fields());
    }
    own.join(".")
}

/// The request the call sends, from its arguments and its caller. An unknown argument, a missing
/// required one or a value of the wrong kind is refused; the body holds the arguments the tool
/// names and the fields the server fills, and nothing else.
pub(crate) fn request(
    tool: &WriteTool,
    arguments: Option<&Value>,
    caller: &Caller<'_>,
) -> Result<Sent, ArgumentError> {
    let empty = Map::new();
    let given = match arguments {
        None | Some(Value::Null) => &empty,
        Some(Value::Object(given)) => given,
        Some(_) => return Err(ArgumentError("arguments must be an object".to_owned())),
    };
    // Scope retries to the authenticated connection and tool. The workspace API
    // still owns payload comparisons, replay semantics and transactions.
    let retry = tool.accepts_key();
    let key = if retry {
        given
            .get("idempotency_key")
            .map(|key| value("idempotency_key", Kind::Line(LINE_MAX), key))
            .transpose()?
    } else {
        None
    };
    if let Some(unknown) = given
        .keys()
        .filter(|name| !(retry && *name == "idempotency_key"))
        .find(|name| {
            (!caller.extended && *name == "contacts")
                || !tool.arguments.iter().any(|argument| argument.name == *name)
        })
    {
        return Err(ArgumentError(format!(
            "{unknown}: not an argument of {}",
            tool.name
        )));
    }
    let mut path = tool.path.to_owned();
    let mut body = Map::new();
    for argument in tool.arguments {
        match given.get(argument.name).filter(|value| !value.is_null()) {
            Some(given) => {
                let value = value(argument.name, argument.kind, given)?;
                match argument.place {
                    Place::Path => {
                        path =
                            path.replace(
                                &format!("{{{}}}", argument.name),
                                &encode(value.as_str().ok_or_else(|| {
                                    ArgumentError("expected a path string".into())
                                })?),
                            );
                    }
                    Place::Body(field) => {
                        body.insert(field.to_owned(), value);
                    }
                }
            }
            None if argument.required => {
                return Err(ArgumentError(format!("{}: required", argument.name)));
            }
            None => {}
        }
    }
    if key.is_none() && tool.requires_key() {
        return Err(ArgumentError("idempotency_key: required".into()));
    }
    let request_id = key.map(|key| {
        let material = format!("{}:{}:{key}", caller.token_id, tool.name);
        let hash = open_compliance_core::canonical_json::sha256_hex(material.as_bytes());
        format!("mcp-{}", &hash[..48])
    });
    for filled in tool.filled {
        let value = match filled {
            Filled::Workspace => caller.workspace_id,
            Filled::Member => caller.member_id,
            Filled::Unapproved => {
                body.insert(filled.field().to_owned(), Value::Bool(false));
                continue;
            }
            Filled::Request => request_id.as_deref().unwrap_or(caller.request_id),
        };
        body.insert(filled.field().to_owned(), Value::from(value));
    }
    Ok(Sent {
        path,
        body: Value::Object(body),
        receipt_key: request_id.filter(|_| !tool.filled.contains(&Filled::Request)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const CALLER: Caller<'static> = Caller {
        workspace_id: "w",
        member_id: "m",
        request_id: "mcp-0123456789abcdef",
        token_id: 1,
        extended: true,
    };

    #[test]
    fn every_tool_is_named_once_places_each_path_argument_and_fills_no_argument_field() {
        let mut names = std::collections::BTreeSet::new();
        for tool in all() {
            assert!(names.insert(tool.name), "{} is listed twice", tool.name);
            assert!(
                super::super::tools::find(tool.name).is_none(),
                "{} is also a read tool",
                tool.name
            );
            assert!(
                tool.name.len() <= 64
                    && tool
                        .name
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b == b'_')
            );
            let mut placed = 0;
            for argument in tool.arguments {
                match argument.place {
                    Place::Path => {
                        assert!(argument.required, "{}: {}", tool.name, argument.name);
                        assert!(tool.path.contains(&format!("{{{}}}", argument.name)));
                        placed += 1;
                    }
                    Place::Body(field) => assert!(
                        tool.filled.iter().all(|filled| filled.field() != field),
                        "{}: {field} is filled by the server",
                        tool.name
                    ),
                }
            }
            assert_eq!(tool.path.matches('{').count(), placed, "{}", tool.name);
            let described = describe(tool, true);
            if tool.name.starts_with("create_")
                || tool.name.starts_with("publish_")
                || tool.name == "update_trust_center_document"
            {
                assert!(
                    described["inputSchema"]["required"]
                        .as_array()
                        .unwrap()
                        .contains(&json!("idempotency_key")),
                    "{}",
                    tool.name
                );
            }
            if tool.name == "create_questionnaire" {
                assert_eq!(
                    described["inputSchema"]["properties"]["file"]["maxLength"],
                    61440
                );
            }
            assert_eq!(described["annotations"]["openWorldHint"], true);
            assert_eq!(described["annotations"]["readOnlyHint"], false);
            assert_eq!(
                described["annotations"]["destructiveHint"],
                tool.record_change
            );
        }
    }

    #[test]
    fn only_a_role_that_takes_part_in_discussions_may_allow_changes() {
        use open_compliance_core::{access::Role, capabilities::Preset};

        let member = |role, presets: &[Preset]| Member::new("w", "m", role, presets);
        let manager = member(Role::Operator, &[Preset::ComplianceManager]);
        assert!(may_change(&manager));
        assert_eq!(usable_by(&manager, false, false).count(), ORIGINAL.len());
        // A member who takes part in discussions but does not manage the program comments, and
        // creates no task.
        for commenter in [
            member(Role::Operator, &[Preset::ControlOwner]),
            member(Role::Participant, &[]),
        ] {
            assert!(may_change(&commenter), "{:?}", commenter.role);
            let usable: Vec<&str> = usable_by(&commenter, false, false)
                .map(|tool| tool.name)
                .collect();
            assert!(usable.contains(&"add_comment"), "{usable:?}");
            assert!(!usable.contains(&"create_task"), "{usable:?}");
        }
        for role in [Role::Reviewer, Role::Tester] {
            assert!(!may_change(&member(role, &[])), "{role:?}");
        }
    }

    #[test]
    fn a_task_is_sent_with_the_fields_a_person_fills_in_and_the_server_fills_the_rest() {
        let create = find("create_task").unwrap();
        let task = json!({
            "idempotency_key": "task-retry",
            "title": " Rotate the deploy keys ",
            "details": "Two\nlines",
            "owner_member_id": "owner",
            "due_on": "2027-01-31",
            "repeat": "monthly",
        });
        let sent = request(create, Some(&task), &CALLER).unwrap();
        assert_eq!(sent.path, "/work-items/ad-hoc");
        assert!(sent.body["requestId"].as_str().unwrap().starts_with("mcp-"));
        assert_eq!(sent, request(create, Some(&task), &CALLER).unwrap());
        assert_eq!(
            sent.body,
            json!({
                "title": "Rotate the deploy keys",
                "details": "Two\nlines",
                "ownerMemberId": "owner",
                "dueOn": "2027-01-31",
                "repeat": "monthly",
                "workspaceId": "w",
                "memberId": "m",
                "requestId": sent.body["requestId"],
            })
        );
        let mut without_details = task.clone();
        without_details.as_object_mut().unwrap().remove("details");
        let sent = request(create, Some(&without_details), &CALLER).unwrap();
        assert!(sent.body.get("details").is_none());

        let refused = |field: &str, given: Value| {
            let mut changed = task.clone();
            changed[field] = given;
            request(create, Some(&changed), &CALLER).unwrap_err().0
        };
        for field in ["expectedVersion", "createdBy", "memberId", "ownerMemberId"] {
            assert!(
                refused(field, json!("other")).contains("not an argument"),
                "{field}"
            );
        }
        for date in [
            "2027-02-30",
            "2027-1-31",
            "31/01/2027",
            "+202-01-31",
            "tomorrow",
        ] {
            assert!(
                refused("due_on", json!(date)).contains("YYYY-MM-DD"),
                "{date}"
            );
        }
        assert!(refused("repeat", json!("daily")).contains("one of"));
        assert!(refused("title", json!("a\nb")).contains("one line"));
        assert!(
            refused("title", json!("x".repeat(TITLE_MAX + 1))).contains(&TITLE_MAX.to_string())
        );
        assert!(
            refused("details", json!("x".repeat(TEXT_MAX + 1))).contains(&TEXT_MAX.to_string())
        );
        for field in [
            "title",
            "owner_member_id",
            "due_on",
            "repeat",
            "idempotency_key",
        ] {
            let mut missing = task.clone();
            missing.as_object_mut().unwrap().remove(field);
            assert!(
                request(create, Some(&missing), &CALLER)
                    .unwrap_err()
                    .0
                    .contains("required"),
                "{field}"
            );
        }
        let described = describe(create, false);
        assert_eq!(
            described["inputSchema"]["required"],
            json!([
                "title",
                "owner_member_id",
                "due_on",
                "repeat",
                "idempotency_key"
            ])
        );
        assert_eq!(
            described["inputSchema"]["properties"]["due_on"]["format"],
            "date"
        );
    }

    #[test]
    fn arguments_become_an_encoded_path_and_a_body_and_nothing_else_reaches_the_route() {
        for name in ["create_training", "update_training"] {
            let mut args = json!({
                "idempotency_key": "lesson", "title": "Reporting", "due_days": 30,
                "audience": {"everyone": true}, "material_kind": "text",
                "description": "Report promptly.\nInclude the time."
            });
            if name == "update_training" {
                args["training_id"] = json!("12");
                args["expected_updated_at"] = json!("2027-01-15T10:00:00Z");
            }
            let sent = request(find(name).unwrap(), Some(&args), &CALLER).unwrap();
            assert_eq!(sent.body["materialKind"], "text");
            assert_eq!(sent.body["description"], args["description"]);
        }

        // Empty text says that the read tool showed nobody; it is refused where someone must be named.
        let manager = |expected: &str, manager: &str| {
            let args =
                json!({"person_id": "7", "expected_manager_id": expected, "manager_id": manager});
            request(find("set_person_manager").unwrap(), Some(&args), &CALLER)
        };
        assert_eq!(manager("", "8").unwrap().body["expectedManagerId"], "");
        assert_eq!(manager("9", "8").unwrap().body["expectedManagerId"], "9");
        assert!(manager("", "").is_err());

        let add = find("add_comment").unwrap();
        let sent = request(
            add,
            Some(&json!({"idempotency_key":"comment", "record_kind": "risk", "record_id": " 12 ", "body": "Two\nlines "})),
            &CALLER,
        )
        .unwrap();
        assert_eq!(sent.path, "/comments");
        assert_eq!(
            sent.body,
            json!({
                "recordKind": "risk",
                "recordId": "12",
                "body": "Two\nlines",
                "workspaceId": "w",
                "memberId": "m",
                "requestId": sent.body["requestId"],
            })
        );
        let refused = |arguments: Value| request(add, Some(&arguments), &CALLER).unwrap_err().0;
        let comment = json!({"idempotency_key":"comment", "record_kind": "risk", "record_id": "12", "body": "x"});
        for field in [
            "workspaceId",
            "memberId",
            "requestId",
            "mentionMemberIds",
            "recordKind",
        ] {
            let mut smuggled = comment.clone();
            smuggled[field] = json!("other");
            assert!(refused(smuggled).contains("not an argument"), "{field}");
        }
        assert!(
            refused(json!({"idempotency_key":"comment", "record_kind": "risk", "body": "x"}))
                .contains("required")
        );
        assert!(
            refused(json!({"record_kind": "member", "record_id": "1", "body": "x"}))
                .contains("one of")
        );
        assert!(
            refused(json!({"idempotency_key":"comment", "record_kind": "risk", "record_id": "1", "body": " "}))
                .contains("empty")
        );
        let longest = "x".repeat(COMMENT_MAX);
        assert!(
            request(
                add,
                Some(&json!({"idempotency_key":"comment", "record_kind": "risk", "record_id": "1", "body": longest})),
                &CALLER
            )
            .is_ok()
        );
        assert!(
            refused(
                json!({"idempotency_key":"comment", "record_kind": "risk", "record_id": "1", "body": format!("{longest}x")})
            )
            .contains("4000")
        );
        assert!(
            refused(json!({"idempotency_key":"comment", "record_kind": "risk", "record_id": "1\n2", "body": "x"}))
                .contains("one line")
        );
        assert!(request(add, Some(&json!(["x"])), &CALLER).is_err());

        let resolve = find("resolve_comment_thread").unwrap();
        let sent = request(resolve, Some(&json!({"comment_id": "../members"})), &CALLER).unwrap();
        assert_eq!(sent.path, "/comments/%2E%2E%2Fmembers/resolve");
        assert_eq!(sent.body, json!({"workspaceId": "w", "memberId": "m"}));
        assert!(
            request(resolve, None, &CALLER)
                .unwrap_err()
                .0
                .contains("required")
        );
    }
}
