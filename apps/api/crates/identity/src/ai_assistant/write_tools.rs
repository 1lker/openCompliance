//! The MCP server's tools that change the workspace, offered only to a connection whose member
//! allowed changes, and only those the member's role may use. Each sends one of the workspace's own
//! write routes as the member the AI assistant token belongs to, through the same guard and role
//! checks as the browser. A tool names the route's path and the body fields an assistant may set;
//! the server adds the member's own workspace and member IDs and a request ID it draws, and nothing
//! else reaches the route.

use open_compliance_core::{
    access::Member,
    route_guard::{self, Admits},
};
use serde_json::{Map, Value, json};

use super::tools::{ArgumentError, encode};

/// What an argument holds.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Kind {
    /// One line of text, at most [`LINE_MAX`] characters.
    Line,
    /// A comment's text, line breaks included, at most [`COMMENT_MAX`] characters.
    Comment,
    /// One of these values.
    OneOf(&'static [&'static str]),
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
    WorkspaceId,
    /// `memberId`: the token's member.
    MemberId,
    /// `requestId`: drawn for each call, so each call adds its own record.
    RequestId,
}

impl Filled {
    const fn field(self) -> &'static str {
        match self {
            Self::WorkspaceId => "workspaceId",
            Self::MemberId => "memberId",
            Self::RequestId => "requestId",
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct WriteTool {
    pub name: &'static str,
    pub title: &'static str,
    pub description: &'static str,
    /// The route under `/api`, with `{name}` for each path argument. It is sent as POST.
    pub path: &'static str,
    pub arguments: &'static [Argument],
    pub filled: &'static [Filled],
    /// Calling it again with the same arguments changes nothing more.
    pub idempotent: bool,
    /// Who the route admits, as it is registered.
    pub admits: &'static Admits,
}

/// The longest one-line argument.
const LINE_MAX: usize = 160;
/// The longest comment: the comment route's own limit, `record_comments::BODY_MAX`.
const COMMENT_MAX: usize = 4000;

const THREAD: Argument = Argument {
    name: "comment_id",
    description: "The ID of the comment that opened the thread: the id add_comment answered, or one whose replyToId is null.",
    kind: Kind::Line,
    place: Place::Path,
    required: true,
};

/// Every tool that changes the workspace, in the order `tools/list` names them after the reads.
pub(crate) const TOOLS: &[WriteTool] = &[
    WriteTool {
        name: "add_comment",
        title: "Add a comment",
        description: "Adds a comment as the member on a control, policy, risk, evidence request, vendor or test, which opens a thread, or replies in an open thread. The member's role must let them take part in the record's discussion. It mentions no one. Recorded in Activity.",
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
                place: Place::Body("recordKind"),
                required: true,
            },
            Argument {
                name: "record_id",
                description: "The record's ID, from the tool that read it, such as get_risk; for a test, its rule identifier from list_tests.",
                kind: Kind::Line,
                place: Place::Body("recordId"),
                required: true,
            },
            Argument {
                name: "body",
                description: "The comment, up to 4,000 characters of plain text; line breaks are kept.",
                kind: Kind::Comment,
                place: Place::Body("body"),
                required: true,
            },
            Argument {
                name: "reply_to_id",
                description: "To reply in a thread: the ID of the comment that opened it, on the same record. Leave it out to open a thread.",
                kind: Kind::Line,
                place: Place::Body("replyToId"),
                required: false,
            },
        ],
        filled: &[Filled::WorkspaceId, Filled::MemberId, Filled::RequestId],
        idempotent: false,
        admits: &route_guard::COMMENTERS,
    },
    WriteTool {
        name: "resolve_comment_thread",
        title: "Resolve a comment thread",
        description: "Resolves a comment thread as the member. It stays readable, and takes no reply until it is reopened. Resolving a resolved thread changes nothing. Recorded in Activity.",
        path: "/comments/{comment_id}/resolve",
        arguments: &[THREAD],
        filled: &[Filled::WorkspaceId, Filled::MemberId],
        idempotent: true,
        admits: &route_guard::COMMENTERS,
    },
    WriteTool {
        name: "reopen_comment_thread",
        title: "Reopen a comment thread",
        description: "Reopens a resolved comment thread as the member, so it takes replies again. Reopening an open thread changes nothing. Recorded in Activity.",
        path: "/comments/{comment_id}/reopen",
        arguments: &[THREAD],
        filled: &[Filled::WorkspaceId, Filled::MemberId],
        idempotent: true,
        admits: &route_guard::COMMENTERS,
    },
];

pub(crate) fn find(name: &str) -> Option<&'static WriteTool> {
    TOOLS.iter().find(|tool| tool.name == name)
}

/// The tools `member`'s role may use, in [`TOOLS`] order.
pub(crate) fn usable_by(member: &Member) -> impl Iterator<Item = &'static WriteTool> {
    TOOLS.iter().filter(|tool| tool.admits.admits(member))
}

/// Whether `member`'s role may use at least one tool that changes the workspace: only then may a
/// connection of theirs be allowed changes.
pub(crate) fn may_change(member: &Member) -> bool {
    usable_by(member).next().is_some()
}

/// The tool as `tools/list` describes it.
pub(crate) fn describe(tool: &WriteTool) -> Value {
    let mut properties = Map::new();
    let mut required = Vec::new();
    for argument in tool.arguments {
        let mut schema = match argument.kind {
            Kind::Line => json!({"type": "string", "maxLength": LINE_MAX}),
            Kind::Comment => json!({"type": "string", "maxLength": COMMENT_MAX}),
            Kind::OneOf(values) => json!({"type": "string", "enum": values}),
        };
        schema["description"] = Value::from(argument.description);
        properties.insert(argument.name.to_owned(), schema);
        if argument.required {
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
            "readOnlyHint": false,
            "destructiveHint": false,
            "idempotentHint": tool.idempotent,
            "openWorldHint": false,
        },
    })
}

/// The value of one argument as the route reads it, or why it is refused.
fn value(argument: &Argument, given: &Value) -> Result<String, ArgumentError> {
    let refuse = |why: &str| Err(ArgumentError(format!("{}: {why}", argument.name)));
    match (argument.kind, given) {
        (Kind::Line, Value::String(text)) => {
            let text = text.trim();
            if text.is_empty() {
                refuse("must not be empty")
            } else if text.chars().count() > LINE_MAX || text.chars().any(char::is_control) {
                refuse(&format!(
                    "must be one line of at most {LINE_MAX} characters"
                ))
            } else {
                Ok(text.to_owned())
            }
        }
        (Kind::Comment, Value::String(text)) => {
            let text = text.trim();
            if text.is_empty() {
                refuse("must not be empty")
            } else if text.chars().count() > COMMENT_MAX
                || text
                    .chars()
                    .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
            {
                refuse(&format!("must be text of at most {COMMENT_MAX} characters"))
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
        (Kind::Line | Kind::Comment | Kind::OneOf(_), _) => refuse("must be a string"),
    }
}

/// Who a call is made as, for the body fields the server fills.
pub(crate) struct Caller<'a> {
    pub workspace_id: &'a str,
    pub member_id: &'a str,
    pub request_id: &'a str,
}

/// What a call sends: the path under `/api` and the JSON body.
#[derive(Debug, PartialEq)]
pub(crate) struct Sent {
    pub path: String,
    pub body: Value,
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
    let mut body = Map::new();
    for argument in tool.arguments {
        match given.get(argument.name).filter(|value| !value.is_null()) {
            Some(given) => {
                let value = value(argument, given)?;
                match argument.place {
                    Place::Path => {
                        path = path.replace(&format!("{{{}}}", argument.name), &encode(&value));
                    }
                    Place::Body(field) => {
                        body.insert(field.to_owned(), Value::String(value));
                    }
                }
            }
            None if argument.required => {
                return Err(ArgumentError(format!("{}: required", argument.name)));
            }
            None => {}
        }
    }
    for filled in tool.filled {
        let value = match filled {
            Filled::WorkspaceId => caller.workspace_id,
            Filled::MemberId => caller.member_id,
            Filled::RequestId => caller.request_id,
        };
        body.insert(filled.field().to_owned(), Value::from(value));
    }
    Ok(Sent {
        path,
        body: Value::Object(body),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const CALLER: Caller<'static> = Caller {
        workspace_id: "w",
        member_id: "m",
        request_id: "mcp-0123456789abcdef",
    };

    #[test]
    fn every_tool_is_named_once_places_each_path_argument_and_fills_no_argument_field() {
        let mut names = std::collections::BTreeSet::new();
        for tool in TOOLS {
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
            let described = describe(tool);
            assert_eq!(described["annotations"]["readOnlyHint"], false);
            assert_eq!(described["annotations"]["destructiveHint"], false);
        }
    }

    #[test]
    fn only_a_role_that_takes_part_in_discussions_may_allow_changes() {
        use open_compliance_core::{access::Role, capabilities::Preset};

        let member = |role| Member::new("w", "m", role, &[Preset::ComplianceManager]);
        for role in [Role::Operator, Role::Participant] {
            assert!(may_change(&member(role)), "{role:?}");
            assert_eq!(usable_by(&member(role)).count(), TOOLS.len());
        }
        for role in [Role::Reviewer, Role::Tester] {
            assert!(!may_change(&member(role)), "{role:?}");
        }
    }

    #[test]
    fn arguments_become_an_encoded_path_and_a_body_and_nothing_else_reaches_the_route() {
        let add = find("add_comment").unwrap();
        let sent = request(
            add,
            Some(&json!({"record_kind": "risk", "record_id": " 12 ", "body": "Two\nlines "})),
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
                "requestId": "mcp-0123456789abcdef",
            })
        );
        let refused = |arguments: Value| request(add, Some(&arguments), &CALLER).unwrap_err().0;
        let comment = json!({"record_kind": "risk", "record_id": "12", "body": "x"});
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
        assert!(refused(json!({"record_kind": "risk", "body": "x"})).contains("required"));
        assert!(
            refused(json!({"record_kind": "member", "record_id": "1", "body": "x"}))
                .contains("one of")
        );
        assert!(
            refused(json!({"record_kind": "risk", "record_id": "1", "body": " "}))
                .contains("empty")
        );
        let longest = "x".repeat(COMMENT_MAX);
        assert!(
            request(
                add,
                Some(&json!({"record_kind": "risk", "record_id": "1", "body": longest})),
                &CALLER
            )
            .is_ok()
        );
        assert!(
            refused(
                json!({"record_kind": "risk", "record_id": "1", "body": format!("{longest}x")})
            )
            .contains("4000")
        );
        assert!(
            refused(json!({"record_kind": "risk", "record_id": "1\n2", "body": "x"}))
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
