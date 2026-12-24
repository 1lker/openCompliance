//! Which tools `tools/list` shows, and how an assistant reaches the others. Clients take a limited
//! number of tools (some 40, some 128) and the workspace has far more, so the list holds the
//! everyday ones and three that open the rest: one finds a tool, one runs a tool that reads and one
//! runs a tool that changes the workspace. A tool run this way is the same call as a direct one:
//! same grant, same role checks, same Activity record under the tool's own name.

use open_compliance_core::access::Member;
use serde_json::{Value, json};

use super::{tools, write_tools};

/// The tools listed directly, when the connection may use them.
pub(super) const EVERYDAY: &[&str] = &[
    "my_work",
    "needs_attention",
    "list_controls",
    "get_control",
    "list_control_evidence",
    "list_tests",
    "get_test",
    "list_check_results",
    "get_check",
    "get_connector_coverage",
    "list_policies",
    "get_policy",
    "list_risks",
    "get_risk",
    "list_vendors",
    "get_vendor",
    "list_incidents",
    "get_incident",
    "list_evidence_documents",
    "list_evidence_requests",
    "get_evidence_request",
    "list_audits",
    "get_audit",
    "list_frameworks",
    "get_framework_readiness",
    "list_tasks",
    "get_task",
    "list_comments",
    "add_comment",
    "create_task",
    "update_task",
    "complete_task",
];

/// Finds tools by what they do.
pub(super) const FIND: &str = "find_tools";
/// Runs any tool that reads.
const READ: &str = "use_read_tool";
/// Runs any tool, one that changes the workspace included.
const CHANGE: &str = "use_change_tool";

/// The value of the address's `tools` parameter that lists every tool.
pub(super) const ALL: &str = "all";

/// Tools a search describes in full.
const FOUND_MAX: usize = 8;
/// The longest search, in characters.
const QUERY_MAX: usize = 160;

/// Every tool the connection may use, as `tools/list` describes it.
fn usable(changer: Option<&Member>, records: bool, extended: bool) -> Vec<Value> {
    let mut usable: Vec<Value> = tools::TOOLS
        .iter()
        .filter(|tool| tool.available(extended, changer))
        .map(tools::describe)
        .collect();
    if let Some(member) = changer {
        usable.extend(
            write_tools::usable_by(member, records, extended)
                .map(|tool| write_tools::describe(tool, extended)),
        );
    }
    usable
}

fn runner(name: &str, title: &str, description: &str, reads: bool) -> Value {
    json!({
        "name": name,
        "title": title,
        "description": description,
        "inputSchema": {
            "type": "object",
            "properties": {
                "tool": {"type": "string", "description": "The tool's name, from find_tools."},
                "arguments": {"type": "object", "description": "The tool's own arguments, as its inputSchema in find_tools describes them."},
            },
            "required": ["tool"],
            "additionalProperties": false,
        },
        "annotations": {
            "title": title,
            "readOnlyHint": reads,
            "destructiveHint": !reads,
            "idempotentHint": reads,
            "openWorldHint": !reads,
        },
    })
}

/// The tools a connection sees: the reads, and when its member allowed changes (`changer`), the
/// changes that member's role may make. Without `all`, the everyday ones and the way to the others.
pub(super) fn list(changer: Option<&Member>, records: bool, extended: bool, all: bool) -> Value {
    let mut listed = usable(changer, records, extended);
    if all {
        return json!({"tools": listed});
    }
    let changes = listed
        .iter()
        .any(|tool| tool["annotations"]["readOnlyHint"] == false);
    listed.retain(|tool| {
        tool["name"]
            .as_str()
            .is_some_and(|name| EVERYDAY.contains(&name))
    });
    listed.push(json!({
        "name": FIND,
        "title": "Find a tool",
        "description": "Finds the tools that are not listed here: assets, changes, trainings, people, privacy requests, vulnerabilities, internal audits, questionnaires, the Trust Center and more. Give words for the record and the action, such as \"update training\", to get matching tools with their arguments. Leave query out for the names of all tools this connection may use.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "maxLength": QUERY_MAX, "description": "Words for the record and the action."},
            },
            "required": [],
            "additionalProperties": false,
        },
        "annotations": {
            "title": "Find a tool",
            "readOnlyHint": true,
            "destructiveHint": false,
            "idempotentHint": true,
            "openWorldHint": false,
        },
    }));
    listed.push(runner(
        READ,
        "Use a tool that reads",
        "Runs a tool that find_tools names and that only reads.",
        true,
    ));
    if changes {
        listed.push(runner(
            CHANGE,
            "Use a tool that changes the workspace",
            "Runs a tool that find_tools names and that changes the workspace. Confirm the record and the change with the member first.",
            false,
        ));
    }
    json!({"tools": listed})
}

/// The shortest word a search uses: "a" and the "s" of "vendor's" stand in every tool.
const WORD_MIN: usize = 3;

/// A search word without its plural ending: "trainings" also finds `create_training`, and
/// "policies" finds `update_policy`.
fn stem(word: &str) -> &str {
    word.strip_suffix("ies")
        .filter(|stem| stem.chars().count() >= WORD_MIN)
        .or_else(|| word.strip_suffix('s'))
        .unwrap_or(word)
}

/// How well a tool holds a word: its name counts more than its title and description.
fn holds(tool: &Value, word: &str) -> usize {
    let within = |field: &str| {
        tool[field]
            .as_str()
            .is_some_and(|text| text.to_lowercase().contains(word))
    };
    if within("name") {
        3
    } else {
        usize::from(within("title") || within("description"))
    }
}

/// Every tool with its score for the search. A word few tools hold counts more than one many do,
/// so in "update nonconformities" the record outweighs the action.
fn scored(tools: Vec<Value>, words: &[String]) -> Vec<(usize, Value)> {
    let mut scores = vec![0; tools.len()];
    for word in words {
        let held: Vec<usize> = tools.iter().map(|tool| holds(tool, stem(word))).collect();
        let holders = held.iter().filter(|held| **held > 0).count().max(1);
        for (score, held) in scores.iter_mut().zip(held) {
            *score += held * tools.len() / holders;
        }
    }
    scores.into_iter().zip(tools).collect()
}

/// What `find_tools` answers, or why its arguments are refused.
pub(super) fn find(
    arguments: Option<&Value>,
    changer: Option<&Member>,
    records: bool,
    extended: bool,
) -> Result<Value, &'static str> {
    if arguments
        .and_then(Value::as_object)
        .is_some_and(|arguments| arguments.keys().any(|name| name != "query"))
    {
        return Err("find_tools takes only query");
    }
    let query = match arguments.and_then(|arguments| arguments.get("query")) {
        None | Some(Value::Null) => "",
        Some(Value::String(query)) if query.chars().count() <= QUERY_MAX => query,
        Some(_) => return Err("query: expected text of at most 160 characters"),
    };
    let words: Vec<String> = query
        .split(|letter: char| !letter.is_alphanumeric())
        .filter(|word| word.chars().count() >= WORD_MIN)
        .map(str::to_lowercase)
        .collect();
    let usable = usable(changer, records, extended);
    if words.is_empty() {
        let names = |reads: bool| -> Vec<Value> {
            usable
                .iter()
                .filter(|tool| tool["annotations"]["readOnlyHint"] == reads)
                .map(|tool| tool["name"].clone())
                .collect()
        };
        return Ok(json!({"readTools": names(true), "changeTools": names(false)}));
    }
    let mut found: Vec<(usize, Value)> = scored(usable, &words)
        .into_iter()
        .filter(|(score, _)| *score > 0)
        .collect();
    // A stable sort: equal matches stay in the registry's order.
    found.sort_by_key(|(score, _)| std::cmp::Reverse(*score));
    let more = found.len().saturating_sub(FOUND_MAX);
    let tools: Vec<Value> = found
        .into_iter()
        .take(FOUND_MAX)
        .map(|(_, tool)| {
            let reads = tool["annotations"]["readOnlyHint"] == true;
            json!({
                "name": tool["name"],
                "runWith": if reads { READ } else { CHANGE },
                "description": tool["description"],
                "inputSchema": tool["inputSchema"],
            })
        })
        .collect();
    Ok(json!({"tools": tools, "moreMatches": more}))
}

/// The tool a call runs.
pub(super) struct Called<'a> {
    pub name: &'a str,
    pub arguments: Option<&'a Value>,
    /// The call came through the tool that only reads.
    pub reads_only: bool,
    /// An argument given beside the tool's own ones, which would otherwise be lost without a word.
    pub misplaced: Option<&'a str>,
}

fn text<'a>(value: Option<&'a Value>, key: &str) -> Option<&'a str> {
    value?.get(key).and_then(Value::as_str)
}

/// The tool the `tools/call` parameters name, directly or through one that runs others.
pub(super) fn called(params: Option<&Value>) -> Called<'_> {
    let direct = text(params, "name").unwrap_or_default();
    let arguments = params.and_then(|params| params.get("arguments"));
    if direct == READ || direct == CHANGE {
        Called {
            name: text(arguments, "tool").unwrap_or_default(),
            arguments: arguments.and_then(|arguments| arguments.get("arguments")),
            reads_only: direct == READ,
            misplaced: arguments.and_then(Value::as_object).and_then(|given| {
                given
                    .keys()
                    .map(String::as_str)
                    .find(|name| !["tool", "arguments"].contains(name))
            }),
        }
    } else {
        Called {
            name: direct,
            arguments,
            reads_only: false,
            misplaced: None,
        }
    }
}
