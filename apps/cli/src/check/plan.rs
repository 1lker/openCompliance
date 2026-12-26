//! Reads the JSON of a Terraform or OpenTofu plan (`terraform show -json`): the resources that
//! will exist after it, and what the plan says about each of their settings.
//! https://developer.hashicorp.com/terraform/internals/json-format

use std::collections::HashSet;

use serde_json::Value;

use super::{
    links::passes_nothing,
    source::{Sources, Written},
};

/// The major version of the plan format this reader knows. A minor version only adds fields.
const FORMAT_MAJOR: &str = "1.";

/// The action of a resource that leaves the code and goes on running.
const FORGET: &str = "forget";

/// Resources that destroying them does nothing to: the provider only stops managing them.
/// https://github.com/hashicorp/terraform-provider-aws/blob/main/internal/service/ec2/vpc_default_security_group.go
/// https://github.com/hashicorp/terraform-provider-aws/blob/main/internal/service/s3/bucket_acl.go
const NOT_DESTROYED: [&str; 2] = ["aws_default_security_group", "aws_s3_bucket_acl"];

/// The blocks inside a resource that the tests read. The plan's configuration leaves out one that
/// is written as `dynamic`, so an unknown one that it does not mention may still be in the code.
/// The rules of a security group are not among them: the plan writes those out one by one.
const BLOCKS: [&str; 11] = [
    "block_device_mappings",
    "launch_template",
    "access_control_policy",
    "default_cache_behavior",
    "ebs_block_device",
    "grant",
    "inline_policy",
    "metadata_options",
    "ordered_cache_behavior",
    "root_block_device",
    "statement",
];

/// A step into a module, or a part of a reference: a name and the key in brackets behind it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Step {
    pub name: String,
    /// The key as the plan writes it, quotes included: `0` or `"eu"`.
    pub key: Option<String>,
}

/// What the plan says about one setting.
#[derive(Clone, Copy, Debug)]
pub enum Setting<'a> {
    Known(&'a Value),
    /// The code sets it, and its value exists only once the plan is applied.
    AtApply,
    /// The plan marks the value as sensitive, so it is never read.
    Sensitive,
    /// The code does not set it: the provider or the cloud decides.
    Unset,
}

impl Setting<'_> {
    pub fn is_unset(&self) -> bool {
        matches!(self, Self::Unset)
    }

    /// Not set, or set to nothing: the plan writes a block that is not there as an empty list.
    pub fn is_empty(&self) -> bool {
        match self {
            Self::Unset => true,
            Self::Known(Value::Array(list)) => list.is_empty(),
            Self::Known(Value::String(text)) => text.is_empty(),
            _ => false,
        }
    }
}

/// Which state of a resource a reader looks at.
#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    /// What the plan makes of it.
    After,
    /// What it was, for one that leaves the code and goes on running as it is.
    LeftRunning,
}

/// A resource, or a data source, as it is after the plan.
#[derive(Clone)]
pub struct Resource<'a> {
    pub address: &'a str,
    pub module: Vec<Step>,
    pub data: bool,
    pub kind: &'a str,
    pub name: &'a str,
    /// Its own `count` or `for_each` key, written as in a [`Step`].
    pub key: Option<String>,
    /// Whether the plan creates or changes it.
    pub changes: bool,
    /// Whether it is new, or replaced by a new one.
    pub created: bool,
    /// Whether the code lets go of it and it goes on running as it was. When it is replaced, the
    /// new one has the same address.
    pub left_running: bool,
    before: &'a Value,
    before_sensitive: &'a Value,
    values: &'a Value,
    unknown: &'a Value,
    sensitive: &'a Value,
    /// Its part of the plan's configuration, when the plan holds one.
    pub code: Option<&'a Value>,
    sources: &'a Sources,
}

/// A managed resource as it is before the plan, also one that this plan destroys. One the code
/// only lets go of is left out: what it gave another resource stays.
pub struct Earlier<'a> {
    pub address: &'a str,
    pub kind: &'a str,
    pub before: &'a Value,
    /// Whether this plan destroys it, also to make another one in its place.
    pub destroyed: bool,
    /// Whether the other one is made after it is gone. A destroy that comes later may take away
    /// what the new one set.
    pub made_again: bool,
    /// The provider block it is written for, when it is still in the code.
    pub provider: Option<&'a str>,
}

pub struct Plan<'a> {
    pub root: &'a Value,
    /// The provider blocks of the code, by their key.
    providers: &'a Value,
    pub resources: Vec<Resource<'a>>,
    pub earlier: Vec<Earlier<'a>>,
    pub sources: &'a Sources,
    /// Whether the plan says that it covers everything. Older versions do not say it.
    pub states_complete: bool,
    /// Whether the code beside the plan is other code than the plan was made from.
    pub other_code: bool,
}

/// Splits `a.b["x.y"].c[0]` into its steps. None when it is not written that way.
pub fn steps(text: &str) -> Option<Vec<Step>> {
    let mut found = Vec::new();
    let mut rest = text;
    loop {
        let end = rest.find(['.', '[']).unwrap_or(rest.len());
        let name = rest[..end].to_owned();
        let plain = |char: char| char.is_alphanumeric() || matches!(char, '_' | '-');
        if name.is_empty() || !name.chars().all(plain) {
            return None;
        }
        rest = &rest[end..];
        let mut key = None;
        if let Some(inside) = rest.strip_prefix('[') {
            let end = closing(inside)?;
            key = Some(inside[..end].to_owned());
            rest = &inside[end + 1..];
        }
        found.push(Step { name, key });
        if rest.is_empty() {
            return Some(found);
        }
        rest = rest.strip_prefix('.')?;
    }
}

/// Where the bracket that `inside` follows closes, past any quoted text.
fn closing(inside: &str) -> Option<usize> {
    let mut quoted = false;
    let mut escaped = false;
    for (at, char) in inside.char_indices() {
        match char {
            _ if escaped => escaped = false,
            '\\' if quoted => escaped = true,
            '"' => quoted = !quoted,
            ']' if !quoted => return Some(at),
            _ => {}
        }
    }
    None
}

/// The modules of a module address: `module.a["x"].module.b` gives `a["x"]` and `b`.
pub fn module_steps(address: &str) -> Option<Vec<Step>> {
    if address.is_empty() {
        return Some(Vec::new());
    }
    let all = steps(address)?;
    all.chunks(2)
        .map(|pair| match pair {
            [word, module] if word.name == "module" && word.key.is_none() => Some(module.clone()),
            _ => None,
        })
        .collect()
}

/// Whether a tree of marks (`after_unknown` or `after_sensitive`) marks anything.
pub fn marked(marks: &Value) -> bool {
    match marks {
        Value::Bool(mark) => *mark,
        Value::Array(many) => many.iter().any(marked),
        Value::Object(fields) => fields.values().any(marked),
        _ => false,
    }
}

impl<'a> Plan<'a> {
    /// The error is the key of the message that says why this is not a plan that can be judged.
    pub fn read(document: &'a Value, sources: &'a Sources) -> Result<Self, &'static str> {
        if !document["format_version"]
            .as_str()
            .is_some_and(|version| version.starts_with(FORMAT_MAJOR))
            || !document["planned_values"].is_object()
            || !document["configuration"]["root_module"].is_object()
        {
            return Err("checkNotPlan");
        }
        // A plan that failed, that covers only some resources or that defers some says nothing
        // about the rest.
        let deferred = document["deferred_changes"].as_array();
        if document["errored"] == true
            || document["complete"] == false
            || deferred.is_some_and(|deferred| !deferred.is_empty())
        {
            return Err("checkPartial");
        }
        let root = &document["configuration"]["root_module"];
        let mut resources = Vec::new();
        let changes = match &document["resource_changes"] {
            // Written as absent when the code holds no resource at all.
            Value::Null if !holds_resources(&document["planned_values"]["root_module"]) => &[][..],
            Value::Array(changes) => changes,
            _ => return Err("checkNotPlan"),
        };
        let mut earlier = Vec::new();
        for change in changes {
            let before = &change["change"]["before"];
            let left = leaves_running(change);
            if change["mode"] == "managed" && before.is_object() && !has_action(change, FORGET) {
                let first = &change["change"]["actions"][0];
                earlier.push(Earlier {
                    address: change["address"].as_str().ok_or("checkNotPlan")?,
                    destroyed: has_action(change, "delete"),
                    provider: Self::resource(root, change, sources, State::After)
                        .flatten()
                        .and_then(|resource| resource.provider()),
                    made_again: first == "delete" && has_action(change, "create"),
                    kind: change["type"].as_str().ok_or("checkNotPlan")?,
                    before,
                });
            }
            for state in [State::After, State::LeftRunning] {
                if state == State::LeftRunning && !(left && before.is_object()) {
                    continue;
                }
                if let Some(resource) =
                    Self::resource(root, change, sources, state).ok_or("checkNotPlan")?
                {
                    resources.push(resource);
                }
            }
        }
        let plan = Self {
            root,
            providers: &document["configuration"]["provider_config"],
            resources,
            earlier,
            sources,
            states_complete: document["complete"] == true,
            other_code: sources.distrust_other_code(root),
        };
        if !plan.states_complete {
            let modules: Vec<Option<Vec<Step>>> = changes
                .iter()
                .map(|change| module_steps(change["module_address"].as_str().unwrap_or_default()))
                .collect();
            let held = changes
                .iter()
                .zip(&modules)
                .map(|(change, module)| {
                    let steps = module.iter().flatten().map(|step| step.name.as_str());
                    steps
                        .chain(["type", "name"].map(|part| change[part].as_str().unwrap_or(part)))
                        .collect()
                })
                .collect();
            if plan.leaves_out(root, &mut Vec::new(), &held) {
                return Err("checkPartial");
            }
        }
        Ok(plan)
    }

    /// Whether a resource of the code that has exactly one instance is missing from `held`, the
    /// blocks the changes come from, as with `-target`.
    fn leaves_out(&self, module: &Value, path: &mut Vec<Step>, held: &HashSet<Vec<&str>>) -> bool {
        // The plan leaves out a `for_each` that refers to nothing, so the code is asked too.
        let once = |block: &Value, words: &[&str]| {
            block["count_expression"].is_null()
                && block["for_each_expression"].is_null()
                && !matches!(
                    self.sources.setting(path, words, "for_each"),
                    Written::Text(_)
                )
        };
        let missing = |block: &Value| {
            let [kind, name] = ["type", "name"].map(|part| block[part].as_str().unwrap_or(part));
            let words = ["resource", kind, name];
            let mut block_path: Vec<&str> = path.iter().map(|step| step.name.as_str()).collect();
            block_path.extend([kind, name]);
            block["mode"] == "managed"
                && !held.contains(&block_path)
                && once(block, &words)
                // `enabled` in `lifecycle` leaves a resource out for good.
                && self.sources.holds(path, &words, "lifecycle") != Some(true)
        };
        if module["resources"]
            .as_array()
            .into_iter()
            .flatten()
            .any(missing)
        {
            return true;
        }
        let calls = module["module_calls"].as_object();
        let single: Vec<_> = calls
            .into_iter()
            .flatten()
            .filter(|(name, call)| {
                let words = ["module", name];
                once(call, &words) && self.sources.holds(path, &words, "lifecycle") != Some(true)
            })
            .collect();
        single.into_iter().any(|(name, call)| {
            path.push(Step {
                name: name.clone(),
                key: None,
            });
            let missing = self.leaves_out(&call["module"], path, held);
            path.pop();
            missing
        })
    }

    /// One resource change. `Some(None)` for a resource that is gone after the plan, None for an
    /// entry that cannot be read.
    fn resource(
        root: &'a Value,
        entry: &'a Value,
        sources: &'a Sources,
        state: State,
    ) -> Option<Option<Resource<'a>>> {
        let change = &entry["change"];
        let actions: Vec<&str> = change["actions"]
            .as_array()?
            .iter()
            .map(Value::as_str)
            .collect::<Option<_>>()?;
        if state == State::After && matches!(actions.as_slice(), ["delete"] | [FORGET]) {
            return Some(None);
        }
        let [values, unknown, sensitive] = match state {
            State::After => ["after", "after_unknown", "after_sensitive"].map(|part| &change[part]),
            State::LeftRunning => [&change["before"], &Value::Null, &change["before_sensitive"]],
        };
        let module = module_steps(entry["module_address"].as_str().unwrap_or_default())?;
        let (kind, name) = (entry["type"].as_str()?, entry["name"].as_str()?);
        let mode = entry["mode"].as_str()?;
        // The code no longer describes one that it let go of, only what may come in its place.
        let code = module_code(root, &module)
            .filter(|_| state == State::After)
            .and_then(|module| {
                module["resources"].as_array()?.iter().find(|resource| {
                    resource["type"] == kind && resource["name"] == name && resource["mode"] == mode
                })
            });
        Some(Some(Resource {
            address: entry["address"].as_str()?,
            module,
            data: mode == "data",
            kind,
            name,
            key: match &entry["index"] {
                Value::Null => None,
                key => Some(key.to_string()),
            },
            changes: actions != ["no-op"],
            created: state == State::After && actions.contains(&"create"),
            left_running: state == State::LeftRunning,
            before: &change["before"],
            before_sensitive: &change["before_sensitive"],
            values,
            unknown,
            sensitive,
            code,
            sources,
        }))
    }

    /// Whether the code has one provider block of the kind its resources are written for, and
    /// that one stands for a single account and Region. A resource that left the code was then
    /// written for it too.
    pub fn has_one_provider(&self) -> bool {
        let mut providers = self
            .resources
            .iter()
            .filter(|resource| !resource.data)
            .filter_map(Resource::provider);
        let Some(first) = providers.next() else {
            return false;
        };
        let kind = &self.providers[first]["name"];
        let mut written = self.providers.as_object().into_iter().flatten();
        providers.all(|other| other == first)
            && written.all(|(key, block)| key == first || block["name"] != *kind)
            && self.sources.is_one_account(first)
    }

    /// The managed resources of the given kinds.
    pub fn of<'p>(&'p self, kinds: &'p [&str]) -> impl Iterator<Item = &'p Resource<'a>> {
        self.resources
            .iter()
            .filter(|resource| !resource.data && kinds.contains(&resource.kind))
    }
}

/// Whether what is there before a change goes on running, outside the code, after it.
fn leaves_running(entry: &Value) -> bool {
    let kept = NOT_DESTROYED.iter().any(|kind| entry["type"] == *kind);
    has_action(entry, FORGET) || has_action(entry, "delete") && kept
}

/// Whether a change holds an action, alone or as a part of a replacement.
fn has_action(entry: &Value, action: &str) -> bool {
    let actions = entry["change"]["actions"].as_array();
    actions.is_some_and(|all| all.iter().any(|one| one == action))
}

/// Whether a module of `planned_values` holds a resource.
fn holds_resources(module: &Value) -> bool {
    let any = |list: &Value, test: fn(&Value) -> bool| {
        list.as_array().is_some_and(|list| list.iter().any(test))
    };
    any(&module["resources"], |_| true) || any(&module["child_modules"], holds_resources)
}

/// The configuration of the module at `path`.
pub fn module_code<'a>(root: &'a Value, path: &[Step]) -> Option<&'a Value> {
    path.iter().try_fold(root, |module, step| {
        module["module_calls"]
            .get(&step.name)
            .map(|call| &call["module"])
    })
}

impl<'a> Resource<'a> {
    pub fn setting(&self, name: &str) -> Setting<'a> {
        let (unknown, sensitive) = (self.unknown(name), self.sensitive(name));
        if *sensitive == true {
            return Setting::Sensitive;
        }
        if *unknown == true {
            // A setting the provider fills in is unknown too when the code does not mention it, or
            // gives it nothing.
            return if self.mentions(name) && !passes_nothing(self.sources, self, name) {
                Setting::AtApply
            } else {
                Setting::Unset
            };
        }
        match &self.values[name] {
            Value::Null => Setting::Unset,
            value => Setting::Known(value),
        }
    }

    /// Whether the code sets it, as far as the plan and the code tell. True when they do not.
    pub fn mentions(&self, name: &str) -> bool {
        let Some(code) = self.code else {
            return true;
        };
        !code["expressions"][name].is_null()
            || self
                .sources
                .holds(&self.module, &self.words(), name)
                .unwrap_or_else(|| BLOCKS.contains(&name))
    }

    /// The provider block it is written for.
    pub fn provider(&self) -> Option<&'a str> {
        self.code?["provider_config_key"].as_str()
    }

    /// The words its block starts with.
    pub fn words(&self) -> [&'a str; 3] {
        let word = if self.data { "data" } else { "resource" };
        [word, self.kind, self.name]
    }

    /// Whether a known setting only repeats what the running resource has: the code does not set
    /// it, so another resource of the code, or a person, did.
    pub fn repeats(&self, name: &str) -> bool {
        // An inner block the plan does not mention may be in code that is not at hand.
        let written = self
            .code
            .is_none_or(|code| !code["expressions"][name].is_null())
            || self.sources.holds(&self.module, &self.words(), name) == Some(true);
        !self.created && !written
    }

    /// The same resource as it is before the plan. None for a new one.
    pub fn earlier_self(&self) -> Option<Self> {
        self.before.is_object().then(|| Self {
            created: false,
            values: self.before,
            unknown: &Value::Null,
            sensitive: self.before_sensitive,
            ..self.clone()
        })
    }

    /// The value of a setting before the plan, null for a new resource.
    pub fn earlier(&self, name: &str) -> &'a Value {
        &self.before[name]
    }

    /// The marks of what is unknown inside a setting.
    pub fn unknown(&self, name: &str) -> &'a Value {
        &self.unknown[name]
    }

    /// The marks of what is sensitive inside a setting.
    pub fn sensitive(&self, name: &str) -> &'a Value {
        match self.sensitive {
            whole @ Value::Bool(true) => whole,
            marks => &marks[name],
        }
    }
}

/// The references of an expression. A shorter form of another one in the list is left out:
/// Terraform writes `a.b.id` and `a.b`.
pub fn references(expression: &Value) -> Vec<&str> {
    let all: Vec<&str> = expression["references"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    all.iter()
        .copied()
        .filter(|short| {
            !all.iter().any(|long| {
                long.strip_prefix(short)
                    .is_some_and(|rest| rest.starts_with(['.', '[']))
            })
        })
        .collect()
}
