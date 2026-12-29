//! Reads the JSON of a Terraform or OpenTofu plan (`terraform show -json`): the resources that
//! will exist after it, and what the plan says about each of their settings.
//! https://developer.hashicorp.com/terraform/internals/json-format

use std::{cell::RefCell, collections::HashSet, rc::Rc};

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
    pub key: Option<Key>,
}

/// The key of an instance.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Key {
    /// `0` or `"eu"`. A text of the plan is written as in JSON, one of the code as it stands there.
    pub text: String,
    /// Whether it is the plan's, which holds each key as Terraform reads it. In the code the same
    /// key can be written in more than one way.
    pub planned: bool,
}

impl Key {
    /// The key at the end of an address, where a text is written as in the code, always in the
    /// same way.
    /// https://github.com/hashicorp/terraform/blob/main/internal/addrs/instance_key.go
    fn of_address(self) -> Self {
        let Some(quoted) = self.text.strip_prefix('"') else {
            let planned = self.text.bytes().all(|byte| byte.is_ascii_digit());
            return Self { planned, ..self };
        };
        match quoted.strip_suffix('"').and_then(unescaped) {
            Some(text) => Self {
                text: Value::from(text).to_string(),
                planned: true,
            },
            None => self,
        }
    }
}

fn unescaped(quoted: &str) -> Option<String> {
    let mut text = String::new();
    let mut rest = quoted;
    while let Some(first) = rest.chars().next() {
        rest = &rest[first.len_utf8()..];
        if matches!(first, '$' | '%')
            && let Some(after) = rest.strip_prefix(first)
            && after.starts_with('{')
        {
            // The sign stands twice so that no expression begins there.
            rest = after;
        }
        if first != '\\' {
            text.push(first);
            continue;
        }
        let kind = rest.chars().next()?;
        rest = &rest[kind.len_utf8()..];
        let digits = match kind {
            'n' | 'r' | 't' | '"' | '\\' => {
                text.push(match kind {
                    'n' => '\n',
                    'r' => '\r',
                    't' => '\t',
                    same => same,
                });
                continue;
            }
            'u' => 4,
            'U' => 8,
            _ => return None,
        };
        let code = u32::from_str_radix(rest.get(..digits)?, 16).ok()?;
        text.push(char::from_u32(code)?);
        rest = &rest[digits..];
    }
    Some(text)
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
    /// What it was, to tell what was already so.
    Before,
}

/// Which settings of which of the plan's changes a judgement read: the place of the change in the
/// plan, and the name.
pub type Read = (usize, String);

/// Writes down what the tests read, so that a fault is called old only when nothing it was judged
/// on changes. Every read counts. A test that finds that a resource has nothing to do with the
/// one it judges drops what it read of it, with [`Reads::during`].
#[derive(Default)]
pub struct Reads(RefCell<Vec<Read>>);

impl Reads {
    pub fn note(&self, change: usize, name: &str) {
        self.0.borrow_mut().push((change, name.to_owned()));
    }

    pub fn add(&self, reads: &[Read]) {
        self.0.borrow_mut().extend_from_slice(reads);
    }

    /// All that was read since the last time.
    pub fn take(&self) -> Vec<Read> {
        self.0.take()
    }

    /// What `work` reads, apart from what was read so far.
    pub fn during<T>(&self, work: impl FnOnce() -> T) -> (T, Vec<Read>) {
        let so_far = self.take();
        let done = work();
        (done, self.0.replace(so_far))
    }
}

/// What this plan changes of what a judgement read.
#[derive(Default)]
pub struct Changed {
    /// The settings of the judged resource.
    pub own: Vec<String>,
    /// Whether something about another resource changes.
    pub others: bool,
}

/// A resource, or a data source, as it is before or after the plan.
#[derive(Clone)]
pub struct Resource<'a> {
    pub address: &'a str,
    pub module: Vec<Step>,
    pub data: bool,
    pub kind: &'a str,
    pub name: &'a str,
    /// Its own `count` or `for_each` key.
    pub key: Option<Key>,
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
    /// The place of its change in the plan.
    pub change: usize,
    reads: Rc<Reads>,
}

impl<'a> Resource<'a> {
    /// A setting that the running resource has and this plan does not change, such as its ID.
    pub fn kept(&self, name: &str) -> Option<&'a Value> {
        let value = self.before.get(name)?;
        let same = self.values.get(name) == Some(value) && !marked(&self.unknown[name]);
        let hidden = marked(&self.sensitive[name]) || marked(&self.before_sensitive[name]);
        (same && !hidden).then_some(value)
    }

    /// Whether the plan says anything about a setting, before or after the change.
    pub fn states(&self, name: &str) -> bool {
        [self.before, self.values, self.unknown]
            .iter()
            .any(|one| !matches!(one.get(name), None | Some(Value::Null)))
    }
}

/// A managed resource as it is before the plan, also one that this plan destroys. One the code
/// only lets go of is left out: what it gave another resource stays.
#[derive(Clone)]
pub struct Earlier<'a> {
    pub address: &'a str,
    pub kind: &'a str,
    before: &'a Value,
    change: usize,
    reads: Rc<Reads>,
    /// Whether this plan destroys it, also to make another one in its place.
    pub destroyed: bool,
    /// Whether the other one is made after it is gone. A destroy that comes later may take away
    /// what the new one set.
    pub made_again: bool,
    /// The provider block it is written for, when it is still in the code.
    pub provider: Option<&'a str>,
}

impl<'a> Earlier<'a> {
    pub fn read(&self, name: &str) -> &'a Value {
        self.reads.note(self.change, name);
        self.peek(name)
    }

    /// The same without writing it down, to find out whether this one matters at all.
    pub fn peek(&self, name: &str) -> &'a Value {
        &self.before[name]
    }
}

pub struct Plan<'a> {
    pub root: &'a Value,
    changes: &'a [Value],
    pub reads: Rc<Reads>,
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
            key = Some(Key {
                text: inside[..end].to_owned(),
                planned: false,
            });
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
            [word, module] if word.name == "module" && word.key.is_none() => Some(Step {
                name: module.name.clone(),
                key: module.key.clone().map(Key::of_address),
            }),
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
        let reads = Rc::new(Reads::default());
        for (at, change) in changes.iter().enumerate() {
            let before = &change["change"]["before"];
            let left = leaves_running(change);
            if change["mode"] == "managed" && before.is_object() && !has_action(change, FORGET) {
                let first = &change["change"]["actions"][0];
                earlier.push(Earlier {
                    address: change["address"].as_str().ok_or("checkNotPlan")?,
                    destroyed: has_action(change, "delete"),
                    change: at,
                    reads: Rc::clone(&reads),
                    provider: Self::resource(root, (at, change), sources, State::After, &reads)
                        .flatten()
                        .and_then(|resource| resource.provider()),
                    made_again: first == "delete" && has_action(change, "create"),
                    kind: change["type"].as_str().ok_or("checkNotPlan")?,
                    before,
                });
            }
            for state in [State::After, State::LeftRunning] {
                if state == State::LeftRunning && !left {
                    continue;
                }
                if let Some(resource) = Self::resource(root, (at, change), sources, state, &reads)
                    .ok_or("checkNotPlan")?
                {
                    resources.push(resource);
                }
            }
        }
        let plan = Self {
            root,
            changes,
            reads,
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

    /// The same resources as they are before the plan, to tell what was already so.
    pub fn before(&self) -> Self {
        let read = |change| {
            Self::resource(self.root, change, self.sources, State::Before, &self.reads).flatten()
        };
        let resources = self.changes.iter().enumerate().filter_map(read).collect();
        Self {
            root: self.root,
            changes: self.changes,
            reads: Rc::clone(&self.reads),
            providers: self.providers,
            resources,
            earlier: self.earlier.clone(),
            sources: self.sources,
            states_complete: self.states_complete,
            other_code: self.other_code,
        }
    }

    /// What this plan changes of what a judgement of `resource` read. What is made, destroyed, let
    /// go of or known only at apply has changed as a whole. The judged resource itself is as it
    /// was when the code lets go of it.
    pub fn changed(&self, reads: &[Read], resource: &Resource) -> Changed {
        const IN_PLACE: [&str; 2] = ["no-op", "update"];
        let mut changed = Changed::default();
        for (at, name) in reads {
            let own = *at == resource.change;
            let change = &self.changes[*at]["change"];
            let actions = change["actions"].as_array().into_iter().flatten();
            let in_place = actions
                .filter_map(Value::as_str)
                .all(|action| IN_PLACE.contains(&action));
            let same = if own && resource.left_running {
                true
            } else {
                in_place
                    && !marked(&change["after_unknown"][name])
                    && no_wider(name, &change["before"][name], &change["after"][name])
            };
            if !same && own {
                changed.own.push(name.clone());
            }
            changed.others |= !same && !own;
        }
        changed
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

    /// One resource change. `Some(None)` for a resource that does not exist on that side of the
    /// plan, None for an entry that cannot be read.
    fn resource(
        root: &'a Value,
        (at, entry): (usize, &'a Value),
        sources: &'a Sources,
        state: State,
        reads: &Rc<Reads>,
    ) -> Option<Option<Resource<'a>>> {
        let change = &entry["change"];
        let actions: Vec<&str> = change["actions"]
            .as_array()?
            .iter()
            .map(Value::as_str)
            .collect::<Option<_>>()?;
        let gone = match state {
            State::After => matches!(actions.as_slice(), ["delete"] | [FORGET]),
            State::LeftRunning => !change["before"].is_object(),
            // A copy that an earlier apply left behind has the same address as the real one.
            State::Before => !change["before"].is_object() || !entry["deposed"].is_null(),
        };
        if gone {
            return Some(None);
        }
        let [values, unknown, sensitive] = match state {
            State::After => ["after", "after_unknown", "after_sensitive"].map(|part| &change[part]),
            State::LeftRunning | State::Before => {
                [&change["before"], &Value::Null, &change["before_sensitive"]]
            }
        };
        let module = module_steps(entry["module_address"].as_str().unwrap_or_default())?;
        let (kind, name) = (entry["type"].as_str()?, entry["name"].as_str()?);
        let mode = entry["mode"].as_str()?;
        // The code no longer describes one that it let go of, only what may come in its place.
        let code = module_code(root, &module)
            .filter(|_| state != State::LeftRunning)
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
                key => Some(Key {
                    text: key.to_string(),
                    planned: true,
                }),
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
            change: at,
            reads: Rc::clone(reads),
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

    /// Every managed resource, to be judged by itself: what was read for the one before is
    /// dropped.
    pub fn each<'p>(&'p self) -> impl Iterator<Item = &'p Resource<'a>> {
        self.resources
            .iter()
            .filter(|resource| !resource.data)
            .inspect(|_| drop(self.reads.take()))
    }

    /// The managed resources of the given kinds.
    pub fn of<'p>(&'p self, kinds: &'p [&str]) -> impl Iterator<Item = &'p Resource<'a>> {
        self.resources
            .iter()
            .filter(|resource| !resource.data && kinds.contains(&resource.kind))
    }
}

/// Whether a setting certainly lets in no more, and keeps no less, after a change than before.
fn no_wider(name: &str, before: &Value, after: &Value) -> bool {
    if before == after {
        return true;
    }
    match name {
        // A policy that only loses statements that allow something.
        "policy" => {
            let read = |text: &Value| {
                let mut policy: Value = serde_json::from_str(text.as_str()?).ok()?;
                let Value::Array(statements) = policy.as_object_mut()?.remove("Statement")? else {
                    return None;
                };
                Some((policy, statements))
            };
            let (Some((rest, had)), Some((rest_now, has))) = (read(before), read(after)) else {
                return false;
            };
            rest == rest_now
                && has.iter().all(|one| had.contains(one))
                && had
                    .iter()
                    .all(|one| has.contains(one) || one["Effect"] == "Allow")
        }
        "backup_retention_period" => match (before.as_u64(), after.as_u64()) {
            (Some(before), Some(after)) => after >= before,
            _ => false,
        },
        _ => false,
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
        self.reads.note(self.change, name);
        self.peek(name)
    }

    /// The same without writing it down, to find out whether this one matters at all.
    pub fn peek(&self, name: &str) -> Setting<'a> {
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
