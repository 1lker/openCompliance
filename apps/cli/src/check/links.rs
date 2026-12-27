//! Finds which resource another one belongs to: the bucket of a bucket policy, or the policy
//! document a policy is taken from. By name when the plan knows it, otherwise by the text of the
//! code, followed through variables, locals, outputs and `for_each`. The plan lists only what an
//! expression refers to, which is no proof: a name built from a bucket's name belongs to another
//! bucket. So an expression that does more than refer to one resource links to nothing.

use std::cell::Cell;

use serde_json::Value;

use super::{
    hcl::{answers, arguments, template},
    plan::{Key, Plan, Resource, Setting, Step, module_code, references, steps},
    source::{Sources, Written},
};

/// The most expressions looked at for one link.
const MAX_EXPRESSIONS: usize = 256;
/// The key of a reference to every instance, as in `one(aws_s3_bucket.this[*].id)`.
const EVERY: &str = "*";
/// Resources whose `id` is the name of their bucket.
const NAMED_AS_BUCKET: [&str; 2] = ["aws_s3_bucket_policy", "aws_s3_bucket_public_access_block"];
const BUCKET: &str = "aws_s3_bucket";
const OF_BUCKETS: &str = "aws_s3_bucket_";

/// Where a resource belongs.
#[derive(Clone, Copy)]
pub enum Link<'p, 'a> {
    To(&'p Resource<'a>),
    /// To something that is not in this plan.
    Elsewhere,
    /// Neither the plan nor the code says plainly to which one.
    Unclear,
}

/// What an expression refers to.
enum Found<'p, 'a> {
    Resource(&'p Resource<'a>),
    /// An empty text, `null`, or an instance that does not exist.
    Nothing,
    Unclear,
}

/// The resources looked for, and the settings that name one of them.
struct Wanted<'w> {
    data: bool,
    kind: &'static str,
    by: &'w [&'w str],
    /// How many expressions may still be looked at.
    left: &'w Cell<usize>,
}

/// The block an expression is written in.
struct Place<'x> {
    module: &'x [Step],
    /// Its `count` or `for_each` key.
    key: Option<&'x Key>,
    words: &'x [&'x str],
}

/// The parent of `child` among the resources of `kind`, named by the child's setting `by` and by
/// the parent's own setting of the same name.
pub fn parent<'p, 'a>(
    plan: &'p Plan<'a>,
    child: &Resource<'a>,
    by: &str,
    kind: &'static str,
) -> Link<'p, 'a> {
    follow_parent(plan, child, by, kind, &Cell::new(MAX_EXPRESSIONS))
}

fn follow_parent<'p, 'a>(
    plan: &'p Plan<'a>,
    child: &Resource<'a>,
    by: &str,
    kind: &'static str,
    left: &Cell<usize>,
) -> Link<'p, 'a> {
    let Setting::Known(name) = child.setting(by) else {
        let wanted = Wanted {
            data: false,
            kind,
            by: &[by, "id"],
            left,
        };
        return written(plan, child, by, &wanted);
    };
    let mut unread = false;
    let named: Vec<_> = plan
        .resources
        .iter()
        .filter(|parent| !parent.data && parent.kind == kind)
        .filter(|parent| match parent.peek(by) {
            Setting::Known(own) if own == name => matches!(parent.setting(by), Setting::Known(_)),
            Setting::Sensitive => {
                parent.setting(by);
                unread = true;
                false
            }
            _ => false,
        })
        .collect();
    match named.as_slice() {
        [one] => Link::To(one),
        [] if !unread => Link::Elsewhere,
        _ => Link::Unclear,
    }
}

/// The data source of `kind` whose text, one of its settings `by`, a setting is.
pub fn document<'p, 'a>(
    plan: &'p Plan<'a>,
    from: &Resource<'a>,
    setting: &str,
    kind: &'static str,
    by: &[&str],
) -> Link<'p, 'a> {
    let wanted = Wanted {
        data: true,
        kind,
        by,
        left: &Cell::new(MAX_EXPRESSIONS),
    };
    written(plan, from, setting, &wanted)
}

/// Whether the code gives an unknown setting nothing that could be unknown: it only passes on a
/// variable of the root module, which has its value when the plan is made, or `null`. The value
/// is then the provider's.
pub fn passes_nothing(sources: &Sources, resource: &Resource, name: &str) -> bool {
    let mut module = &resource.module[..];
    let mut words: Vec<&str> = resource.words().to_vec();
    let mut name = name.to_owned();
    loop {
        let text = match sources.setting(module, &words, &name) {
            Written::Text(text) => text,
            // An argument a module is not given has its default, which is a value too.
            Written::Not => return words[0] == "module",
            Written::Unread => return false,
        };
        let Some(variable) = text.strip_prefix("var.") else {
            return text == "null";
        };
        if steps(variable).is_none_or(|steps| steps.len() != 1 || steps[0].key.is_some()) {
            return false;
        }
        let Some((call, outside)) = module.split_last() else {
            return true;
        };
        name = variable.to_owned();
        words = vec!["module", &call.name];
        module = outside;
    }
}

fn written<'p, 'a>(
    plan: &'p Plan<'a>,
    from: &Resource<'a>,
    setting: &str,
    wanted: &Wanted,
) -> Link<'p, 'a> {
    let Some(text) = text(plan, from, setting) else {
        return Link::Unclear;
    };
    let words = from.words();
    let place = Place {
        module: &from.module,
        key: from.key.as_ref(),
        words: &words,
    };
    match expression(plan, &text, &[], &place, wanted) {
        Found::Resource(found) => Link::To(found),
        Found::Nothing | Found::Unclear => Link::Unclear,
    }
}

/// The text of the expression a setting has in the code the plan was made from.
pub fn text(plan: &Plan, from: &Resource, setting: &str) -> Option<String> {
    let Written::Text(text) = plan.sources.setting(&from.module, &from.words(), setting) else {
        return None;
    };
    // The folder may hold other code than the plan was made from.
    from.code
        .is_some_and(|code| fits(&text, &code["expressions"][setting]))
        .then_some(text)
}

/// Whether the text of an expression names all that the plan says it refers to.
pub fn fits(text: &str, expression: &Value) -> bool {
    let named = references(expression);
    !named.is_empty() && named.iter().all(|name| text.contains(base(name)))
}

/// The first two steps of a reference: `aws_s3_bucket.logs`, `var.name`.
fn base(reference: &str) -> &str {
    let end = reference
        .match_indices(['.', '['])
        .nth(1)
        .map_or(reference.len(), |(at, _)| at);
    &reference[..end]
}

/// Follows an expression, then `rest`, the steps taken from its value.
fn expression<'p, 'a>(
    plan: &'p Plan<'a>,
    text: &str,
    rest: &[Step],
    place: &Place,
    wanted: &Wanted,
) -> Found<'p, 'a> {
    let Some(left) = wanted.left.get().checked_sub(1) else {
        return Found::Unclear;
    };
    wanted.left.set(left);
    let text = template(text).unwrap_or(text).trim();
    let again = |text: &str| expression(plan, text, rest, place, wanted);
    if matches!(text, "" | "null" | "\"\"") {
        return Found::Nothing;
    }
    if let Some([inside]) = arguments(text, "").as_deref() {
        return again(inside);
    }
    // The first one that exists is the value.
    if let Some(tried) = arguments(text, "try") {
        for one in tried {
            match again(one) {
                Found::Nothing => {}
                found => return found,
            }
        }
        return Found::Nothing;
    }
    if let Some([list]) = arguments(text, "one").as_deref() {
        return match steps(list) {
            Some(steps) if steps.iter().any(every) => again(list),
            _ => Found::Unclear,
        };
    }
    // An instance that does not exist would have failed the plan, so the other one was taken.
    if let Some([yes, no]) = answers(text) {
        return match (again(yes), again(no)) {
            (Found::Nothing, found) | (found, Found::Nothing) => found,
            (Found::Resource(one), Found::Resource(other)) if std::ptr::eq(one, other) => {
                Found::Resource(one)
            }
            _ => Found::Unclear,
        };
    }
    let Some(mut path) = steps(text) else {
        return Found::Unclear;
    };
    path.extend_from_slice(rest);
    reference(plan, path, place, wanted)
}

fn reference<'p, 'a>(
    plan: &'p Plan<'a>,
    mut path: Vec<Step>,
    place: &Place,
    wanted: &Wanted,
) -> Found<'p, 'a> {
    // In a set, the value of an instance is its key.
    let in_set = || {
        let list = plan.sources.setting(place.module, place.words, "for_each");
        matches!(list, Written::Text(list) if arguments(&list, "toset").is_some())
    };
    for step in &mut path {
        let written = step.key.as_ref().filter(|key| !key.planned);
        match written.map(|key| key.text.as_str()) {
            Some("each.key" | "count.index") => step.key = place.key.cloned(),
            Some("each.value") if in_set() => step.key = place.key.cloned(),
            Some(EVERY) | None => continue,
            Some(key) if plain_key(key) => continue,
            Some(_) => return Found::Unclear,
        }
        if step.key.is_none() {
            return Found::Unclear;
        }
    }
    let names: Vec<&str> = path.iter().map(|step| step.name.as_str()).collect();
    // The key behind a variable picks from its value: `var.buckets["a"].id`.
    let follow = |text: &str, value: &Step, rest: &[Step], place: &Place| {
        if value.key.is_none() {
            return expression(plan, text, rest, place, wanted);
        }
        let Some(mut path) = steps(text) else {
            return Found::Unclear;
        };
        match path.last_mut() {
            Some(last) if last.key.is_none() => last.key.clone_from(&value.key),
            _ => return Found::Unclear,
        }
        path.extend_from_slice(rest);
        match wanted.left.get().checked_sub(1) {
            Some(left) => wanted.left.set(left),
            None => return Found::Unclear,
        }
        reference(plan, path, place, wanted)
    };
    match names.as_slice() {
        ["each", "value", ..] => {
            let Written::Text(list) = plan.sources.setting(place.module, place.words, "for_each")
            else {
                return Found::Unclear;
            };
            let picked = Step {
                name: String::new(),
                key: place.key.cloned(),
            };
            follow(&list, &picked, &path[2..], place)
        }
        ["var", name, ..] => {
            // A variable of the root module holds a value, not a reference.
            let Some((call, outside)) = place.module.split_last() else {
                return Found::Unclear;
            };
            let words = ["module", call.name.as_str()];
            let planned = module_code(plan.root, outside)
                .map(|code| &code["module_calls"][&call.name]["expressions"][*name]);
            match plan.sources.setting(outside, &words, name) {
                Written::Text(text) if planned.is_some_and(|planned| fits(&text, planned)) => {
                    let place = Place {
                        module: outside,
                        key: call.key.as_ref(),
                        words: &words,
                    };
                    follow(&text, &path[1], &path[2..], &place)
                }
                _ => Found::Unclear,
            }
        }
        ["local", name, ..] => match plan.sources.setting(place.module, &["locals"], name) {
            Written::Text(text) => follow(&text, &path[1], &path[2..], place),
            _ => Found::Unclear,
        },
        ["module", _, output, ..] => {
            let mut inside = place.module.to_vec();
            inside.push(path[1].clone());
            let words = ["output", output];
            let planned =
                module_code(plan.root, &inside).map(|code| &code["outputs"][*output]["expression"]);
            match plan.sources.setting(&inside, &words, "value") {
                Written::Text(text) if planned.is_some_and(|planned| fits(&text, planned)) => {
                    let place = Place {
                        module: &inside,
                        key: None,
                        words: &words,
                    };
                    follow(&text, &path[2], &path[3..], &place)
                }
                _ => Found::Unclear,
            }
        }
        ["data", kind, name, by] => instance(
            plan,
            place.module,
            (true, kind, name, by),
            &path[2..],
            wanted,
        ),
        [
            "data" | "module" | "each" | "count" | "self" | "path" | "terraform" | "tofu",
            ..,
        ] => Found::Unclear,
        [kind, name, by] => instance(
            plan,
            place.module,
            (false, kind, name, by),
            &path[1..],
            wanted,
        ),
        _ => Found::Unclear,
    }
}

/// The instance a reference names: `(data, kind, name, setting)`, with the steps of the name and
/// of the setting for their keys.
fn instance<'p, 'a>(
    plan: &'p Plan<'a>,
    module: &[Step],
    (data, kind, name, by): (bool, &str, &str, &str),
    path: &[Step],
    wanted: &Wanted,
) -> Found<'p, 'a> {
    if path[1].key.is_some() {
        return Found::Unclear;
    }
    let key = path[0].key.as_ref();
    let any_key = key.is_some_and(|key| key.text == EVERY);
    let instances: Vec<_> = plan
        .resources
        .iter()
        .filter(|resource| {
            resource.data == data
                && !resource.left_running
                && resource.kind == kind
                && resource.name == name
                && resource.module.len() == module.len()
                && names(&resource.module).eq(names(module))
        })
        .collect();
    let module_keys: Vec<_> = module
        .iter()
        .enumerate()
        .map(|(at, step)| {
            let own = instances.iter().map(|one| one.module[at].key.as_ref());
            as_planned(step.key.as_ref(), own)
        })
        .collect();
    let key = as_planned(key, instances.iter().map(|one| one.key.as_ref()));
    let mut found = None;
    for resource in instances {
        let steps = resource.module.iter().zip(&module_keys);
        let same = steps
            .map(|(own, key)| same_key(own.key.as_ref(), key.as_ref()))
            .chain([any_key
                .then_some(true)
                .or_else(|| same_key(resource.key.as_ref(), key.as_ref()))])
            .try_fold(true, |all, same| Some(all && same?));
        match same {
            Some(false) => {}
            Some(true) if found.is_none() => found = Some(resource),
            _ => return Found::Unclear,
        }
    }
    let Some(found) = found else {
        // A data source that was read while planning is not among the plan's resources, and
        // neither is a block that is not in the code at all.
        let written = module_code(plan.root, module)
            .and_then(|code| code["resources"].as_array())
            .into_iter()
            .flatten()
            .any(|block| {
                block["mode"] == "managed" && block["type"] == kind && block["name"] == name
            });
        let every_module = module.iter().any(every);
        return if !data && written && !any_key && !every_module {
            Found::Nothing
        } else {
            Found::Unclear
        };
    };
    if data == wanted.data && kind == wanted.kind && wanted.by.contains(&by) {
        return Found::Resource(found);
    }
    // The settings of a bucket name it too.
    let names_bucket = !data
        && wanted.kind == BUCKET
        && kind.starts_with(OF_BUCKETS)
        && (by == "bucket" || by == "id" && NAMED_AS_BUCKET.contains(&kind));
    if names_bucket
        && let Link::To(bucket) = follow_parent(plan, found, "bucket", BUCKET, wanted.left)
    {
        return Found::Resource(bucket);
    }
    Found::Unclear
}

fn every(step: &Step) -> bool {
    step.key.as_ref().is_some_and(|key| key.text == EVERY)
}

fn names(module: &[Step]) -> impl Iterator<Item = &str> {
    module.iter().map(|step| step.name.as_str())
}

/// A key of the code that one of the plan's keys repeats letter for letter is written the way
/// Terraform reads it, so it is that one and no other.
fn as_planned<'k>(
    key: Option<&Key>,
    mut own: impl Iterator<Item = Option<&'k Key>>,
) -> Option<Key> {
    let key = key?;
    let repeated = own.any(|own| own.is_some_and(|own| own.planned && own.text == key.text));
    Some(Key {
        text: key.text.clone(),
        planned: key.planned || repeated,
    })
}

/// Whether a key in the code picks the instance with the key `own`. None when that cannot be
/// told: Terraform also takes `"0"` and `"00"` for the number 0.
fn same_key(own: Option<&Key>, key: Option<&Key>) -> Option<bool> {
    let (own, key) = match (own, key) {
        (None, None) => return Some(true),
        (Some(own), Some(key)) => (own, key),
        _ => return None,
    };
    if own.text == key.text {
        return Some(true);
    }
    let texts = [own, key].map(|key| key.text.as_str());
    if own.planned && key.planned && texts.iter().all(|text| text.starts_with('"')) {
        return Some(false);
    }
    // The plan may write any other sign than these in another way than the code: a letter outside
    // ASCII, an escape, a tab.
    let same_sign = |char: char| matches!(char, ' '..='~') && char != '\\';
    let plain = |key: &Key| key.planned || key.text.chars().all(same_sign);
    if !plain(own) || !plain(key) {
        return None;
    }
    let [own, key] = texts.map(|key| key.trim_matches('"'));
    // Any other text that reads as a number may be the same number.
    let counted = |text: &str| {
        text.parse::<u64>()
            .is_ok_and(|number| number.to_string() == text)
            || text.trim().parse::<f64>().is_err()
    };
    if own == key || !counted(own) || !counted(key) {
        return None;
    }
    Some(false)
}

/// `0` or `"eu"`, without a template.
fn plain_key(key: &str) -> bool {
    key.bytes().all(|byte| byte.is_ascii_digit())
        || key
            .strip_prefix('"')
            .and_then(|key| key.strip_suffix('"'))
            .is_some_and(|key| !key.contains(['"', '\\', '$', '%']))
}
