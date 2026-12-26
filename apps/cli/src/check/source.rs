//! Reads the code beside the plan. The plan names what an expression refers to but not how it is
//! written, and only the text tells `bucket.id` from `"${bucket.id}-replica"`. It opens only
//! `.tf` and `.tofu` files, and never leaves the repository of the folder it is given: the code
//! may come from a pull request nobody has read yet.

use std::{
    cell::{Cell, RefCell},
    collections::HashMap,
    fs,
    path::{Path, PathBuf},
    rc::Rc,
};

use serde_json::Value;

use super::{
    hcl::items,
    links::fits,
    plan::{Resource, Step, module_code, module_steps},
};

/// The largest file looked through. Larger ones are generated, not written.
const MAX_FILE_BYTES: u64 = 2 * 1024 * 1024;
/// Where `terraform init` writes the folder of each module it fetched.
const MODULES: &str = ".terraform/modules/modules.json";
const ROOT_FILES: [&str; 2] = ["tf", "tofu"];

/// The body of a block and where it is written.
struct Block {
    words: Vec<String>,
    place: String,
    body: String,
}

struct Folder {
    blocks: Vec<Block>,
    /// Whether every file was read, and none changes the blocks of another one.
    whole: bool,
    /// Whether some of the code is written as JSON, which is not read.
    json: bool,
    /// Whether an override file changes a provider block.
    other_providers: bool,
}

/// What comparing the code with the plan shows. That nobody could look is an answer of its own.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Compared {
    Same,
    Other,
    /// There is no code to compare.
    Empty,
    Unread,
}

pub struct Sources {
    /// The folder the plan was made in.
    root: Option<PathBuf>,
    /// The repository around it, or the folder itself. Nothing outside is read.
    bounds: PathBuf,
    /// The folder of each module, by its path of names.
    modules: HashMap<String, PathBuf>,
    folders: RefCell<HashMap<PathBuf, Rc<Folder>>>,
    /// Whether `.tofu` files count: OpenTofu reads one instead of the `.tf` file of the same
    /// name, and Terraform reads none. None while the plan does not tell which one made it.
    tofu: Cell<Option<bool>>,
    /// Set when the code turns out to be other code than the plan was made from.
    distrusted: Cell<bool>,
}

/// What the code says about one setting.
pub enum Written {
    Text(String),
    Not,
    /// The code is not at hand or cannot be read.
    Unread,
}

impl Sources {
    pub fn new(root: &Path) -> Self {
        let root = fs::canonicalize(root).ok();
        // Modules often lie beside the folder of an environment.
        let bounds = root
            .iter()
            .flat_map(|root| root.ancestors())
            .find(|folder| folder.join(".git").exists())
            .or(root.as_deref())
            .map(Path::to_owned)
            .unwrap_or_default();
        let list = root
            .as_ref()
            .and_then(|root| read_inside(root, &root.join(MODULES)))
            .and_then(|text| serde_json::from_str::<Value>(&text).ok())
            .unwrap_or_default();
        let modules = list["Modules"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|module| {
                let folder = root.as_ref()?.join(module["Dir"].as_str()?);
                Some((module["Key"].as_str()?.to_owned(), folder))
            })
            .collect();
        Self {
            root,
            bounds,
            modules,
            folders: RefCell::default(),
            tofu: Cell::new(None),
            distrusted: Cell::new(false),
        }
    }

    /// Compares the code of the root module with the plan's `configuration` of it: the same
    /// resources, and settings that name what the plan says they refer to. When they differ, no
    /// expression of the code is read any more. A `local` that differs is not noticed: the plan
    /// does not hold it.
    pub fn distrust_other_code(&self, configuration: &Value) -> bool {
        use Compared::{Empty, Other, Same};
        let compared = [true, false].map(|tofu| {
            self.folders.borrow_mut().clear();
            self.tofu.set(Some(tofu));
            self.compare(configuration)
        });
        self.folders.borrow_mut().clear();
        self.tofu.set(match compared {
            [Same, Other | Empty] => Some(true),
            [Other | Empty, Same] => Some(false),
            _ => None,
        });
        self.distrusted
            .set(matches!(compared, [Other, Other | Empty] | [Empty, Other]));
        self.distrusted.get()
    }

    fn compare(&self, configuration: &Value) -> Compared {
        let Some(folder) = self.folder(&[]).filter(|folder| folder.whole) else {
            return Compared::Unread;
        };
        if folder.blocks.is_empty() {
            return if folder.json {
                Compared::Unread
            } else {
                Compared::Empty
            };
        }
        let planned: Vec<([&str; 3], &Value)> = configuration["resources"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|block| {
                let word = match block["mode"].as_str()? {
                    "managed" => "resource",
                    "data" => "data",
                    _ => return None,
                };
                Some((
                    [word, block["type"].as_str()?, block["name"].as_str()?],
                    block,
                ))
            })
            .collect();
        // A `check` block may hold a data source of its own, which the plan lists with the others.
        let checks = folder.blocks.iter().any(|block| block.words[0] == "check");
        let written = |words: &[&str; 3]| {
            checks && words[0] == "data" || folder.blocks.iter().any(|block| block.words == words)
        };
        let changed = |(words, block): &([&str; 3], &Value)| {
            let loops = [
                ("for_each", "for_each_expression"),
                ("count", "count_expression"),
            ]
            .map(|(name, part)| (name, &block[part]));
            block["expressions"]
                .as_object()
                .into_iter()
                .flatten()
                .map(|(name, expression)| (name.as_str(), expression))
                .chain(loops)
                .any(|(name, expression)| match self.setting(&[], words, name) {
                    Written::Text(text) => {
                        expression["references"].is_array() && !fits(&text, expression)
                    }
                    _ => false,
                })
        };
        let other = folder.blocks.iter().any(|block| {
            matches!(&*block.words[0], "resource" | "data")
                && !planned.iter().any(|(words, _)| block.words == words)
        }) || !folder.json && planned.iter().any(|(words, _)| !written(words))
            || planned.iter().any(changed);
        if other {
            Compared::Other
        } else {
            Compared::Same
        }
    }

    /// `file:line` of a resource. One inside a module from a registry is found at the `module`
    /// block that calls it.
    pub fn place(&self, configuration: &Value, resource: &Resource) -> Option<String> {
        for (at, step) in resource.module.iter().enumerate() {
            let outside = module_code(configuration, &resource.module[..at])?;
            let source = outside["module_calls"][&step.name]["source"].as_str()?;
            if !source.starts_with('.') {
                return self.find(&resource.module[..at], &["module", &step.name]);
            }
        }
        let word = if resource.data { "data" } else { "resource" };
        self.find(&resource.module, &[word, resource.kind, resource.name])
    }

    fn find(&self, module: &[Step], words: &[&str]) -> Option<String> {
        let folder = self.folder(module)?;
        let block = folder.blocks.iter().find(|block| block.words == words)?;
        Some(block.place.clone())
    }

    /// The text of the setting `name` in the one block that starts with `words`.
    pub fn setting(&self, module: &[Step], words: &[&str], name: &str) -> Written {
        let Some(folder) = self.folder(module).filter(|folder| folder.whole) else {
            return Written::Unread;
        };
        let named: Vec<_> = folder
            .blocks
            .iter()
            .filter(|block| block.words == words)
            .collect();
        // Every `locals` block adds to the others. Any other block stands once.
        if named.is_empty() || named.len() > 1 && words != ["locals"] {
            return Written::Unread;
        }
        let mut found = Written::Not;
        for block in named {
            let Some(items) = items(&block.body) else {
                return Written::Unread;
            };
            for item in items
                .iter()
                .filter(|item| !item.block && item.words == [name])
            {
                if matches!(found, Written::Text(_)) {
                    return Written::Unread;
                }
                found = Written::Text(item.text.to_owned());
            }
        }
        found
    }

    /// Whether the provider block behind a `provider_config_key` is known to stand for a single
    /// account and Region. One with `for_each`, which OpenTofu allows, stands for several, and
    /// the plan does not tell which of them a resource belongs to. `for_each` needs an `alias`,
    /// so only a key with one has to be looked up in the code.
    /// https://opentofu.org/docs/language/providers/configuration/
    pub fn is_one_account(&self, key: &str) -> bool {
        // `module.a.module.b:aws.name` for a block that a module holds itself.
        let (module, key) = key.rsplit_once(':').unwrap_or(("", key));
        let Some((name, alias)) = key.split_once('.') else {
            return true;
        };
        let Some(module) = module_steps(module) else {
            return false;
        };
        let Some(folder) = self
            .folder(&module)
            .filter(|folder| folder.whole && !folder.json && !folder.other_providers)
        else {
            return false;
        };
        let alias = format!("\"{alias}\"");
        let mut looked_up = Vec::new();
        for block in folder
            .blocks
            .iter()
            .filter(|block| block.words == ["provider", name])
        {
            let Some(items) = items(&block.body) else {
                return false;
            };
            let holds = |setting: &str| items.iter().find(|item| item.words == [setting]);
            if holds("alias").is_some_and(|item| item.text.trim() == alias) {
                looked_up.push(holds("for_each").is_none());
            }
        }
        looked_up == [true]
    }

    /// Whether a block holds an inner block `name`, also one written as `dynamic "name"`. None
    /// when the code cannot be read.
    pub fn holds(&self, module: &[Step], words: &[&str], name: &str) -> Option<bool> {
        let folder = self.folder(module).filter(|folder| folder.whole)?;
        let mut named = folder.blocks.iter().filter(|block| block.words == words);
        let (Some(block), None) = (named.next(), named.next()) else {
            return None;
        };
        let items = items(&block.body)?;
        Some(items.iter().any(|item| item.words.last() == Some(&name)))
    }

    /// The path of a file from the top of the repository, or as it is for one outside.
    pub fn inside(&self, file: &Path) -> String {
        let inside = file.strip_prefix(&self.bounds).unwrap_or(file);
        inside.display().to_string()
    }

    /// The files `name` in the folder of the plan and in the folders above it that are still in
    /// the repository, the nearest first.
    pub fn named(&self, name: &str) -> impl Iterator<Item = PathBuf> {
        self.root
            .iter()
            .flat_map(|root| root.ancestors())
            .take_while(|folder| folder.starts_with(&self.bounds))
            .map(move |folder| folder.join(name))
            .filter(|file| fs::symlink_metadata(file).is_ok())
    }

    /// Whether a file really lies in the repository, and is no link to somewhere else.
    pub fn hold(&self, file: &Path) -> bool {
        fs::canonicalize(file).is_ok_and(|file| file.starts_with(&self.bounds))
    }

    fn folder(&self, module: &[Step]) -> Option<Rc<Folder>> {
        if self.distrusted.get() {
            return None;
        }
        let root = self.root.as_ref()?;
        let mut folder = root.clone();
        for at in 0..module.len() {
            let names: Vec<&str> = module[..=at].iter().map(|step| &*step.name).collect();
            folder = match self.modules.get(&names.join(".")) {
                Some(known) => known.clone(),
                // Without `terraform init` a module in the same folder is still found.
                None => {
                    let outside = self.read(&folder)?;
                    let call = ["module", names[at]];
                    let call = outside.blocks.iter().find(|block| block.words == call)?;
                    let items = items(&call.body)?;
                    let source = items.iter().find(|item| item.words == ["source"])?;
                    let source = source.text.trim_matches('"');
                    if !source.starts_with('.') {
                        return None;
                    }
                    folder.join(source)
                }
            };
        }
        self.read(&folder)
    }

    fn read(&self, folder: &Path) -> Option<Rc<Folder>> {
        let folder = fs::canonicalize(folder).ok()?;
        if !folder.starts_with(&self.bounds) {
            return None;
        }
        let mut folders = self.folders.borrow_mut();
        let read = folders.entry(folder).or_insert_with_key(|folder| {
            Rc::new(Folder::read(&self.bounds, folder, self.tofu.get()))
        });
        Some(Rc::clone(read))
    }
}

/// The text of a file that lies inside `root` and is not a link.
fn read_inside(root: &Path, path: &Path) -> Option<String> {
    let file = fs::symlink_metadata(path).ok()?;
    let inside = fs::canonicalize(path).ok()?.starts_with(root);
    if !inside || !file.is_file() || file.len() > MAX_FILE_BYTES {
        return None;
    }
    fs::read_to_string(path).ok()
}

impl Folder {
    /// `tofu` as in [`Sources`].
    fn read(root: &Path, folder: &Path, tofu: Option<bool>) -> Self {
        let mut read = Self {
            blocks: Vec::new(),
            whole: true,
            json: false,
            other_providers: false,
        };
        for entry in fs::read_dir(folder).into_iter().flatten() {
            let Ok(path) = entry.map(|entry| entry.path()) else {
                read.whole = false;
                continue;
            };
            let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
                read.whole = false;
                continue;
            };
            let (name, json) = match name.strip_suffix(".json") {
                Some(name) => (name, ".json"),
                None => (name, ""),
            };
            let Some((stem, extension)) = name
                .rsplit_once('.')
                .filter(|(_, extension)| ROOT_FILES.contains(extension))
            else {
                continue;
            };
            // https://opentofu.org/docs/language/files/
            if extension == "tofu" {
                match tofu {
                    Some(true) => {}
                    Some(false) => continue,
                    None => read.whole = false,
                }
            } else if tofu == Some(true) && folder.join(format!("{stem}.tofu{json}")).exists() {
                continue;
            }
            // https://developer.hashicorp.com/terraform/language/files/override
            let overrides = stem == "override" || stem.ends_with("_override");
            // Code written as JSON is not read. A block that is not found counts as not read.
            if path
                .extension()
                .is_some_and(|extension| extension == "json")
            {
                read.whole &= !overrides;
                read.json = true;
                continue;
            }
            let text = read_inside(root, &path);
            let Some(items) = text.as_deref().and_then(items) else {
                read.whole = false;
                continue;
            };
            let text = text.as_deref().unwrap_or_default();
            let place = path.strip_prefix(root).unwrap_or(&path).display();
            let (mut line, mut seen) = (1, 0);
            for item in items.into_iter().filter(|item| item.block) {
                line += text[seen..item.at].matches('\n').count();
                seen = item.at;
                if overrides {
                    read.whole &= matches!(item.words[0], "terraform" | "provider");
                    read.other_providers |= item.words[0] == "provider";
                    continue;
                }
                read.blocks.push(Block {
                    words: item.words.into_iter().map(str::to_owned).collect(),
                    place: format!("{place}:{line}"),
                    body: item.text.to_owned(),
                });
            }
        }
        read
    }
}
