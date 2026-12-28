//! What to write in the code so that a broken requirement holds.

use super::{plan::Resource, report::Texts, verdict::Reason};

/// The block of a launch template for a disk, and the one of an instance for all but its first.
const MAPPINGS: &str = "block_device_mappings";
const OTHER_DISK: &str = "ebs_block_device";

/// How to repair one finding.
#[derive(Default)]
pub struct Fix {
    /// Pieces of code, where one text is right for everybody.
    code: Vec<String>,
    /// What only a person can fill in, and what the change does besides.
    advice: Vec<Reason>,
}

impl Fix {
    /// The repair of a resource that is broken for these `reasons`.
    pub fn of(resource: &Resource, reasons: &[Reason], backup_days: u16) -> Self {
        let mut fix = Self::default();
        for reason in reasons {
            match reason.key {
                "whyDatabasePublic" => {
                    const SETTING: &str = "publicly_accessible";
                    fix.set(format!("{SETTING} = false"));
                    if *resource.earlier(SETTING) == true {
                        fix.advise("fixPrivate");
                        if resource.kind == "aws_neptune_cluster_instance" && !resource.created {
                            fix.advise("fixReplacesInstance");
                        }
                    }
                }
                "whyEncryptionUnset" | "whyNotEncrypted" => {
                    fix.set("storage_encrypted = true");
                    fix.replaces(resource);
                }
                "whyFileSystemNotEncrypted" => {
                    fix.set("encrypted = true");
                    fix.replaces(resource);
                }
                "whyDiskNotEncrypted" => {
                    fix.encrypt(resource, reason.value("disk").unwrap_or_default());
                }
                "whyBackupsOff" | "whyBackupsShort" | "whyBackupsUnset" => {
                    const SETTING: &str = "backup_retention_period";
                    fix.set(format!("{SETTING} = {backup_days}"));
                    if resource.kind == "aws_db_instance" && *resource.earlier(SETTING) == 0 {
                        fix.advise("fixOutage");
                    }
                }
                "whyTokensOptional" => {
                    fix.set_in(block(
                        "metadata_options",
                        &[("http_tokens", "\"required\"")],
                        "",
                    ));
                    fix.advise("fixTokens");
                    fix.new_version(resource);
                }
                "whyNoRotation" => fix.set("enable_key_rotation = true"),
                "whyPlainHttp" => {
                    let path = reason.value("path").and_then(quoted);
                    let path = path.as_deref().map(|path| ("path_pattern", path));
                    let policy = ("viewer_protocol_policy", "\"redirect-to-https\"");
                    let settings: Vec<_> = path.into_iter().chain([policy]).collect();
                    let name = reason.value("block").unwrap_or_default();
                    fix.set_in(block(name, &settings, ""));
                    fix.advise("fixHttp");
                }
                "whyFunctionUrlOpen" => {
                    fix.set("authorization_type = \"AWS_IAM\"");
                    fix.advise("fixSignIn");
                }
                "whyNotBlocked" => {
                    fix.advise("fixBucket");
                    let block = access_block(resource);
                    if block.is_some() && resource.key.is_some() {
                        fix.advise("fixEvery");
                    }
                    if !resource.module.is_empty() {
                        fix.advise("fixModule");
                    }
                    fix.code.extend(block);
                }
                "whyPortsOpen" => {
                    let source = reason.value("source").unwrap_or_default();
                    fix.advise(Reason::from("fixPorts").with("source", source));
                }
                "whyPolicyOpen" => fix.advise("fixPolicyOpen"),
                "whyFullAdmin" => fix.advise("fixFullAdmin"),
                _ => {}
            }
        }
        fix
    }

    fn set(&mut self, code: impl Into<String>) {
        let code = code.into();
        if !self.code.contains(&code) {
            self.code.push(code);
        }
    }

    /// Code for a block, which the resource may have already.
    fn set_in(&mut self, block: String) {
        self.set(block);
        self.advise("fixInside");
    }

    fn advise(&mut self, advice: impl Into<Reason>) {
        let advice = advice.into();
        if !self.advice.contains(&advice) {
            self.advice.push(advice);
        }
    }

    /// `disk` is the device of a disk, or the block that describes it.
    fn encrypt(&mut self, resource: &Resource, disk: &str) {
        const ENCRYPTED: (&str, &str) = ("encrypted", "true");
        // Without a device the name is that of the block.
        let device = quoted(disk).filter(|_| disk != MAPPINGS && disk != OTHER_DISK);
        let device = device.as_deref().map(|device| ("device_name", device));
        match (resource.kind, disk) {
            ("aws_launch_template", _) => {
                let ebs = block("ebs", &[ENCRYPTED], "");
                self.set_in(block(MAPPINGS, device.as_slice(), &ebs));
                self.new_version(resource);
                return;
            }
            ("aws_instance", "root_block_device") => self.set_in(block(disk, &[ENCRYPTED], "")),
            ("aws_instance", _) => {
                let settings: Vec<_> = device.into_iter().chain([ENCRYPTED]).collect();
                self.set_in(block(OTHER_DISK, &settings, ""));
            }
            _ => self.set("encrypted = true"),
        }
        self.replaces(resource);
    }

    /// Storage cannot be encrypted later: Terraform destroys the resource and makes an empty one.
    fn replaces(&mut self, resource: &Resource) {
        if !resource.created {
            self.advise("fixReplaces");
        }
    }

    /// A launch template that exists keeps its older versions as they are.
    fn new_version(&mut self, resource: &Resource) {
        if resource.kind == "aws_launch_template" && !resource.created {
            self.advise("fixTemplate");
        }
    }

    pub fn is_empty(&self) -> bool {
        self.code.is_empty() && self.advice.is_empty()
    }

    /// The code, line by line.
    pub fn code(&self) -> impl Iterator<Item = &str> {
        self.code.iter().flat_map(|code| code.lines())
    }

    pub fn advice(&self, texts: &Texts) -> String {
        texts.reasons(&self.advice)
    }
}

/// A block with its settings, then the block `inside` it, as `terraform fmt` writes them.
fn block(name: &str, settings: &[(&str, &str)], inside: &str) -> String {
    let width = settings.iter().map(|(name, _)| name.len()).max();
    let width = width.unwrap_or_default();
    let settings = settings
        .iter()
        .map(|(name, value)| format!("{name:<width$} = {value}"));
    let lines: String = settings
        .chain(inside.lines().map(str::to_owned))
        .map(|line| format!("  {line}\n"))
        .collect();
    format!("{name} {{\n{lines}}}")
}

/// A value as code, unless it holds anything that means something there or that nobody sees.
fn quoted(value: &str) -> Option<String> {
    let plain = |char: char| char.is_ascii_graphic() && !matches!(char, '"' | '\\' | '$' | '%');
    (!value.is_empty() && value.chars().all(plain)).then(|| format!("\"{value}\""))
}

fn is_identifier(name: &str) -> bool {
    name.starts_with(|first: char| first.is_ascii_alphabetic() || first == '_')
        && name
            .chars()
            .all(|char| char.is_ascii_alphanumeric() || matches!(char, '_' | '-'))
}

/// A public access block for a bucket, for the module the bucket stands in. One for all instances
/// of the bucket, because a second block with the same name would be refused.
fn access_block(bucket: &Resource) -> Option<String> {
    let name = bucket.name;
    let every = format!("aws_s3_bucket.{name}");
    let (repeat, own) = match bucket.key.as_ref() {
        None => (None, every),
        Some(key) if key.text.starts_with('"') => {
            (Some(("for_each", every)), "each.value".to_owned())
        }
        Some(_) => (
            Some(("count", format!("length({every})"))),
            format!("{every}[count.index]"),
        ),
    };
    // Inside a module the provider may have another name than the plan gives it.
    let provider = bucket
        .provider()
        .filter(|provider| bucket.module.is_empty() && provider.contains('.'));
    if !is_identifier(name) || !provider.is_none_or(|name| name.split('.').all(is_identifier)) {
        return None;
    }
    let region = bucket
        .code
        .is_some_and(|code| !code["expressions"]["region"].is_null());
    let settings = repeat
        .into_iter()
        .chain(provider.map(|provider| ("provider", provider.to_owned())))
        .chain(region.then(|| ("region", format!("{own}.region"))))
        .chain([("bucket", format!("{own}.id"))])
        .chain(
            [
                "block_public_acls",
                "block_public_policy",
                "ignore_public_acls",
                "restrict_public_buckets",
            ]
            .map(|setting| (setting, "true".to_owned())),
        );
    let settings: Vec<_> = settings.collect();
    let settings: Vec<_> = settings
        .iter()
        .map(|(setting, value)| (*setting, value.as_str()))
        .collect();
    Some(block(
        &format!("resource \"aws_s3_bucket_public_access_block\" \"{name}\""),
        &settings,
        "",
    ))
}
