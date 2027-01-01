//! The settings file of the check, `open-compliance.toml`: the frameworks a team answers to, its
//! own stricter limits, and the exceptions somebody answers for until a day. A file that cannot
//! be read as a whole is refused, so a typing error never loosens the check.

use std::{
    collections::HashMap, fs::File, io::Read, ops::RangeInclusive, path::Path, time::SystemTime,
};

use chrono::{DateTime, NaiveDate, Utc};
use open_compliance_posture::database::DEFAULT_RETENTION_DAYS;
use serde::Deserialize;
use toml::value::Datetime;

use super::{Refused, requirements, rules::RULES};

pub const FILE_NAME: &str = "open-compliance.toml";
/// The largest settings file read.
const MAX_BYTES: u64 = 1024 * 1024;
/// How far ahead an exception may end, so that somebody looks at it again.
const MAX_EXCEPTION_DAYS: i64 = 366;
/// The longest time RDS keeps automated backups.
/// https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_WorkingWithAutomatedBackups.BackupRetention.html
const MAX_BACKUP_DAYS: u16 = 35;
/// The backup limits a workspace may choose. A file may only be stricter than our own.
pub const BACKUP_DAYS_OF_AWS: RangeInclusive<u16> = 1..=MAX_BACKUP_DAYS;

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct Settings {
    pub frameworks: Vec<String>,
    /// Whether this file stands for itself, though another one lies further up.
    pub root: bool,
    pub strict: bool,
    pub only_new: bool,
    pub limits: Limits,
    #[serde(rename = "exception")]
    pub exceptions: Vec<Exception>,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct Limits {
    backup_days: Option<u16>,
}

impl Limits {
    /// The least number of days a database keeps its backups.
    pub fn backup_days(&self) -> u16 {
        self.backup_days.unwrap_or(DEFAULT_RETENTION_DAYS)
    }

    /// Takes the limit of the workspace, unless the file asks for more.
    pub fn meet(&mut self, backup_days: u16) {
        self.backup_days = self.backup_days.max(Some(backup_days));
    }
}

/// One resource that may fail one test, and who answers for it.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Exception {
    pub test: String,
    /// The address as the plan writes it.
    pub resource: String,
    pub owner: String,
    pub reason: String,
    /// The last day it counts, in UTC.
    ends: Datetime,
}

impl Exception {
    pub fn ends(&self) -> Option<NaiveDate> {
        match self.ends {
            Datetime {
                date: Some(date),
                time: None,
                offset: None,
            } => NaiveDate::from_ymd_opt(date.year.into(), date.month.into(), date.day.into()),
            _ => None,
        }
    }

    pub fn ended(&self, today: NaiveDate) -> bool {
        self.ends().is_none_or(|ends| ends < today)
    }

    /// The first part that is wrong, as the file writes it.
    fn wrong(&self, today: NaiveDate) -> Option<String> {
        let near = |ends: NaiveDate| (ends - today).num_days() <= MAX_EXCEPTION_DAYS;
        if !RULES.contains(&&*self.test) {
            return Some(format!("test = {:?}", self.test));
        }
        // Text in quotes is the key of one resource, and may hold a star, as a domain does.
        let mut unquoted = self.resource.split('"').step_by(2);
        if self.resource.trim().is_empty() || unquoted.any(|part| part.contains('*')) {
            return Some(format!("resource = {:?}", self.resource));
        }
        for (name, text) in [("owner", &self.owner), ("reason", &self.reason)] {
            if text.trim().is_empty() {
                return Some(format!("{name} = {text:?}"));
            }
        }
        (!self.ends().is_some_and(near)).then(|| format!("ends = {}", self.ends))
    }
}

/// The current day in UTC.
pub fn today() -> NaiveDate {
    DateTime::<Utc>::from(SystemTime::now()).date_naive()
}

/// Refuses a framework that is not known or that no test supports.
pub fn framework(key: &str) -> Result<(), Refused> {
    if !requirements::FRAMEWORKS
        .iter()
        .any(|(known, _)| *known == key)
    {
        let ours = requirements::UNTESTED_FRAMEWORKS.contains(&key);
        let problem = if ours {
            "checkNoTest"
        } else {
            "checkFramework"
        };
        return Err(Refused::with(problem, key));
    }
    if !requirements::supported(&RULES, key) {
        return Err(Refused::with("checkNoTest", key));
    }
    Ok(())
}

impl Settings {
    pub fn read(file: &Path) -> Result<Self, Refused> {
        let unread = |_| Refused::with("checkSettings", file.display().to_string());
        let mut text = String::new();
        File::open(file)
            .map_err(unread)?
            .take(MAX_BYTES + 1)
            .read_to_string(&mut text)
            .map_err(unread)?;
        if text.len() as u64 > MAX_BYTES {
            return Err(Refused::with("checkSettings", file.display().to_string()));
        }
        Self::parse(&text, today()).map_err(|refused| Refused {
            // A line number stands right behind the name.
            detail: match refused.key {
                "checkSettings" => format!("{}:{}", file.display(), refused.detail),
                _ => format!("{}: {}", file.display(), refused.detail),
            },
            ..refused
        })
    }

    fn parse(text: &str, today: NaiveDate) -> Result<Self, Refused> {
        let settings: Self = toml::from_str(text).map_err(|error| {
            let line = error
                .span()
                .and_then(|span| text.get(..span.start))
                .map_or(0, |before| before.matches('\n').count())
                + 1;
            Refused::with("checkSettings", format!("{line}: {}", error.message()))
        })?;
        for key in &settings.frameworks {
            framework(key)?;
        }
        let days = settings.limits.backup_days();
        if !(DEFAULT_RETENTION_DAYS..=MAX_BACKUP_DAYS).contains(&days) {
            return Err(Refused::with("checkBackupDays", days.to_string()));
        }
        let mut seen = HashMap::new();
        for one in &settings.exceptions {
            if let Some(wrong) = one.wrong(today) {
                let detail = format!("{} {}: {wrong}", one.test, one.resource);
                return Err(Refused::with("checkException", detail));
            }
            if let Some(first) = seen.insert((&one.test, &one.resource), one) {
                let [first, second] =
                    [first, one].map(|one| format!("{:?} until {}", one.owner, one.ends));
                let detail = format!("{} {}: {first}, {second}", one.test, one.resource);
                return Err(Refused::with("checkTwoExceptions", detail));
            }
        }
        Ok(settings)
    }
}
