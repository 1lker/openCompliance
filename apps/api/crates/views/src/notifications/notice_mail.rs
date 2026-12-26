//! The words of the emails about work in every language of the app. How an event is told comes from the web
//! catalogues, so an email and the inbox say the same; the rest of the email is in `notice-mail.json`.

use std::{collections::HashMap, sync::LazyLock};

use chrono::{Datelike, NaiveDate};
use serde::{Deserialize, Serialize};

use open_compliance_core::{account_mail::fill, outbound_mail::UNTRANSLATED};

use crate::{devices::statements::WORK_TITLE, test_title_search};

/// The two forms the languages of the app tell apart in an email's counts.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Counted {
    one: String,
    other: String,
}

impl Counted {
    pub(super) fn of(&self, count: i64) -> String {
        let form = if count == 1 { &self.one } else { &self.other };
        fill(form, &[("count", &count.to_string())])
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct Words {
    date: String,
    months: [String; 12],
    pub(super) digest_items: Counted,
    pub(super) digest_updates: Counted,
    pub(super) join: String,
    pub(super) work: String,
    pub(super) updates: String,
    line_overdue: String,
    line_due_soon: String,
    pub(super) source_gone: String,
    pub(super) approved_changes: Counted,
    state_computer: String,
    more: String,
    pub(super) work_count: Counted,
    pub(super) update_count: Counted,
    /// What an assignment asks of its owner, by the kind of the record.
    asks: HashMap<String, String>,
    collection_subject: String,
    collection: String,
    reminder_subject: String,
    reminder_overdue_subject: String,
    reminder: String,
    reminder_overdue: String,
    mention_subject: String,
    reply_subject: String,
    proof_expiring: String,
    proof_expired: String,
    backup_overdue: String,
    signal: String,
    signal_line: String,
    signals_many: Counted,
    signals: HashMap<String, String>,
    stop: String,
    pub(super) test_subject: String,
    pub(super) test_body: String,
    pub(super) relay_subject: String,
    pub(super) relay_body: String,
    pub(super) open: String,
    pub(super) backup_guide: String,
    pub(super) choose: String,
    pub(super) turn_off: String,
    pub(super) slack_choose: String,
    pub(super) page: PageWords,
}

/// The words of the same emails as pages.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct PageWords {
    pub(super) digest_heading: Counted,
    pub(super) digest_button: String,
    pub(super) digest_work: String,
    pub(super) digest_news: String,
    pub(super) due_overdue: String,
    pub(super) due_soon: String,
    pub(super) checks_failed: Counted,
    pub(super) checks_undecided: Counted,
    pub(super) checks_button: Counted,
    pub(super) failed_list: String,
    pub(super) undecided_list: String,
    pub(super) results_failed: Counted,
    pub(super) results_undecided: Counted,
    pub(super) details: String,
    pub(super) why_checks: String,
    pub(super) why_digest: String,
    pub(super) why_notice: String,
    pub(super) stop_notices: String,
    pub(super) stop_digest: String,
    pub(super) preferences: String,
}

static WORDS: LazyLock<HashMap<String, Words>> = LazyLock::new(|| {
    serde_json::from_str(include_str!("notice-mail.json")).expect("notice email catalogue")
});

/// How each event is told, by section and key.
type Notices = HashMap<String, HashMap<String, String>>;

macro_rules! notices {
    ($($language:literal)+) => {
        HashMap::from([$((
            $language,
            serde_json::from_str(include_str!(concat!(
                "../../../../../web/src/i18n/",
                $language,
                "/notices.json"
            )))
            .expect(concat!("notices in ", $language)),
        )),+])
    };
}

static NOTICES: LazyLock<HashMap<&str, Notices>> =
    LazyLock::new(|| notices!("en" "tr" "de" "fr" "es" "it" "pt-BR" "nl" "ja"));

/// The words for `language`, English when there are none.
pub(super) fn words(language: &str) -> &'static Words {
    WORDS.get(language).unwrap_or(&WORDS[UNTRANSLATED])
}

impl Words {
    /// `3 Dec 2026`, as the language writes it.
    pub(super) fn date(&self, day: NaiveDate) -> String {
        fill(
            &self.date,
            &[
                ("day", &day.day().to_string()),
                ("month", &self.months[day.month0() as usize]),
                ("year", &day.year().to_string()),
            ],
        )
    }

    pub(super) fn more(&self, count: i64) -> String {
        fill(&self.more, &[("count", &count.to_string())])
    }

    /// A piece of due work with its state and its last day.
    pub(super) fn due_line(&self, title: &str, due_on: NaiveDate, overdue: bool) -> String {
        let line = if overdue {
            &self.line_overdue
        } else {
            &self.line_due_soon
        };
        fill(line, &[("title", title), ("date", &self.date(due_on))])
    }

    /// The title of a piece of due work: a text of the product in this language, a record's own as it is.
    pub(super) fn work_title(&self, title: &str, language: &str) -> String {
        if title == WORK_TITLE {
            return self.state_computer.clone();
        }
        test_title_search::translated(title, language).unwrap_or_else(|| title.to_owned())
    }

    /// The state and the last day of a piece of due work, without its title.
    pub(super) fn due_detail(&self, due_on: NaiveDate, overdue: bool) -> String {
        let detail = if overdue {
            &self.page.due_overdue
        } else {
            &self.page.due_soon
        };
        fill(detail, &[("date", &self.date(due_on))])
    }

    /// What the assignment of a record of kind `of` asks of its owner.
    pub(super) fn ask(&self, of: &str) -> Option<String> {
        self.asks.get(of).cloned()
    }

    /// `text` as a sentence. A text or a title at its end may bring its own full stop.
    pub(super) fn sentence(&self, text: &str) -> String {
        if text.ends_with(['.', '。', '!', '?']) {
            text.to_owned()
        } else {
            format!("{text}{}", self.stop)
        }
    }
}

/// What a message says, kept apart from its English sentence so an email can say it in the reader's language.
/// `key` names the words; the rest fills their places.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Said {
    pub(super) key: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) title: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) author: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) provider: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) domain: Option<String>,
    /// The kind of change in a vendor's public signals.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) signal: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) count: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) revision: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) date: Option<NaiveDate>,
}

impl Said {
    pub(super) fn new(key: impl Into<String>) -> Self {
        Self {
            key: key.into(),
            ..Self::default()
        }
    }

    pub(super) fn about(key: impl Into<String>, title: &str) -> Self {
        Self {
            title: Some(title.to_owned()),
            ..Self::new(key)
        }
    }

    /// The text in `language`, or `None` when this version has no words for it: a stored message may be older or
    /// newer than the words.
    pub(super) fn text(&self, language: &str) -> Option<String> {
        let text = self.fill(self.template(language)?, language)?;
        let consequence = self
            .key
            .strip_prefix("headline.")
            .and_then(|kind| NOTICES.get(language)?.get("consequence")?.get(kind));
        Some(match consequence {
            Some(consequence) if language == "ja" => format!("{text}。{consequence}"),
            Some(consequence) => format!("{text}. {consequence}"),
            None => text,
        })
    }

    /// The text for a subject line, which is shorter for some events.
    pub(super) fn subject(&self, language: &str) -> Option<String> {
        let words = WORDS.get(language)?;
        let short = match self.key.as_str() {
            "collection" => &words.collection_subject,
            "reminder" => &words.reminder_subject,
            "reminder_overdue" => &words.reminder_overdue_subject,
            "headline.trust_center_proof_expiring" => &words.proof_expiring,
            "headline.trust_center_proof_expired" => &words.proof_expired,
            "headline.backup_overdue" => &words.backup_overdue,
            key if key.starts_with("mention.") => &words.mention_subject,
            key if key.starts_with("reply.") => &words.reply_subject,
            _ => return self.text(language),
        };
        self.fill(short, language)
    }

    /// Whether the title is a test's, which the app ships in every language.
    fn is_about_a_test(&self) -> bool {
        matches!(
            self.key.as_str(),
            "headline.check_failed" | "headline.check_undecided" | "mention.test" | "reply.test"
        )
    }

    fn template(&self, language: &str) -> Option<&'static str> {
        let words = WORDS.get(language)?;
        Some(match self.key.as_str() {
            "collection" => &words.collection,
            "reminder" => &words.reminder,
            "reminder_overdue" => &words.reminder_overdue,
            "signal" => &words.signal,
            "signal_line" => &words.signal_line,
            key => {
                let (section, key) = key.split_once('.')?;
                let section = NOTICES.get(language)?.get(section)?;
                let form = if self.count == Some(1) {
                    "one"
                } else {
                    "other"
                };
                section
                    .get(key)
                    .or_else(|| section.get(&format!("{key}_{form}")))?
            }
        })
    }

    fn fill(&self, template: &str, language: &str) -> Option<String> {
        let words = WORDS.get(language)?;
        let count = self.count.map(|count| count.to_string());
        let revision = self.revision.map(|revision| revision.to_string());
        let date = self.date.map(|date| words.date(date));
        let title = self.title.as_ref().map(|title| {
            Some(title)
                .filter(|_| self.is_about_a_test())
                .and_then(|title| test_title_search::translated(title, language))
                .unwrap_or_else(|| title.clone())
        });
        let signal = match (&self.signal, self.count) {
            (Some(kind), _) => words.signals.get(kind).cloned(),
            (None, Some(count)) => Some(words.signals_many.of(count)),
            (None, None) => None,
        };
        let values: Vec<(&str, &str)> = [
            ("title", &title),
            ("author", &self.author),
            ("provider", &self.provider),
            ("domain", &self.domain),
            ("signal", &signal),
            ("count", &count),
            ("value", &count),
            ("revision", &revision),
            ("date", &date),
        ]
        .into_iter()
        .filter_map(|(name, value)| Some((name, value.as_deref()?)))
        .collect();
        // `fill` needs a value for every place.
        template
            .split("{{")
            .skip(1)
            .all(|part| {
                values
                    .iter()
                    .any(|(name, _)| part.split("}}").next() == Some(name))
            })
            .then(|| fill(template, &values))
    }
}
