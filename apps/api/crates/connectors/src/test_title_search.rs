//! A shipped test's title in the reader's language, and finding a test by it.
//!
//! Checks are stored under their English title, and the web app shows it in the reader's language.
//! A search therefore also has to match the wording on screen: this reads the same catalogues the
//! web app does and answers with the English titles whose translation contains the searched text.
use std::{
    collections::{BTreeMap, HashMap},
    sync::LazyLock,
};

type Titles = BTreeMap<String, String>;

macro_rules! titles {
    ($language:literal) => {
        serde_json::from_str::<Titles>(include_str!(concat!(
            "../../../../web/src/i18n/",
            $language,
            "/test-titles.json"
        )))
        .expect(concat!("test titles in ", $language))
    };
}

static ENGLISH: LazyLock<Titles> = LazyLock::new(|| titles!("en"));
static TRANSLATED: LazyLock<HashMap<&'static str, Titles>> = LazyLock::new(|| {
    HashMap::from([
        ("tr", titles!("tr")),
        ("de", titles!("de")),
        ("fr", titles!("fr")),
        ("es", titles!("es")),
        ("it", titles!("it")),
        ("pt-BR", titles!("pt-BR")),
        ("nl", titles!("nl")),
        ("ja", titles!("ja")),
    ])
});

/// One spelling for what a reader may type and what a title holds: lower case, the four Turkish
/// letters i as one (so "iam" finds "IAM" and "ilk" finds "İlk"), and a straight apostrophe for a
/// curly one.
fn folded(text: &str) -> String {
    text.replace(['İ', 'ı'], "i")
        .replace('’', "'")
        .to_lowercase()
}

/// The English titles whose wording in `language` contains `search`, ignoring case, for
/// [`starts_with_one_of`]. A pull request check ends with its number, so "Değişiklik onayı #71"
/// answers "Change approval #71". Empty for English, whose titles the query matches itself, and for
/// a language without a catalogue.
pub fn english_titles(search: Option<&str>, language: Option<&str>) -> Vec<String> {
    let (Some(search), Some(language)) = (search.map(str::trim), language) else {
        return Vec::new();
    };
    let Some(translated) = TRANSLATED.get(language).filter(|_| !search.is_empty()) else {
        return Vec::new();
    };
    let needle = folded(search);
    let numbered = needle
        .rsplit_once(" #")
        .filter(|(_, number)| number.bytes().all(|digit| digit.is_ascii_digit()));
    translated
        .iter()
        .filter_map(|(key, title)| {
            let english = ENGLISH.get(key)?;
            let title = folded(title);
            if title.contains(&needle) {
                return Some(english.clone());
            }
            let (base, number) = numbered?;
            title
                .ends_with(base)
                .then(|| format!("{english} #{number}"))
        })
        .collect()
}

/// The shipped test title `english` in `language`, also with a pull request's number after it. `None` for English, a
/// language without a catalogue and a title that is not a shipped test's.
pub fn translated(english: &str, language: &str) -> Option<String> {
    static KEYS: LazyLock<HashMap<&'static str, &'static str>> = LazyLock::new(|| {
        ENGLISH
            .iter()
            .map(|(key, title)| (title.as_str(), key.as_str()))
            .collect()
    });
    let titles = TRANSLATED.get(language)?;
    let find = |title: &str| titles.get(*KEYS.get(title)?);
    find(english).cloned().or_else(|| {
        let (base, number) = english.rsplit_once(" #")?;
        number.parse::<u64>().ok()?;
        Some(format!("{} #{number}", find(base)?))
    })
}

/// SQL condition: the check title `title` starts with one of the [`english_titles`] bound at
/// `titles`. No shipped title starts with another one, so what follows can only be the number of a
/// pull request.
pub fn starts_with_one_of(title: &str, titles: &str) -> String {
    format!("{title} ^@ ANY({titles}::text[])")
}
