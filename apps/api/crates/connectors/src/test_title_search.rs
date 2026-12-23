//! Finding a shipped test by the title the reader sees.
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

/// Lower case as the reader's language writes it: Turkish pairs I with ı and İ with i.
fn folded(text: &str, language: &str) -> String {
    if language == "tr" {
        text.replace('I', "ı").replace('İ', "i").to_lowercase()
    } else {
        text.to_lowercase()
    }
}

/// The English titles whose wording in `language` contains `search`, ignoring case. A pull request
/// check ends with its number, so "Değişiklik onayı #712" answers "Change approval #712". Empty for
/// English, whose titles the query matches itself, and for a language without a catalogue.
pub fn english_titles(search: Option<&str>, language: Option<&str>) -> Vec<String> {
    let (Some(search), Some(language)) = (search, language) else {
        return Vec::new();
    };
    let Some(translated) = TRANSLATED.get(language) else {
        return Vec::new();
    };
    let needle = folded(search, language);
    let numbered = needle.rsplit_once(" #").filter(|(_, number)| {
        !number.is_empty() && number.bytes().all(|digit| digit.is_ascii_digit())
    });
    translated
        .iter()
        .filter_map(|(key, title)| {
            let english = ENGLISH.get(key)?;
            let title = folded(title, language);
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

/// SQL condition: the check title `title` is one of the [`english_titles`] bound at `titles`, with
/// or without the pull request number behind it.
pub fn title_is_one_of(title: &str, titles: &str) -> String {
    format!("({title} = ANY({titles}) OR regexp_replace({title}, ' #[0-9]+$', '') = ANY({titles}))")
}
