//! What a question asks about, whatever words or language it uses.
//!
//! `topics.json` names each topic with its words in every language the app or the public Trust
//! Center is shown in. A text is read against all languages at once, so nobody has to say which
//! language a questionnaire is in, and a Turkish question finds an English answer. It runs in the
//! server with no model and no network, and the topics two texts share are the reason a person is
//! shown for a match.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    sync::OnceLock,
};

use serde::Deserialize;
use unicode_normalization::{UnicodeNormalization, char::is_combining_mark};

/// The topics a text is about, by their ID in `topics.json`.
pub(crate) type Topics = BTreeSet<&'static str>;

/// Two texts ask the same when they share more topics than they differ in.
const SAME_QUESTION: f64 = 0.5;

#[derive(Deserialize)]
struct TopicFile {
    topics: BTreeMap<String, TopicEntry>,
    asks: BTreeMap<String, AskEntry>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TopicEntry {
    #[serde(default)]
    instead_of: Vec<String>,
    terms: BTreeMap<String, Vec<String>>,
    /// Words that name the topic in an answer only.
    #[serde(default)]
    answer: BTreeMap<String, Vec<String>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AskEntry {
    #[serde(default)]
    instead_of: Vec<String>,
    question: BTreeMap<String, Vec<String>>,
    answer: BTreeMap<String, Vec<String>>,
}

struct Term {
    topic: &'static str,
    /// Every one of these words must be in the sentence.
    words: Vec<usize>,
}

/// The words of every term, indexed by how they may sit in a text.
#[derive(Default)]
struct Lexicon {
    whole: HashMap<String, usize>,
    prefix: HashMap<String, usize>,
    /// `^word`: only as the first word of a sentence.
    first: HashMap<String, usize>,
    /// `*word` and `*word*`: the word, and whether letters may follow it.
    inside: Vec<(String, bool, usize)>,
    /// Words in a script without capitals, which is written without spaces.
    uncased: Vec<(String, usize)>,
    terms: Vec<Term>,
    /// The terms each word is part of.
    terms_of: Vec<Vec<usize>>,
    instead_of: HashMap<&'static str, Vec<String>>,
}

impl Lexicon {
    fn word(&mut self, written: &str) -> usize {
        let next = self.terms_of.len();
        let bare = written.trim_matches('*').to_owned();
        let open_end = written.ends_with('*');
        let id = if let Some(bare) = bare.strip_prefix('^') {
            *self.first.entry(bare.to_owned()).or_insert(next)
        } else if is_uncased(&bare) {
            self.uncased
                .iter()
                .find(|(word, _)| *word == bare)
                .map(|(_, id)| *id)
                .unwrap_or_else(|| push(&mut self.uncased, (bare, next), next))
        } else if written.starts_with('*') {
            self.inside
                .iter()
                .find(|(word, open, _)| *word == bare && *open == open_end)
                .map(|(_, _, id)| *id)
                .unwrap_or_else(|| push(&mut self.inside, (bare, open_end, next), next))
        } else if open_end {
            *self.prefix.entry(bare).or_insert(next)
        } else {
            *self.whole.entry(bare).or_insert(next)
        };
        if id == next {
            self.terms_of.push(Vec::new());
        }
        id
    }

    fn read(&self, sentence: &str, found: &mut Topics) {
        let mut hits: HashSet<&usize> = HashSet::new();
        let mut joined = String::new();
        for (place, word) in words(sentence).enumerate() {
            if place == 0 {
                hits.extend(self.first.get(word));
            }
            hits.extend(self.whole.get(word));
            for end in word.char_indices().map(|(at, c)| at + c.len_utf8()) {
                hits.extend(self.prefix.get(&word[..end]));
            }
            hits.extend(self.inside.iter().filter_map(|(inner, open_end, id)| {
                (if *open_end {
                    word.contains(inner.as_str())
                } else {
                    word.ends_with(inner.as_str())
                })
                .then_some(id)
            }));
            joined.push_str(word);
        }
        if is_uncased(&joined) {
            hits.extend(
                self.uncased
                    .iter()
                    .filter_map(|(word, id)| joined.contains(word.as_str()).then_some(id)),
            );
        }
        for term in hits.iter().flat_map(|id| &self.terms_of[**id]) {
            let term = &self.terms[*term];
            if term.words.iter().all(|id| hits.contains(id)) {
                found.insert(term.topic);
            }
        }
    }
}

fn push<T>(list: &mut Vec<T>, item: T, id: usize) -> usize {
    list.push(item);
    id
}

impl Lexicon {
    fn new<'a>(
        entries: impl IntoIterator<
            Item = (
                &'static str,
                &'a Vec<String>,
                &'a BTreeMap<String, Vec<String>>,
            ),
        >,
    ) -> Self {
        let mut lexicon = Self::default();
        for (topic, instead_of, terms) in entries {
            lexicon.instead_of.insert(topic, instead_of.clone());
            for written in terms.values().flatten() {
                let folded = fold(written);
                let words: Vec<usize> = folded
                    .split(|c: char| !(c.is_alphanumeric() || c == '*' || c == '^'))
                    .filter(|word| !word.is_empty())
                    .map(|word| lexicon.word(word))
                    .collect();
                let term = lexicon.terms.len();
                for word in &words {
                    lexicon.terms_of[*word].push(term);
                }
                lexicon.terms.push(Term { topic, words });
            }
        }
        lexicon
    }

    fn found(&self, text: &str) -> Topics {
        let folded = fold(text);
        let mut found = Topics::new();
        for sentence in folded.split(['.', '!', '?', ';', '。', '\n']) {
            self.read(sentence, &mut found);
        }
        let replaced: HashSet<&str> = found
            .iter()
            .flat_map(|topic| &self.instead_of[topic])
            .map(String::as_str)
            .collect();
        found.retain(|topic| !replaced.contains(topic));
        found
    }
}

struct Lexicons {
    topics: Lexicon,
    /// The words that name a topic in an answer only.
    in_answers: Lexicon,
    /// The words that ask how often, how long, how many or who.
    asks: Lexicon,
    /// The words that tell it.
    tells: Lexicon,
}

fn lexicons() -> &'static Lexicons {
    static LEXICONS: OnceLock<Lexicons> = OnceLock::new();
    LEXICONS.get_or_init(|| {
        let file: TopicFile = serde_json::from_str(include_str!("topics.json"))
            .expect("topics.json is built into the server");
        let topics: Vec<(&'static str, TopicEntry)> = file
            .topics
            .into_iter()
            .map(|(id, entry)| (&*id.leak(), entry))
            .collect();
        let asks: Vec<(&'static str, AskEntry)> = file
            .asks
            .into_iter()
            .map(|(id, entry)| (&*id.leak(), entry))
            .collect();
        let nothing = Vec::new();
        Lexicons {
            topics: Lexicon::new(topics.iter().map(|(id, e)| (*id, &e.instead_of, &e.terms))),
            in_answers: Lexicon::new(topics.iter().map(|(id, e)| (*id, &nothing, &e.answer))),
            asks: Lexicon::new(asks.iter().map(|(id, e)| (*id, &e.instead_of, &e.question))),
            tells: Lexicon::new(asks.iter().map(|(id, e)| (*id, &nothing, &e.answer))),
        }
    })
}

/// Lower case without accents, so `İhlal`, `ihlâl` and `ihlal` read the same. The voicing marks of
/// Japanese stay: they tell one letter from another.
fn fold(text: &str) -> String {
    text.to_lowercase()
        .nfkd()
        .filter(|c| !is_combining_mark(*c) || matches!(c, '\u{3099}' | '\u{309a}'))
        .nfc()
        .flat_map(|c| match c {
            'ı' => ['i', '\0'],
            'ł' => ['l', '\0'],
            'ß' => ['s', 's'],
            other => [other, '\0'],
        })
        .filter(|c| *c != '\0')
        .collect()
}

/// Whether the text holds a letter of a script that has no capitals and no spaces between words.
fn is_uncased(text: &str) -> bool {
    text.chars()
        .any(|c| c.is_alphabetic() && !c.is_lowercase() && !c.is_uppercase())
}

fn words(folded: &str) -> impl Iterator<Item = &str> {
    folded
        .split(|c: char| !c.is_alphanumeric())
        .filter(|word| !word.is_empty())
}

/// The words of a text in their order, without case, accents and punctuation.
pub(crate) fn plain(text: &str) -> String {
    words(&fold(text)).collect::<Vec<_>>().join(" ")
}

/// The topics a text is about. Empty when it names none of them.
pub(crate) fn of(text: &str) -> Topics {
    lexicons().topics.found(text)
}

/// The topics an answer names in words a question would not use: "kept for 12 months" is about
/// retention, though no question asks it that way.
pub(crate) fn named_in_answer(answer: &str) -> Topics {
    lexicons().in_answers.found(answer)
}

/// What a question wants to know about its topics: how often, how long, how many, who. Empty for
/// a question that yes or a description answers.
pub(crate) fn asked(question: &str) -> Topics {
    lexicons().asks.found(question)
}

/// What a record tells about its topics: how often, how long, how many, who. An answer to another
/// question about the same topic often does not tell what was asked: "Yes, we have a plan" does not
/// say how often the plan is tested.
pub(crate) fn told(record: &str) -> Topics {
    lexicons().tells.found(record)
}

/// The share of the topics of both texts that they have in common, from 0 to 1.
pub(crate) fn likeness(one: &Topics, other: &Topics) -> f64 {
    let shared = one.intersection(other).count();
    if shared == 0 {
        return 0.0;
    }
    shared as f64 / one.union(other).count() as f64
}

/// Whether two questions ask the same thing, going by their topics.
pub(crate) fn same_question(one: &Topics, other: &Topics) -> bool {
    likeness(one, other) > SAME_QUESTION
}

/// Whether a passage answers a question: it covers every topic asked about, and at least half of
/// what it covers was asked.
pub(crate) fn answers(question: &Topics, passage: &Topics) -> bool {
    !question.is_empty()
        && question.is_subset(passage)
        && likeness(question, passage) >= SAME_QUESTION
}

/// The different words of a text, to choose between equally good matches.
pub(crate) fn word_set(text: &str) -> HashSet<String> {
    words(&fold(text)).map(str::to_owned).collect()
}
