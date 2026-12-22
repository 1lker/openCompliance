//! The language of a question and its answer, so nobody sends an answer in another language than
//! the customer asked in without seeing it.
//!
//! A suggestion may come from a library answer in any language. A short text ("Yes, annually.")
//! does not show its language on its own, so a question is read with the rest of its questionnaire
//! and an answer with the library question it belongs to. When that still leaves doubt, nothing is
//! said.

use whatlang::{Detector, Lang};

use super::SecurityQuestion;

/// The languages of the app and of the public Trust Center, with their code there.
const LANGUAGES: [(Lang, &str); 14] = [
    (Lang::Eng, "en"),
    (Lang::Tur, "tr"),
    (Lang::Deu, "de"),
    (Lang::Fra, "fr"),
    (Lang::Spa, "es"),
    (Lang::Ita, "it"),
    (Lang::Por, "pt"),
    (Lang::Nld, "nl"),
    (Lang::Jpn, "ja"),
    (Lang::Ind, "id"),
    (Lang::Kor, "ko"),
    (Lang::Pol, "pl"),
    (Lang::Ukr, "uk"),
    (Lang::Cmn, "zh"),
];

fn reliable(detector: &Detector, text: &str) -> Option<Lang> {
    detector
        .detect(text)
        .filter(whatlang::Info::is_reliable)
        .map(|found| found.lang())
}

/// Names the language of each answer that is not in the language of its question.
pub(super) fn mark_other_languages(questions: &mut [SecurityQuestion]) {
    if questions.iter().all(|question| question.answer.is_none()) {
        return;
    }
    let detector = Detector::with_allowlist(LANGUAGES.map(|(language, _)| language).to_vec());
    let all: Vec<&str> = questions.iter().map(|q| q.question.as_str()).collect();
    let questionnaire = reliable(&detector, &all.join("\n"));
    for question in questions {
        let Some(answer) = &question.answer else {
            continue;
        };
        let asked = reliable(&detector, &question.question).or(questionnaire);
        let answered = reliable(&detector, answer).or_else(|| {
            let title = question.source_title.as_ref()?;
            reliable(&detector, &format!("{title}\n{answer}"))
        });
        if let (Some(asked), Some(answered)) = (asked, answered)
            && asked != answered
        {
            question.answer_language = LANGUAGES
                .iter()
                .find(|(language, _)| *language == answered)
                .map(|(_, code)| (*code).to_owned());
        }
    }
}
