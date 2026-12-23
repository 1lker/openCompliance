//! The dates words of a file name. The model says which words hold a date; the server reads the
//! date from those words itself, so neither the model nor the file can make the note name another.
//! What can be read in two ways, such as 05/10/2026, is not read.

use chrono::{Days, Months, NaiveDate};

/// The month names of the interface's languages, with the short ones that are in use.
const MONTHS: [&str; 12] = [
    "january jan januar jänner janvier enero gennaio januari janeiro ocak",
    "february feb februar février fevrier febrero febbraio februari fevereiro şubat subat",
    "march mar märz mars marzo maart março mart",
    "april apr avril abril aprile nisan",
    "may mai mayo maggio mei maio mayıs mayis",
    "june jun juni juin junio giugno junho haziran",
    "july jul juli juillet julio luglio julho temmuz",
    "august aug août aout agosto augustus ağustos agustos",
    "september sep sept septembre septiembre settembre setembro eylül eylul",
    "october oct oktober okt octobre octubre ottobre outubro ekim",
    "november nov novembre noviembre novembro kasım kasim",
    "december dec dezember dez décembre decembre diciembre dicembre dezembro aralık aralik",
];
/// Endings of a day number, as in `1st` and `1er`.
const ORDINALS: [&str; 6] = ["st", "nd", "rd", "th", "er", "º"];
/// Words between a day, a month and a year, as in `5 de octubre de 2026`.
const JOINING: [&str; 5] = ["de", "del", "of", "di", "do"];
/// Words of a year that starts on a day of the organisation's own.
const FISCAL: [&str; 9] = [
    "fy",
    "fiscal",
    "fiscale",
    "financial",
    "mali",
    "exercice",
    "ejercicio",
    "geschäftsjahr",
    "boekjaar",
];
/// Those of them that mean such a year wherever they stand.
const FISCAL_ALONE: [&str; 5] = ["fy", "fiscal", "fiscale", "geschäftsjahr", "boekjaar"];
/// Words for a year that follow the others, as in `financial year` and `mali yıl`.
const YEAR_WORDS: [&str; 5] = ["year", "years", "yıl", "yıllar", "yılı"];
const YEAR_DIGITS: usize = 4;
/// A year written with two digits is one of this century.
const CENTURY: u32 = 2000;

enum Token {
    /// A number and how many digits it is written with.
    Number(u32, usize),
    Word(String),
}

/// A token, and what stands between it and the one before.
struct Held {
    token: Token,
    gap: String,
}

fn tokens(text: &str) -> Vec<Held> {
    let mut held = Vec::new();
    let mut gap = String::new();
    let mut rest = text.chars().peekable();
    while let Some(first) = rest.next() {
        let is_digit = first.is_ascii_digit();
        if !is_digit && !first.is_alphabetic() {
            gap.push(first);
            continue;
        }
        let mut run = String::from(first);
        while let Some(next) = rest.next_if(|next| {
            if is_digit {
                next.is_ascii_digit()
            } else {
                // A combining dot is left when a capital İ is lowered.
                next.is_alphabetic() || *next == '\u{307}'
            }
        }) {
            run.push(next);
        }
        let token = if is_digit {
            Token::Number(run.parse().unwrap_or(u32::MAX), run.len())
        } else {
            Token::Word(run.to_lowercase().replace('\u{307}', ""))
        };
        held.push(Held {
            token,
            gap: std::mem::take(&mut gap),
        });
    }
    held
}

#[derive(Clone, Copy)]
enum Span {
    Day(u32, u32),
    /// Whole months, from the first to the last.
    Months(u32, u32),
    /// A date that can be read in two ways.
    Unclear,
}

struct Tokens(Vec<Held>);

impl Tokens {
    fn number(&self, at: usize) -> Option<(u32, usize)> {
        match self.0.get(at)?.token {
            Token::Number(value, digits) => Some((value, digits)),
            Token::Word(_) => None,
        }
    }

    fn word(&self, at: usize) -> Option<&str> {
        match &self.0.get(at)?.token {
            Token::Word(word) => Some(word),
            Token::Number(..) => None,
        }
    }

    fn year(&self, at: usize) -> Option<u32> {
        self.number(at)
            .filter(|(_, digits)| *digits == YEAR_DIGITS)
            .map(|(year, _)| year)
    }

    fn day(&self, at: usize) -> Option<u32> {
        self.number(at)
            .filter(|(day, digits)| *digits <= 2 && (1..=31).contains(day))
            .map(|(day, _)| day)
    }

    fn month(&self, at: usize) -> Option<u32> {
        let word = self.word(at)?;
        (1..)
            .zip(MONTHS)
            .find(|(_, names)| names.split(' ').any(|name| name == word))
            .map(|(month, _)| month)
    }

    /// The place after an ending or a joining word at `at`, if one stands there.
    fn past(&self, at: usize, words: &[&str]) -> usize {
        at + usize::from(self.word(at).is_some_and(|word| words.contains(&word)))
    }

    /// Three numbers with the same mark between them.
    fn numeric(&self, at: usize) -> Option<(Option<u32>, Span, usize)> {
        let (first, digits) = self.number(at)?;
        if digits == 8 {
            let span = Span::Day(first / 100 % 100, first % 100);
            return Some((Some(first / 10_000), span, at + 1));
        }
        let (second, _) = self.number(at + 1)?;
        let (third, last_digits) = self.number(at + 2)?;
        let mark = self.0[at + 1].gap.as_str();
        if !matches!(mark, "-" | "/" | ".") || self.0[at + 2].gap != mark {
            return None;
        }
        let (year, span) = if digits == YEAR_DIGITS {
            (first, Span::Day(second, third))
        } else {
            let year = match last_digits {
                YEAR_DIGITS => third,
                2 => CENTURY + third,
                _ => return None,
            };
            let span = if mark == "." || first > 12 || first == second {
                Span::Day(second, first)
            } else if second > 12 {
                Span::Day(first, second)
            } else {
                Span::Unclear
            };
            (year, span)
        };
        Some((Some(year), span, at + 3))
    }

    /// `2026年7月1日`, also without its year or its day.
    fn japanese(&self, at: usize) -> Option<(Option<u32>, Span, usize)> {
        let is = |at: usize, sign: char| self.word(at).is_some_and(|word| word.starts_with(sign));
        let year = self.year(at).filter(|_| is(at + 1, '年'));
        let at = if year.is_some() { at + 2 } else { at };
        let month = self.day(at).filter(|_| is(at + 1, '月'))?;
        Some(match self.day(at + 2).filter(|_| is(at + 3, '日')) {
            Some(day) => (year, Span::Day(month, day), at + 4),
            None => (year, Span::Months(month, month), at + 2),
        })
    }

    /// `5 October 2026`, `October 5, 2026`, `October 2026` and their like.
    fn named(&self, at: usize) -> Option<(Option<u32>, Span, usize)> {
        let mut day = self.day(at);
        let mut next = at;
        if day.is_some() {
            next = self.past(self.past(at + 1, &ORDINALS), &JOINING);
        }
        let month = self.month(next)?;
        next += 1;
        if day.is_none() {
            day = self.day(next);
            if day.is_some() {
                next = self.past(next + 1, &ORDINALS);
            }
        }
        let after = self.past(next, &JOINING);
        let year = self.year(after);
        if year.is_some() {
            next = after + 1;
        }
        let span = day.map_or(Span::Months(month, month), |day| Span::Day(month, day));
        Some((year, span, next))
    }

    fn is_fiscal(&self) -> bool {
        (0..self.0.len()).any(|at| self.word(at).is_some_and(|word| FISCAL.contains(&word)))
    }

    /// `Q3 2026` or `2026 Q3`. A quarter of a fiscal year starts on a day the words do not say.
    fn quarter(&self, at: usize) -> Option<(Option<u32>, Span, usize)> {
        if self.word(at)? != "q" {
            return None;
        }
        let quarter = self
            .number(at + 1)
            .filter(|(quarter, digits)| *digits == 1 && (1..=4).contains(quarter))?
            .0;
        let before = at.checked_sub(1).and_then(|before| self.year(before));
        let after = self.year(at + 2);
        let next = at + 2 + usize::from(after.is_some());
        let span = if self.is_fiscal() {
            Span::Unclear
        } else {
            Span::Months(quarter * 3 - 2, quarter * 3)
        };
        Some((after.or(before), span, next))
    }
}

/// Every date and month the text names, first and last day; `None` for one that is not clear. One
/// without a year takes that of the next, as in `1 July to 30 September 2026`, or else of the last.
fn named(text: &str) -> Vec<Option<(NaiveDate, NaiveDate)>> {
    let tokens = Tokens(tokens(text));
    let mut found = Vec::new();
    let mut at = 0;
    while at < tokens.0.len() {
        let read = tokens
            .numeric(at)
            .or_else(|| tokens.japanese(at))
            .or_else(|| tokens.named(at))
            .or_else(|| tokens.quarter(at));
        match read {
            Some((year, span, next)) => {
                found.push((year, span));
                at = next;
            }
            None => at += 1,
        }
    }
    let mut following = found.iter().rev().find_map(|(year, _)| *year);
    let mut dates: Vec<_> = found
        .into_iter()
        .rev()
        .filter_map(|(year, span)| {
            following = year.or(following);
            match (following, span) {
                // `may` and `mar` are words of their own too.
                (None, Span::Months(..)) => None,
                (year, span) => Some(year.and_then(|year| days(year, span))),
            }
        })
        .collect();
    dates.reverse();
    dates
}

fn days(year: u32, span: Span) -> Option<(NaiveDate, NaiveDate)> {
    let year = i32::try_from(year).ok()?;
    match span {
        Span::Day(month, day) => NaiveDate::from_ymd_opt(year, month, day).map(|date| (date, date)),
        Span::Months(first, last) => {
            let end = NaiveDate::from_ymd_opt(year, last, 1)?
                .checked_add_months(Months::new(1))?
                .checked_sub_days(Days::new(1))?;
            Some((NaiveDate::from_ymd_opt(year, first, 1)?, end))
        }
        Span::Unclear => None,
    }
}

/// Whether the text names any date, or a month and a year in numbers, such as `10/2026`. Those are
/// not read as a period, because they can also be a version or a reference.
pub(super) fn has_date(text: &str) -> bool {
    let tokens = Tokens(tokens(text));
    let has_month_and_year = (1..tokens.0.len()).any(|at| {
        let is_month = |at| {
            tokens
                .number(at)
                .is_some_and(|(month, digits)| digits <= 2 && (1..=12).contains(&month))
        };
        matches!(tokens.0[at].gap.as_str(), "-" | "/" | ".")
            && ((is_month(at - 1) && tokens.year(at).is_some())
                || (tokens.year(at - 1).is_some() && is_month(at)))
    });
    has_month_and_year || !named(text).is_empty()
}

/// Whether the text speaks of a fiscal year, whose quarters start on days it may not say. A word
/// such as `financial` counts only beside a year, because most texts use it for other things.
pub(super) fn has_fiscal_year(text: &str) -> bool {
    let tokens = Tokens(tokens(text));
    (0..tokens.0.len()).any(|at| {
        tokens.word(at).is_some_and(|word| {
            FISCAL_ALONE.contains(&word)
                || FISCAL.contains(&word)
                    && (tokens.year(at + 1).is_some()
                        || tokens
                            .word(at + 1)
                            .is_some_and(|next| YEAR_WORDS.contains(&next)))
        })
    })
}

/// Whether the text names a quarter, as in `Q3 2026`.
pub(super) fn has_quarter(text: &str) -> bool {
    let tokens = Tokens(tokens(text));
    (0..tokens.0.len()).any(|at| tokens.quarter(at).is_some())
}

/// Whether the text names this very day.
pub(super) fn names_day(text: &str, day: NaiveDate) -> bool {
    named(text).contains(&Some((day, day)))
}

/// The days from the first to the last date the text names; `None` when one is not clear, or when
/// they do not run from the earliest to the latest.
pub(super) fn period(text: &str) -> Option<(NaiveDate, NaiveDate)> {
    let dates: Vec<_> = named(text).into_iter().collect::<Option<_>>()?;
    let (from, to) = (dates.first()?.0, dates.last()?.1);
    let is_in_order = dates
        .iter()
        .all(|(first, last)| from <= *first && *last <= to);
    is_in_order.then_some((from, to))
}
