//! Reads the number formats of a workbook, so that a cell says what a person sees in it: a date, a
//! time or a percentage instead of the number Excel stores.
//!
//! Only formats known for sure are read so. In any other the number stays as it is stored and is
//! marked as doubtful: it may show a unit, a sign or a rounding that the stored number lacks.

/// The day count after 31 December 9999, the last day Excel shows.
const DAYS_END: f64 = 2_958_466.0;
const DAY_SECONDS: f64 = 86_400.0;
/// The fewest decimals a percentage is read with: 99.9% in a cell that rounds it stays 99.9%.
const PERCENT_DECIMALS_MIN: usize = 2;
/// The most decimals a number format of Excel has.
const PERCENT_DECIMALS_MAX: usize = 30;

/// How a workbook stores a date: a day count, shown as a date by the style of its cell.
pub(super) struct Shown {
    /// How each cell style, in order, shows a number.
    pub(super) styles: Vec<NumberFormat>,
    pub(super) day_zero: chrono::NaiveDate,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct NumberFormat {
    kind: Kind,
    /// Zero and negative numbers have a format of their own, which is not read.
    has_sections: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    AsStored,
    /// Whether the cell shows the day, the month and the year.
    Date {
        is_whole: bool,
    },
    Time {
        /// Counts on past 24 hours instead of starting again.
        is_elapsed: bool,
        has_seconds: bool,
        /// It is written in hours and minutes, with no other sign.
        is_plain: bool,
    },
    /// With at most this many decimals.
    Percent(usize),
    Unknown,
}

/// A number as a cell shows it.
pub(super) struct Reading {
    /// None where it reads as it is stored.
    pub(super) text: Option<String>,
    /// The cell may show something else.
    pub(super) is_doubtful: bool,
}

impl Shown {
    pub(super) fn read(&self, style: Option<usize>, value: &str) -> Reading {
        let as_stored = |is_doubtful| Reading {
            text: None,
            is_doubtful,
        };
        let Some(style) = style else {
            return as_stored(false);
        };
        let Some(format) = self.styles.get(style) else {
            return as_stored(true);
        };
        let Some(number) = value
            .trim()
            .parse::<f64>()
            .ok()
            .filter(|number| number.is_finite())
        else {
            return as_stored(format.kind != Kind::AsStored && !value.trim().is_empty());
        };
        let has_own_format = format.has_sections && number <= 0.0;
        let (text, is_sure) = match format.kind {
            Kind::AsStored => (None, true),
            Kind::Unknown => (None, false),
            Kind::Date { is_whole } => (self.date(number), is_whole && number.fract() == 0.0),
            Kind::Time {
                is_elapsed,
                has_seconds,
                is_plain,
            } => time(number, is_elapsed, has_seconds).map_or((None, false), |(text, is_exact)| {
                (Some(text), is_plain && is_exact)
            }),
            Kind::Percent(decimals) => (Some(percent(number, decimals)), true),
        };
        let is_unread = text.is_none() && format.kind != Kind::AsStored;
        Reading {
            text,
            is_doubtful: !is_sure || is_unread || has_own_format,
        }
    }

    /// The ISO date a day count stands for.
    fn date(&self, days: f64) -> Option<String> {
        // A share of one day is a time, and past the year 9999 Excel shows no date.
        if !(1.0..DAYS_END).contains(&days) {
            return None;
        }
        self.day_zero
            .checked_add_days(chrono::Days::new(days as u64))
            .map(|day| day.to_string())
    }
}

/// A share of a day as hours and minutes, and whether the cell hides nothing of it.
fn time(days: f64, is_elapsed: bool, has_seconds: bool) -> Option<(String, bool)> {
    if !(0.0..DAYS_END).contains(&days) {
        return None;
    }
    let seconds = (days * DAY_SECONDS).round() as u64;
    let (hours, minutes, rest) = (seconds / 3600, seconds / 60 % 60, seconds % 60);
    let shown = if is_elapsed { hours } else { hours % 24 };
    let text = if has_seconds {
        format!("{shown}:{minutes:02}:{rest:02}")
    } else {
        format!("{shown}:{minutes:02}")
    };
    Some((text, shown == hours && (has_seconds || rest == 0)))
}

fn percent(share: f64, decimals: usize) -> String {
    let text = format!("{:.decimals$}", share * 100.0);
    let text = if text.contains('.') {
        text.trim_end_matches('0').trim_end_matches('.')
    } else {
        &text
    };
    format!("{text}%")
}

/// What stands in the format of positive numbers, taken apart.
#[derive(Default)]
struct Section {
    /// The signs that are neither text nor space, in lower case.
    signs: String,
    /// It adds text, such as a unit.
    has_text: bool,
    /// It has a condition, a currency or anything else in brackets that changes what is shown.
    has_other_brackets: bool,
    is_elapsed: bool,
    /// Another section follows.
    is_followed: bool,
}

impl Section {
    fn read(code: &str) -> Self {
        let mut section = Self::default();
        let mut characters = code.chars();
        while let Some(character) = characters.next() {
            match character {
                '"' => {
                    let text: String = characters
                        .by_ref()
                        .take_while(|character| *character != '"')
                        .collect();
                    section.has_text |= !text.trim().is_empty();
                }
                '\\' => {
                    section.has_text |= characters
                        .next()
                        .is_some_and(|escaped| !escaped.is_whitespace());
                }
                // The width of the next sign as space, and the next sign repeated.
                '_' => {
                    characters.next();
                }
                '*' => section.has_text |= characters.next().is_some_and(|fill| fill != ' '),
                '[' => {
                    let inside: String = characters
                        .by_ref()
                        .take_while(|character| *character != ']')
                        .collect();
                    section.bracket(&inside.to_ascii_lowercase());
                }
                ';' => {
                    section.is_followed = true;
                    break;
                }
                character if character.is_whitespace() => {}
                character => section.signs.extend(character.to_lowercase()),
            }
        }
        section
    }

    fn bracket(&mut self, inside: &str) {
        const COLOURS: [&str; 8] = [
            "black", "blue", "cyan", "green", "magenta", "red", "white", "yellow",
        ];
        match inside {
            "h" | "hh" => {
                self.is_elapsed = true;
                self.signs.push('h');
            }
            // A language; with a currency something stands between the two signs.
            _ if inside.starts_with("$-") || COLOURS.contains(&inside) => {}
            _ => self.has_other_brackets = true,
        }
    }

    fn kind(&self) -> Kind {
        if self.has_other_brackets {
            return Kind::Unknown;
        }
        if self.signs == "general" || self.signs == "@" {
            return if self.has_text {
                Kind::Unknown
            } else {
                Kind::AsStored
            };
        }
        let signs = self.signs.replace("am/pm", "").replace("a/p", "");
        if signs.contains(['y', 'm', 'd', 'h', 's']) {
            return self.moment(&signs);
        }
        let number = signs.strip_suffix('%');
        match plain_decimals(number.unwrap_or(&signs)) {
            Some(decimals) if !self.has_text => match number {
                Some(_) => {
                    Kind::Percent(decimals.clamp(PERCENT_DECIMALS_MIN, PERCENT_DECIMALS_MAX))
                }
                None => Kind::AsStored,
            },
            _ => Kind::Unknown,
        }
    }

    /// A date or a time. The words between its parts are left out, as in `d "de" mmmm`.
    fn moment(&self, signs: &str) -> Kind {
        let is_known = signs.chars().all(|sign| {
            matches!(
                sign,
                'y' | 'm' | 'd' | 'h' | 's' | '/' | '-' | '.' | ',' | ':'
            )
        });
        let has = |sign: char| signs.contains(sign);
        if !is_known {
            Kind::Unknown
        } else if has('y') || has('d') || !(has('h') || has('s')) {
            Kind::Date {
                is_whole: has('y') && has('m') && has('d') && !self.is_elapsed,
            }
        } else {
            Kind::Time {
                is_elapsed: self.is_elapsed,
                has_seconds: has('s'),
                is_plain: has('h') && has('m') && !self.has_text,
            }
        }
    }
}

/// The decimals of a format that only says how many digits a number has, such as `#,##0.00`.
/// One that adds zeros in front (`0000`) or counts in thousands (`0,`) is none.
fn plain_decimals(signs: &str) -> Option<usize> {
    let (whole, decimals) = signs.split_once('.').unwrap_or((signs, ""));
    let is_plain = matches!(whole, "0" | "#" | "#,##0" | "#,###" | "#,#")
        && decimals.chars().all(|sign| matches!(sign, '0' | '#' | '?'));
    is_plain.then_some(decimals.len())
}

/// How a number format of the workbook shows a number.
pub(super) fn number_format(code: &str) -> NumberFormat {
    let section = Section::read(code);
    NumberFormat {
        kind: section.kind(),
        has_sections: section.is_followed,
    }
}

/// How the number formats Excel builds in show a number. The ones left out show a currency, a
/// fraction or an exponent, or depend on the language of Excel.
pub(super) fn built_in_format(format: u32) -> NumberFormat {
    let time = |is_elapsed, has_seconds| Kind::Time {
        is_elapsed,
        has_seconds,
        is_plain: true,
    };
    let kind = match format {
        0..=4 | 37..=41 | 43 | 49 => Kind::AsStored,
        9 | 10 => Kind::Percent(PERCENT_DECIMALS_MIN),
        14 | 15 | 22 => Kind::Date { is_whole: true },
        16 | 17 | 27..=31 | 36 | 50..=54 | 57 | 58 => Kind::Date { is_whole: false },
        18 | 20 => time(false, false),
        19 | 21 => time(false, true),
        46 => time(true, true),
        _ => Kind::Unknown,
    };
    NumberFormat {
        kind,
        has_sections: false,
    }
}
