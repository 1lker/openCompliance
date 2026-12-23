//! Finds the form fields a customer's PDF asks to have answered, and writes approved answers into
//! them.
//!
//! Only a PDF with form fields (ISO 32000-1, 12.7) is read: nothing is guessed from its text or
//! its pictures. A field is a question when its tooltip, or else its name, says something; what
//! stands beside it on the page is not read. The answers are appended as an incremental update
//! (7.5.6), so the customer's file stays byte for byte at the start. What was written is read back
//! and every field compared before the file is handed out.
//!
//! The file is untrusted, so all of this runs in a child process with the limits of
//! [`pdf_process`]. A file that could act on its own, or that a change would break (a signed one),
//! is read for its questions only.

use std::collections::{BTreeMap, HashMap, HashSet};

use lopdf::{
    Dictionary, Document, IncrementalDocument, Object, ObjectId, decode_text_string, text_string,
    xref::XrefRecovery,
};
use open_compliance_core::evidence_store::MAX_OBJECT_BYTES;
use serde::{Deserialize, Serialize};

use super::{
    parse::{ParseFailure, is_answer_label, is_theirs_label, text as question_text},
    workbook::{
        AnswerPlace, Asked, CHOICES_BYTES_MAX, Filling, shortened, storable, trial, usable,
    },
};
use crate::{
    limits::TEXT_MAX,
    pdf_guard,
    pdf_load::{load_in_child, pages},
    pdf_process::{self, STAMP_TIME, Unstampable},
};

mod draw;
mod safety;

/// The argument that runs the API's program as one read or one fill of a questionnaire's form.
pub const FORM_COMMAND: &str = "questionnaire-pdf";
/// Most fields read, and how deep they may be nested.
const FIELDS_MAX: usize = 5_000;
const DEPTH_MAX: usize = 32;
/// Most widgets of one form, over all its fields.
const WIDGETS_MAX: usize = 20_000;
/// Most widgets of a field an answer goes into: the answer is drawn in each of them.
const ANSWER_WIDGETS_MAX: usize = 100;
/// The room a returned file keeps for the letters of its answers, which the trial does not know.
const LETTERS_ROOM: usize = 2 * 1024 * 1024;
/// The longest full name of a field an answer goes into.
const NAME_MAX: usize = 1_000;
/// The fewest words of a tick box's label that make it a question and not one of its answers.
const TICK_BOX_WORDS_MIN: usize = 3;
/// Fields whose tops are this close, in points, stand in one row.
const ROW_HEIGHT: f32 = 6.0;

/// Field flags (ISO 32000-1, tables 221, 226, 228 and 230), by bit from 0.
const READ_ONLY: i64 = 1;
const MULTI_LINE: i64 = 1 << 12;
const PASSWORD: i64 = 1 << 13;
const PUSH_BUTTON: i64 = 1 << 16;
const COMBO: i64 = 1 << 17;
const FILE_SELECT: i64 = 1 << 20;
const COMB: i64 = 1 << 24;
const RICH_TEXT: i64 = 1 << 25;
/// Annotation flags (table 165) that keep a widget off the screen: hidden and no view.
const NOT_SHOWN: i64 = 1 << 1 | 1 << 5;

/// The state of a button that is not chosen.
const OFF: &[u8] = b"Off";

/// What the child is asked to do.
#[derive(Deserialize, Serialize)]
enum Job {
    Read,
    Fill(Vec<Filling>),
}

/// A field that asks something.
#[derive(Debug, Deserialize, Serialize)]
pub struct FormQuestion {
    pub question: String,
    pub asked: Asked,
}

/// What a PDF's form asks, in reading order.
#[derive(Debug, Deserialize, Serialize)]
pub struct Form {
    pub questions: Vec<FormQuestion>,
    /// Fields a person can fill in that do not say what they ask.
    pub unnamed: usize,
    /// Whether the file can be given back with the answers.
    pub is_returnable: bool,
}

/// Whether the file is a PDF rather than a workbook or text.
pub fn is_pdf(bytes: &[u8]) -> bool {
    bytes.starts_with(b"%PDF-")
}

/// Reads the form of a PDF in a child process.
pub async fn read(bytes: Vec<u8>) -> Result<Form, Unstampable> {
    let reply = run(Job::Read, bytes).await?;
    serde_json::from_slice(&reply).map_err(|_| Unstampable::Unreadable)
}

/// The PDF with the answers in their fields, written in a child process.
pub(super) async fn fill(bytes: Vec<u8>, answers: Vec<Filling>) -> Option<Vec<u8>> {
    run(Job::Fill(answers), bytes).await.ok()
}

async fn run(job: Job, bytes: Vec<u8>) -> Result<Vec<u8>, Unstampable> {
    pdf_guard::check_header(&bytes, MAX_OBJECT_BYTES)?;
    let job = serde_json::to_string(&job).map_err(|_| Unstampable::Unreadable)?;
    // Waiting for a slot takes as long as the command itself may.
    let slot = tokio::time::timeout(STAMP_TIME, pdf_process::reserve())
        .await
        .map_err(|_| Unstampable::Stopped)?;
    // The slot stays taken until the child ends, also when the request is gone.
    tokio::spawn(async move {
        let _slot = slot;
        pdf_process::run(FORM_COMMAND, &job, &bytes).await
    })
    .await
    .unwrap_or(Err(Unstampable::Stopped))
}

/// CLI entry only. The shared command installs its limits before it reads any input.
pub fn form_command() -> i32 {
    pdf_process::run_command(process)
}

fn process(pdf: &[u8], job: &str) -> Result<Vec<u8>, Unstampable> {
    if pdf.len() > MAX_OBJECT_BYTES {
        return Err(Unstampable::TooLarge);
    }
    match serde_json::from_str(job).map_err(|_| Unstampable::Unreadable)? {
        Job::Read => serde_json::to_vec(&read_form(pdf)?).map_err(|_| Unstampable::Unreadable),
        Job::Fill(answers) => write(pdf, answers),
    }
}

/// How a field is filled in.
#[derive(Clone, Debug, PartialEq)]
enum Kind {
    Text {
        is_multi_line: bool,
    },
    /// A dropdown: what is stored for each option, and what it shows.
    Dropdown(Vec<(Vec<u8>, String)>),
    /// Buttons of which one is chosen: the state of each choice, and what it says.
    Buttons(Vec<(Vec<u8>, String)>),
    /// A person can fill it in, but no answer goes into it from here.
    Other,
    /// A single tick box, which may be a question or one of the answers to one.
    TickBox,
    /// Nothing to answer: a signature, a push button, or a field nobody can change.
    Nothing,
}

/// One place a field shows on a page.
#[derive(Clone, Debug)]
struct Widget {
    id: ObjectId,
    /// The page, from 1, and `None` when no page shows it.
    page: Option<u32>,
    /// Left, bottom, right and top.
    area: [f32; 4],
    is_shown: bool,
    /// The states of a button besides off.
    states: Vec<Vec<u8>>,
    state: Vec<u8>,
    tooltip: Option<String>,
}

/// A field that holds a value, with what it inherits.
#[derive(Clone, Debug)]
struct Field {
    id: ObjectId,
    name: String,
    own_name: String,
    tooltip: Option<String>,
    kind: Kind,
    /// What it holds, as text; `None` when it holds nothing.
    value: Option<String>,
    max_length: Option<u32>,
    style: draw::Style,
    widgets: Vec<Widget>,
    is_signed: bool,
}

impl Field {
    /// Where it stands first on the pages a person sees.
    fn first(&self) -> Option<(u32, [f32; 4])> {
        self.widgets
            .iter()
            .filter(|widget| widget.is_shown)
            .filter_map(|widget| Some((widget.page?, widget.area)))
            .min_by(|a, b| {
                order(*a)
                    .partial_cmp(&order(*b))
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
    }

    /// The question it asks: its tooltip, or else its name when that is a phrase.
    fn question(&self) -> Option<String> {
        let shared = || {
            let mut tooltips = self.widgets.iter().map(|widget| widget.tooltip.as_ref());
            let first = tooltips.next()??;
            tooltips.all(|other| other == Some(first)).then_some(first)
        };
        let tooltip = self
            .tooltip
            .as_ref()
            .or_else(shared)
            .and_then(|text| label(text));
        let question = tooltip.or_else(|| {
            // Forms number the fields that would otherwise share a name: "Your answer_2".
            let name = self.own_name.trim_end_matches(char::is_numeric);
            let name = name.strip_suffix('_').unwrap_or(&self.own_name);
            label(name).filter(|name| name.contains(char::is_whitespace))
        })?;
        let is_question =
            self.kind != Kind::TickBox || question.split_whitespace().count() >= TICK_BOX_WORDS_MIN;
        is_question.then_some(question)
    }

    /// The choices it offers, and whether an answer can go into it at all.
    fn choices(&self) -> Option<Vec<String>> {
        match &self.kind {
            Kind::Text { .. } => Some(Vec::new()),
            Kind::Dropdown(options) | Kind::Buttons(options) => {
                usable(options.iter().map(|(_, shown)| shown))
            }
            Kind::Other | Kind::TickBox | Kind::Nothing => None,
        }
    }
}

/// Pages from the first, on each from the top, and in a row from the left.
fn order((page, [left, _, _, top]): (u32, [f32; 4])) -> (u32, f32, f32) {
    (page, -(top / ROW_HEIGHT).round(), left)
}

/// Words form editors give fields by themselves, which ask nothing.
const EDITOR_WORDS: &[&str] = &[
    "text",
    "field",
    "textfield",
    "textbox",
    "check",
    "checkbox",
    "box",
    "radio",
    "button",
    "combo",
    "combobox",
    "list",
    "listbox",
    "dropdown",
    "drop",
    "down",
    "group",
    "choice",
    "option",
    "input",
    "untitled",
    "undefined",
    "unnamed",
    "form",
    "page",
    "fill",
    "row",
    "column",
    "cell",
    "line",
];

/// Whether a text holds only numbers and the words a form editor gives by itself.
fn says_nothing(text: &str) -> bool {
    text.to_lowercase()
        .split(|character: char| !character.is_alphabetic())
        .filter(|word| !word.is_empty())
        .all(|word| EDITOR_WORDS.contains(&word))
}

/// A tooltip or a name in one line, when it says what is asked.
fn label(text: &str) -> Option<String> {
    let text = storable(text)
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    (!says_nothing(&text) && !is_answer_label(&text)).then_some(text)
}

fn read_form(pdf: &[u8]) -> Result<Form, Unstampable> {
    let document = open(pdf)?;
    let fields = fields(&document)?;
    let mut is_returnable = is_returnable(pdf, &document, &fields);
    drop(document);
    let mut names: HashMap<&str, usize> = HashMap::new();
    for field in &fields {
        *names.entry(&field.name).or_default() += 1;
    }
    let mut found = Vec::new();
    let (mut unnamed, mut choice_bytes) = (0, 0);
    for field in &fields {
        let Some(first) = field.first() else { continue };
        if field.kind == Kind::Nothing {
            continue;
        }
        let Some(question) = field.question() else {
            // A tick box without a question of its own is one of the answers to one, so it counts too.
            unnamed += 1;
            continue;
        };
        let is_ours = !is_theirs_label(&question)
            && names[field.name.as_str()] == 1
            && !field.name.is_empty()
            && field.name.chars().count() <= NAME_MAX
            && storable(&field.name) == field.name
            && field.max_length != Some(0)
            && field.widgets.len() <= ANSWER_WIDGETS_MAX;
        let mut asked = Asked::default();
        if is_ours && let Some(choices) = field.choices() {
            choice_bytes += choices.iter().map(String::len).sum::<usize>();
            if choice_bytes <= CHOICES_BYTES_MAX {
                asked = Asked {
                    place: Some(AnswerPlace::Field {
                        name: field.name.clone(),
                        page: first.0,
                        max_length: field.max_length.filter(|_| choices.is_empty()),
                        replaces: held(field).map(|text| shortened(&text)),
                    }),
                    choices,
                };
            }
        }
        found.push((order(first), FormQuestion { question, asked }));
    }
    found.sort_by(|(a, _), (b, _)| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let questions: Vec<_> = found.into_iter().map(|(_, question)| question).collect();
    let asked: Vec<_> = questions
        .iter()
        .map(|question| question.asked.clone())
        .collect();
    if is_returnable && asked.iter().any(|asked| asked.place.is_some()) {
        is_returnable = write(pdf, trial(&asked))
            .is_ok_and(|filled| filled.len() + LETTERS_ROOM <= MAX_OBJECT_BYTES);
    }
    Ok(Form {
        questions,
        unnamed,
        is_returnable,
    })
}

/// What a field shows now, when that is something.
fn held(field: &Field) -> Option<String> {
    let value = field.value.as_ref()?;
    let shown = match &field.kind {
        Kind::Dropdown(options) | Kind::Buttons(options) => options
            .iter()
            .find(|(stored, _)| decoded(stored) == *value)
            .map_or(value, |(_, shown)| shown),
        _ => value,
    };
    let shown = storable(shown);
    (!shown.trim().is_empty()).then_some(shown)
}

/// The questions as an upload keeps them, or why there are none.
pub(super) fn questions(form: &Form) -> Result<Vec<String>, ParseFailure> {
    if form.questions.is_empty() {
        return Err(ParseFailure::NoQuestions);
    }
    form.questions
        .iter()
        .map(|found| question_text(&found.question, TEXT_MAX)?.ok_or(ParseFailure::NoQuestions))
        .collect()
}

fn open(pdf: &[u8]) -> Result<Document, Unstampable> {
    let document = load_in_child(pdf)?;
    // lopdf opens a file encrypted for an empty password, and a copy must keep its protection.
    if document.is_encrypted() || document.was_encrypted() {
        return Err(Unstampable::Encrypted);
    }
    Ok(document)
}

/// Whether the file may be kept, changed and given back: nothing in it acts on its own, nobody
/// signed it, and an update can point back to its cross-reference table.
fn is_returnable(pdf: &[u8], document: &Document, fields: &[Field]) -> bool {
    document.xref_recovery != Some(XrefRecovery::Reconstructed)
        && fields.iter().all(|field| !field.is_signed)
        && safety::is_inert(pdf, document)
}

/// What a field passes on to those below it.
#[derive(Clone, Default)]
struct Inherited<'a> {
    name: String,
    kind: Option<&'a [u8]>,
    flags: i64,
    value: Option<&'a Object>,
    options: Option<&'a Object>,
    max_length: Option<i64>,
    appearance: Option<&'a [u8]>,
    alignment: i64,
}

struct Reader<'a> {
    document: &'a Document,
    /// The page of each annotation, from 1.
    shown_on: HashMap<ObjectId, u32>,
    seen: HashSet<ObjectId>,
    widgets: usize,
    fields: Vec<Field>,
}

/// Every field of the form that holds a value, in the form's own order.
fn fields(document: &Document) -> Result<Vec<Field>, Unstampable> {
    let mut shown_on = HashMap::new();
    for (number, page) in (1..).zip(pages(document)?) {
        let Ok(annotations) = document
            .get_dictionary(page)?
            .get_deref(b"Annots", document)
        else {
            continue;
        };
        for annotation in annotations.as_array().into_iter().flatten() {
            if let Ok(id) = annotation.as_reference() {
                shown_on.entry(id).or_insert(number);
                if shown_on.len() > MAX_OBJECT_BYTES / size_of::<ObjectId>() {
                    return Err(Unstampable::TooLarge);
                }
            }
        }
    }
    let Ok(form) = document
        .catalog()?
        .get_deref(b"AcroForm", document)
        .and_then(Object::as_dict)
    else {
        return Ok(Vec::new());
    };
    let mut reader = Reader {
        document,
        shown_on,
        seen: HashSet::new(),
        widgets: 0,
        fields: Vec::new(),
    };
    let top = Inherited {
        appearance: reader.string(form, b"DA"),
        alignment: reader.number(form, b"Q").unwrap_or(0),
        ..Inherited::default()
    };
    for id in reader.kids(form, b"Fields") {
        reader.walk(id, &top, 0)?;
    }
    Ok(reader.fields)
}

impl<'a> Reader<'a> {
    fn get(&self, dictionary: &'a Dictionary, key: &[u8]) -> Option<&'a Object> {
        dictionary.get_deref(key, self.document).ok()
    }

    fn number(&self, dictionary: &'a Dictionary, key: &[u8]) -> Option<i64> {
        self.get(dictionary, key)?.as_i64().ok()
    }

    fn string(&self, dictionary: &'a Dictionary, key: &[u8]) -> Option<&'a [u8]> {
        self.get(dictionary, key)?.as_str().ok()
    }

    fn text(&self, dictionary: &'a Dictionary, key: &[u8]) -> Option<String> {
        decode_text_string(self.get(dictionary, key)?).ok()
    }

    fn kids(&self, dictionary: &'a Dictionary, key: &[u8]) -> Vec<ObjectId> {
        self.get(dictionary, key)
            .and_then(|kids| kids.as_array().ok())
            .into_iter()
            .flatten()
            .filter_map(|kid| kid.as_reference().ok())
            .collect()
    }

    fn walk(
        &mut self,
        id: ObjectId,
        above: &Inherited<'a>,
        depth: usize,
    ) -> Result<(), Unstampable> {
        if depth > DEPTH_MAX || self.fields.len() >= FIELDS_MAX {
            return Err(Unstampable::TooLarge);
        }
        if !self.seen.insert(id) {
            return Ok(());
        }
        let Ok(node) = self.document.get_dictionary(id) else {
            return Ok(());
        };
        let own_name = self.text(node, b"T");
        let mut here = above.clone();
        if let Some(own) = &own_name {
            // A name as long as this is refused later; the parts of a deep tree must not add up.
            if here.name.len() + own.len() > MAX_OBJECT_BYTES / FIELDS_MAX {
                return Err(Unstampable::TooLarge);
            }
            if !here.name.is_empty() {
                here.name.push('.');
            }
            here.name.push_str(own);
        }
        here.kind = self
            .get(node, b"FT")
            .and_then(|kind| kind.as_name().ok())
            .or(here.kind);
        here.flags = self.number(node, b"Ff").unwrap_or(here.flags);
        here.value = self.get(node, b"V").or(here.value);
        here.options = self.get(node, b"Opt").or(here.options);
        here.max_length = self.number(node, b"MaxLen").or(here.max_length);
        here.appearance = self.string(node, b"DA").or(here.appearance);
        here.alignment = self.number(node, b"Q").unwrap_or(here.alignment);

        let kids = self.kids(node, b"Kids");
        let (below, widgets): (Vec<ObjectId>, Vec<ObjectId>) = kids.iter().partition(|kid| {
            self.document
                .get_dictionary(**kid)
                .is_ok_and(|kid| kid.has(b"T"))
        });
        if !below.is_empty() {
            for kid in below {
                self.walk(kid, &here, depth + 1)?;
            }
            return Ok(());
        }
        let ids = if node.has(b"Kids") { widgets } else { vec![id] };
        self.widgets += ids.len();
        if self.widgets > WIDGETS_MAX {
            return Err(Unstampable::TooLarge);
        }
        let widgets: Vec<Widget> = ids
            .into_iter()
            .filter_map(|widget| self.widget(widget, widget != id))
            .collect();
        let kind = self.kind(&here, &widgets);
        self.fields.push(Field {
            id,
            own_name: own_name.unwrap_or_default(),
            tooltip: self.text(node, b"TU"),
            value: here.value.and_then(|value| self.value(value)),
            max_length: here
                .max_length
                .map(|most| u32::try_from(most.max(0)).unwrap_or(u32::MAX)),
            style: draw::Style::read(
                here.appearance.unwrap_or_default(),
                here.alignment,
                matches!(
                    kind,
                    Kind::Text {
                        is_multi_line: true
                    }
                ),
            ),
            is_signed: here.kind == Some(b"Sig") && here.value.is_some(),
            name: here.name,
            kind,
            widgets,
        });
        Ok(())
    }

    fn widget(&self, id: ObjectId, is_kid: bool) -> Option<Widget> {
        let widget = self.document.get_dictionary(id).ok()?;
        let area = draw::area(self.document, widget);
        let normal = self
            .get(widget, b"AP")
            .and_then(|looks| looks.as_dict().ok())
            .and_then(|looks| self.get(looks, b"N"));
        // One look for every state is a stream, and a look for each a dictionary.
        let states = match normal {
            Some(Object::Dictionary(states)) => states
                .iter()
                .map(|(state, _)| state.clone())
                .filter(|state| state != OFF)
                .collect(),
            _ => Vec::new(),
        };
        let page = self.shown_on.get(&id).copied();
        let flags = self.number(widget, b"F").unwrap_or(0);
        Some(Widget {
            id,
            page,
            is_shown: page.is_some() && area.is_some() && flags & NOT_SHOWN == 0,
            area: area.unwrap_or_default(),
            states,
            state: self
                .get(widget, b"AS")
                .and_then(|state| state.as_name().ok())
                .unwrap_or(OFF)
                .to_vec(),
            tooltip: self.text(widget, b"TU").filter(|_| is_kid),
        })
    }

    /// A field's value as text: a text, the name of a state, or the first of several choices.
    fn value(&self, value: &'a Object) -> Option<String> {
        match value {
            Object::String(..) => decode_text_string(value).ok(),
            Object::Name(state) => Some(decoded(state)),
            Object::Array(chosen) => {
                let first = self.document.dereference(chosen.first()?).ok()?.1;
                decode_text_string(first).ok()
            }
            Object::Stream(text) => {
                let text = text.get_plain_content_with_limit(MAX_OBJECT_BYTES).ok()?;
                decode_text_string(&Object::string_literal(text)).ok()
            }
            _ => None,
        }
    }

    fn kind(&self, field: &Inherited<'a>, widgets: &[Widget]) -> Kind {
        let has = |flag: i64| field.flags & flag != 0;
        if has(READ_ONLY) {
            return Kind::Nothing;
        }
        match field.kind {
            Some(b"Tx") if has(PASSWORD) || has(FILE_SELECT) || has(COMB) || has(RICH_TEXT) => {
                Kind::Other
            }
            Some(b"Tx") => Kind::Text {
                is_multi_line: has(MULTI_LINE),
            },
            Some(b"Ch") if has(COMBO) => self.options(field).map_or(Kind::Other, Kind::Dropdown),
            Some(b"Ch") => Kind::Other,
            Some(b"Btn") if has(PUSH_BUTTON) => Kind::Nothing,
            Some(b"Btn") if widgets.len() > 1 => self
                .buttons(field, widgets)
                .map_or(Kind::Other, Kind::Buttons),
            Some(b"Btn") => Kind::TickBox,
            _ => Kind::Nothing,
        }
    }

    /// A dropdown's options: a text that is stored and shown, or a pair of both.
    fn options(&self, field: &Inherited<'a>) -> Option<Vec<(Vec<u8>, String)>> {
        let mut options: Vec<(Vec<u8>, String)> = Vec::new();
        for option in field.options?.as_array().ok()? {
            let option = self.document.dereference(option).ok()?.1;
            let (stored, shown) = match option {
                Object::Array(pair) => {
                    let part = |at: usize| Some(self.document.dereference(pair.get(at)?).ok()?.1);
                    (part(0)?, part(1)?)
                }
                text => (text, text),
            };
            let shown = storable(&decode_text_string(shown).ok()?).trim().to_owned();
            // A value that can't be read could not be compared once it is written.
            decode_text_string(stored).ok()?;
            let stored = stored.as_str().ok()?.to_vec();
            // Two options that look alike but store something else can't be told apart.
            if options
                .iter()
                .any(|(other, text)| *text == shown && *other != stored)
            {
                return None;
            }
            options.push((stored, shown));
        }
        Some(options)
    }

    /// The choices of a group of buttons, or `None` when a button has no state of its own or
    /// nothing says what each one means.
    fn buttons(&self, field: &Inherited<'a>, widgets: &[Widget]) -> Option<Vec<(Vec<u8>, String)>> {
        let states: Vec<&Vec<u8>> = widgets
            .iter()
            .map(|widget| match widget.states.as_slice() {
                [state] if widget.is_shown => Some(state),
                _ => None,
            })
            .collect::<Option<_>>()?;
        let named = || {
            let options = field.options?.as_array().ok()?;
            (options.len() == widgets.len()).then_some(())?;
            options
                .iter()
                .map(|option| {
                    let option = self.document.dereference(option).ok()?.1;
                    decode_text_string(option).ok()
                })
                .collect::<Option<Vec<_>>>()
        };
        let by_state = || Some(states.iter().map(|state| decoded(state)).collect());
        let by_tooltip = || {
            widgets
                .iter()
                .map(|widget| widget.tooltip.clone())
                .collect()
        };
        let sources: [&dyn Fn() -> Option<Vec<String>>; 3] = [&named, &by_state, &by_tooltip];
        sources.iter().find_map(|source| {
            let mut choices: Vec<(Vec<u8>, String)> = Vec::new();
            for (state, shown) in states.iter().zip(source()?) {
                let shown = storable(&shown).trim().to_owned();
                if says_nothing(&shown) {
                    return None;
                }
                match choices
                    .iter()
                    .find(|(other, text)| other == *state || *text == shown)
                {
                    Some((other, text)) if other == *state && *text == shown => {}
                    Some(_) => return None,
                    None => choices.push(((*state).clone(), shown)),
                }
            }
            (choices.len() > 1).then_some(choices)
        })
    }
}

/// A name or a stored text as a person reads it.
fn decoded(bytes: &[u8]) -> String {
    match std::str::from_utf8(bytes) {
        Ok(text) => text.to_owned(),
        Err(_) => decode_text_string(&Object::string_literal(bytes)).unwrap_or_default(),
    }
}

/// What one field gets.
enum Content {
    Text(String),
    /// A dropdown's option: what is stored, its place in the list, and what it shows.
    Option(Vec<u8>, i64, String),
    State(Vec<u8>),
}

impl Content {
    fn of(field: &Field, filling: Filling) -> Option<Self> {
        let Filling { choice, answer, .. } = filling;
        match &field.kind {
            Kind::Text { is_multi_line } => {
                let text = storable(&answer);
                let text = if *is_multi_line {
                    text
                } else {
                    // A field of one line shows no line break.
                    text.split('\n')
                        .map(str::trim)
                        .collect::<Vec<_>>()
                        .join(" ")
                };
                field
                    .max_length
                    .is_none_or(|most| text.chars().count() <= most as usize)
                    .then_some(Self::Text(text))
            }
            Kind::Dropdown(options) => {
                let choice = choice?;
                let at = options.iter().position(|(_, shown)| *shown == choice)?;
                let stored = options[at].0.clone();
                Some(Self::Option(stored, i64::try_from(at).ok()?, choice))
            }
            Kind::Buttons(choices) => {
                let choice = choice?;
                let (state, _) = choices.iter().find(|(_, shown)| *shown == choice)?;
                Some(Self::State(state.clone()))
            }
            Kind::Other | Kind::TickBox | Kind::Nothing => None,
        }
    }

    /// What the field holds once it is written.
    fn value(&self) -> String {
        match self {
            Self::Text(text) => text.clone(),
            Self::Option(stored, ..) => {
                decode_text_string(&Object::string_literal(stored.as_slice())).unwrap_or_default()
            }
            Self::State(state) => decoded(state),
        }
    }
}

/// A field's value, with the state each of its buttons shows.
type Held = (Option<String>, Vec<Vec<u8>>);

/// What every field holds, by its name.
fn values(fields: &[Field]) -> BTreeMap<String, Vec<Held>> {
    let mut values: BTreeMap<_, Vec<_>> = BTreeMap::new();
    for field in fields {
        let states = field
            .widgets
            .iter()
            .map(|widget| widget.state.clone())
            .collect();
        values
            .entry(field.name.clone())
            .or_default()
            .push((field.value.clone(), states));
    }
    values
}

/// Appends the answers to the file, reads it back and compares every field.
fn write(pdf: &[u8], answers: Vec<Filling>) -> Result<Vec<u8>, Unstampable> {
    let document = open(pdf)?;
    let fields = fields(&document)?;
    if !is_returnable(pdf, &document, &fields) {
        return Err(Unstampable::Unreadable);
    }
    let mut expected = values(&fields);
    let mut update = IncrementalDocument::create_from(pdf.to_vec(), document);
    let mut painter = draw::Painter::new().map_err(|_| Unstampable::Unreadable)?;
    for filling in answers {
        let AnswerPlace::Field { name, .. } = &filling.place else {
            return Err(Unstampable::Unreadable);
        };
        let mut named = fields.iter().filter(|field| field.name == *name);
        let (Some(field), None) = (named.next(), named.next()) else {
            return Err(Unstampable::Unreadable);
        };
        let content = Content::of(field, filling).ok_or(Unstampable::Unreadable)?;
        let states = put(&mut update, &mut painter, field, &content)?;
        expected.insert(field.name.clone(), vec![(Some(content.value()), states)]);
    }
    painter.finish(&mut update.new_document)?;
    let mut filled = Vec::with_capacity(pdf.len());
    update
        .save_to(&mut filled)
        .map_err(|_| Unstampable::Unreadable)?;
    drop(update);
    if filled.len() > MAX_OBJECT_BYTES {
        return Err(Unstampable::TooLarge);
    }
    let after = open(&filled)?;
    let is_as_expected = filled.starts_with(pdf) && values(&self::fields(&after)?) == expected;
    is_as_expected
        .then_some(filled)
        .ok_or(Unstampable::Unreadable)
}

/// Writes one field's value and how each of its widgets shows it, and returns the widgets' states.
fn put(
    update: &mut IncrementalDocument,
    painter: &mut draw::Painter,
    field: &Field,
    content: &Content,
) -> Result<Vec<Vec<u8>>, Unstampable> {
    update.opt_clone_object_to_new_document(field.id)?;
    let changed = update.new_document.get_dictionary_mut(field.id)?;
    match content {
        Content::Text(text) => changed.set("V", text_string(text)),
        Content::Option(stored, at, _) => {
            changed.set("V", Object::string_literal(stored.as_slice()));
            changed.set("I", vec![Object::Integer(*at)]);
        }
        Content::State(state) => changed.set("V", Object::Name(state.clone())),
    }
    let mut states = Vec::new();
    for widget in &field.widgets {
        update.opt_clone_object_to_new_document(widget.id)?;
        if widget.id != field.id {
            // The value belongs to the field; one left on a widget would hide it.
            update
                .new_document
                .get_dictionary_mut(widget.id)?
                .remove(b"V");
        }
        let shown = match content {
            Content::Text(text) | Content::Option(_, _, text) => text,
            Content::State(state) => {
                let state = if widget.states.contains(state) {
                    state.as_slice()
                } else {
                    OFF
                };
                update
                    .new_document
                    .get_dictionary_mut(widget.id)?
                    .set("AS", Object::Name(state.to_vec()));
                states.push(state.to_vec());
                continue;
            }
        };
        painter.paint(update, widget.id, widget.area, &field.style, shown)?;
        states.push(widget.state.clone());
    }
    Ok(states)
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use lopdf::{StringFormat, dictionary};

    /// A page with two text fields, and a script when it `has_script`.
    fn customer_form(has_script: bool) -> Vec<u8> {
        let mut document = Document::with_version("1.7");
        let page = document.new_object_id();
        let fields: Vec<Object> = [
            ("backups", "Are backups made?"),
            ("owner", "Who owns them?"),
        ]
        .into_iter()
        .zip([700, 600])
        .map(|((name, tooltip), bottom)| {
            document
                .add_object(dictionary! {
                    "Type" => "Annot", "Subtype" => "Widget", "FT" => "Tx", "F" => 4, "P" => page,
                    "T" => Object::string_literal(name), "TU" => Object::string_literal(tooltip),
                    "Rect" => vec![50.into(), bottom.into(), 400.into(), (bottom + 20).into()],
                })
                .into()
        })
        .collect();
        let pages = document.add_object(dictionary! {
            "Type" => "Pages", "Kids" => vec![page.into()], "Count" => 1,
            "MediaBox" => vec![0.into(), 0.into(), 595.into(), 842.into()],
        });
        document.set_object(
            page,
            dictionary! { "Type" => "Page", "Parent" => pages, "Annots" => fields.clone() },
        );
        let mut catalog = dictionary! {
            "Type" => "Catalog", "Pages" => pages, "AcroForm" => dictionary! { "Fields" => fields },
        };
        if has_script {
            let code = Object::String(b"app.alert(1)".to_vec(), StringFormat::Literal);
            catalog.set(
                "OpenAction",
                dictionary! { "S" => "JavaScript", "JS" => code },
            );
        }
        let catalog = document.add_object(catalog);
        document.trailer.set("Root", catalog);
        let mut bytes = Vec::new();
        document.save_to(&mut bytes).unwrap();
        bytes
    }

    pub fn only_the_answered_field_changes_and_a_script_is_never_given_back() {
        let customers = customer_form(false);
        let mut form = read_form(&customers).unwrap();
        assert!(form.is_returnable);
        assert_eq!(form.questions[0].question, "Are backups made?");
        let filling = || Filling {
            place: form.questions[0].asked.place.clone().unwrap(),
            choice: None,
            answer: "Her gün, 日本".to_owned(),
        };
        let filled = write(&customers, vec![filling()]).unwrap();
        // The customer's own bytes stay as they were sent.
        assert!(filled.starts_with(&customers));
        let fields = fields(&open(&filled).unwrap()).unwrap();
        assert_eq!(fields[0].value.as_deref(), Some("Her gün, 日本"));
        assert_eq!(fields[1].value, None);

        let scripted = customer_form(true);
        assert!(write(&scripted, vec![filling()]).is_err());
        form = read_form(&scripted).unwrap();
        assert!(!form.is_returnable);
        assert_eq!(form.questions.len(), 2);
    }
}
