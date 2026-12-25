//! Reads the text of a PDF that has no form fields, which the browser took from its pages and wrote
//! as Markdown.
//!
//! The text becomes the body of a Word document, so its tables and written questions are read by the
//! same rules as in a customer's own document. Only what a PDF leaves out is put back here: a list
//! whose numbers go on is one list, and a table whose answers are empty loses its cells, because
//! nothing stands in them. Nothing is ever written into a PDF read this way.

use std::collections::HashMap;
use std::fmt::Write;

use super::document::leading_number;
use super::parse::{asks, heads_question, names_answer};

/// The attribute of a paragraph that is a question, though it may not end like one.
pub(super) const ASKED: &str = "asked";

/// "Question" and "Answer": the names of a table whose answers are all empty.
const HEADER_CELLS: usize = 2;

/// A line of the text: a heading with its level, from 1, or a paragraph.
struct Line {
    level: Option<usize>,
    text: String,
    is_asked: bool,
}

enum Part {
    Line(Line),
    /// The rows of a table and the most cells one has.
    Table(Vec<Vec<String>>, usize),
}

/// The text as the main part of a Word document.
pub(super) fn body(markdown: &str) -> String {
    let mut parts = regrouped(parts(markdown));
    mark_lists(&mut parts);
    let mut xml = String::from("<w:document><w:body>");
    for part in &parts {
        match part {
            Part::Line(line) => paragraph(&mut xml, line),
            Part::Table(rows, _) => {
                xml.push_str("<w:tbl>");
                for row in rows {
                    xml.push_str("<w:tr>");
                    for cell in row {
                        let _ = write!(xml, "<w:tc><w:p>{}</w:p></w:tc>", run(cell));
                    }
                    xml.push_str("</w:tr>");
                }
                xml.push_str("</w:tbl>");
            }
        }
    }
    xml + "</w:body></w:document>"
}

fn paragraph(xml: &mut String, line: &Line) {
    let asked = if line.is_asked {
        format!(" {ASKED}=\"1\"")
    } else {
        String::new()
    };
    let outline = line.level.map_or_else(String::new, |level| {
        format!("<w:pPr><w:outlineLvl w:val=\"{}\"/></w:pPr>", level - 1)
    });
    let _ = write!(xml, "<w:p{asked}>{outline}{}</w:p>", run(&line.text));
}

fn run(text: &str) -> String {
    let shown: String = text.chars().filter(|sign| !sign.is_control()).collect();
    let safe = quick_xml::escape::escape(shown);
    format!("<w:r><w:t>{safe}</w:t></w:r>")
}

/// The lines and tables of the Markdown the browser writes: each paragraph, list item and table row
/// is one line of it.
fn parts(markdown: &str) -> Vec<Part> {
    let mut parts = Vec::new();
    for line in markdown.lines().map(str::trim) {
        if line.is_empty() {
            continue;
        }
        if line.len() > 1 && line.starts_with('|') && line.ends_with('|') {
            let cells = cells(line);
            if cells.iter().all(|cell| cell == "---") {
                continue;
            }
            match parts.last_mut() {
                Some(Part::Table(rows, width)) if is_same_table(*width, &cells) => {
                    *width = cells.len().max(*width);
                    rows.push(cells);
                }
                _ => {
                    let width = cells.len();
                    parts.push(Part::Table(vec![cells], width));
                }
            }
            continue;
        }
        let marks = line.chars().take_while(|sign| *sign == '#').count();
        let (level, text) = match line[marks..].strip_prefix(' ') {
            Some(title) if marks > 0 => (Some(marks), title),
            _ => (None, line.strip_prefix("- ").unwrap_or(line)),
        };
        parts.push(Part::Line(Line {
            level,
            text: unescaped(text),
            is_asked: false,
        }));
    }
    parts
}

/// Whether a row right below a table goes on with it, as one that runs over a page does: it has as
/// many cells, or a single one, which is a title across the table.
fn is_same_table(width: usize, next: &[String]) -> bool {
    next.len() == 1 || width <= 1 || next.len() == width
}

/// The cells of a table row. A line that belongs to a cell is never empty of its bars.
fn cells(row: &str) -> Vec<String> {
    let mut cells = vec![String::new()];
    let mut signs = row[1..].chars();
    while let Some(sign) = signs.next() {
        let cell = cells.last_mut().expect("starts with one cell");
        match sign {
            '\\' => {
                cell.push('\\');
                cell.extend(signs.next());
            }
            '|' => cells.push(String::new()),
            _ => cell.push(sign),
        }
    }
    // Behind the last bar stands nothing.
    cells.pop();
    cells.iter().map(|cell| unescaped(cell.trim())).collect()
}

/// The text without the marks that keep Markdown from reading it as formatting.
fn unescaped(text: &str) -> String {
    let mut plain = String::with_capacity(text.len());
    let mut signs = text.chars().peekable();
    while let Some(sign) = signs.next() {
        if sign == '\\' && signs.peek().is_some_and(char::is_ascii_punctuation) {
            plain.extend(signs.next());
        } else {
            plain.push(sign);
        }
    }
    plain
}

/// Puts a table back together whose answers are all empty: of "Question" beside "Answer" only the
/// two names are left, then the questions, one below the other. A title above the one the table
/// stands under ends it, so that the text of the next chapter is not read as questions.
fn regrouped(parts: Vec<Part>) -> Vec<Part> {
    let mut whole: Vec<Part> = Vec::new();
    let mut parts = parts.into_iter().peekable();
    let mut is_open = false;
    // The level of the last title outside such a table: the one the table stands under.
    let mut title = None;
    while let Some(part) = parts.next() {
        let Part::Line(line) = part else {
            is_open = false;
            whole.push(part);
            continue;
        };
        if is_open
            && line
                .level
                .is_some_and(|level| title.is_some_and(|above| level < above))
        {
            is_open = false;
        }
        if heads_question(&line.text)
            && let Some(Part::Line(next)) = parts.peek()
            && names_answer(&next.text)
        {
            let header = vec![line.text, next.text.clone()];
            parts.next();
            // The next page repeats the names of the columns.
            if !is_open {
                whole.push(Part::Table(vec![header], HEADER_CELLS));
            }
            is_open = true;
        } else if is_open && let Some(Part::Table(rows, _)) = whole.last_mut() {
            rows.push(if line.level.is_some() && !asks(&line.text) {
                // A title between the questions stands across the table.
                vec![line.text]
            } else {
                vec![line.text, String::new()]
            });
        } else {
            title = line.level.or(title);
            whole.push(Part::Line(line));
        }
    }
    whole
}

/// Marks every item of a numbered list in which a question stands: "3. Describe your backups"
/// after "2. Do you encrypt data?" asks too. Headings may be numbered like that as well, so they
/// count only when most of their list asks.
fn mark_lists(parts: &mut [Part]) {
    // The list each line is in, and the last list that reached each number.
    let mut lists: Vec<Vec<usize>> = Vec::new();
    let mut reached: HashMap<Vec<u32>, usize> = HashMap::new();
    for (at, part) in parts.iter().enumerate() {
        let Part::Line(line) = part else { continue };
        let Some(number) = leading_number(&line.text) else {
            continue;
        };
        let mut before = number.clone();
        let list = before
            .last_mut()
            .and_then(|last| last.checked_sub(1).map(|one_less| *last = one_less))
            .and_then(|()| reached.remove(&before))
            .unwrap_or_else(|| {
                lists.push(Vec::new());
                lists.len() - 1
            });
        lists[list].push(at);
        reached.insert(number, list);
    }
    for list in lists {
        let is_question = |at: &usize| matches!(&parts[*at], Part::Line(line) if asks(&line.text));
        let asking = list.iter().filter(|at| is_question(at)).count();
        let is_mostly_asking = asking * 2 >= list.len();
        if asking == 0 {
            continue;
        }
        for at in list {
            if let Part::Line(line) = &mut parts[at] {
                line.is_asked = line.level.is_none() || is_mostly_asking;
            }
        }
    }
}
