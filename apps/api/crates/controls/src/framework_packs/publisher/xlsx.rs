//! Reads cell text from an Excel workbook (Office Open XML): sheet names, shared strings and
//! the cells of a sheet. Formulas are not evaluated; a cell reads as its stored value.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use super::xml::{attribute, reference};
use quick_xml::Reader;
use quick_xml::events::{BytesStart, Event};

use super::archive::Archive;

/// Most rows read from one sheet.
pub(crate) const ROWS_MAX: u32 = 20_000;
/// Most columns read from one row (A to CV).
pub(crate) const COLUMNS_MAX: u32 = 100;
const VISITOR_ARCHIVE_BYTES: u64 = 8 * 1024 * 1024;
/// Most text the cells of all sheets may hold together.
const TEXT_BYTES_MAX: usize = 64 * 1024 * 1024;
const VISITOR_CELL_BYTES: usize = 4 * 1024 * 1024;
const VISITOR_METADATA_BYTES: usize = 128 * 1024;
const VISITOR_SHEETS: usize = 32;
const VISITOR_TARGET_BYTES: usize = 512;

/// Cells by row number, then by 0-based column index.
pub(crate) type Cells = BTreeMap<u32, BTreeMap<u32, String>>;

pub(crate) struct Workbook {
    archive: Archive,
    /// Sheet names with their part paths, in workbook order.
    sheets: Vec<(String, String)>,
    /// The names of the sheets that are not shown.
    hidden: Vec<String>,
    shared: Vec<String>,
    visitor: bool,
    shown: Option<Shown>,
    /// The formats of the cell styles, once they were looked for.
    formats: Option<Option<Arc<[Format]>>>,
    reach: Reach,
}

/// Where the sheets read so far went past what is read of one.
struct Reach {
    /// How much more text the cells may hold.
    room: usize,
    /// Cells past the last row or column were left out.
    is_cut: bool,
    /// The cells of a sheet hold more text than there was room for, so none of it was kept.
    is_too_large: bool,
}

/// The day count after 31 December 9999, the last day Excel shows.
const DAYS_END: f64 = 2_958_466.0;

/// How a workbook stores a date: a day count, shown as a date by the style of its cell.
struct Shown {
    /// How each cell style, in order, shows a number.
    styles: Vec<NumberStyle>,
    day_zero: chrono::NaiveDate,
}

#[derive(Clone, Copy)]
enum NumberStyle {
    AsStored,
    Date,
    /// With at most this many decimals.
    Percent(usize),
}

/// The fewest decimals a percentage is read with: 99.9% in a cell that rounds it stays 99.9%.
const PERCENT_DECIMALS_MIN: usize = 2;
/// The most decimals a number format of Excel has.
const PERCENT_DECIMALS_MAX: usize = 30;

impl Shown {
    /// The ISO date or the percentage a number stands for in a cell with this style.
    fn text(&self, style: Option<usize>, value: &str) -> Option<String> {
        let number = || value.trim().parse::<f64>().ok();
        match self.styles.get(style?)? {
            NumberStyle::AsStored => None,
            NumberStyle::Date => {
                let days = number()?;
                // A share of one day is a time, and past the year 9999 Excel shows no date.
                if !(1.0..DAYS_END).contains(&days) {
                    return None;
                }
                let day = self
                    .day_zero
                    .checked_add_days(chrono::Days::new(days as u64))?;
                Some(day.to_string())
            }
            NumberStyle::Percent(decimals) => {
                let share = number().filter(|share| share.is_finite())? * 100.0;
                let text = format!("{share:.decimals$}");
                let text = if text.contains('.') {
                    text.trim_end_matches('0').trim_end_matches('.')
                } else {
                    &text
                };
                Some(format!("{text}%"))
            }
        }
    }
}

/// How a number format shows a number. Text in quotes and brackets is left out.
fn number_style(code: &str) -> NumberStyle {
    if is_date_format(code) {
        return NumberStyle::Date;
    }
    let mut closing = None;
    let mut is_escaped = false;
    let mut plain = String::new();
    // The format of positive numbers stands before the first semicolon.
    for character in code.chars() {
        if let Some(end) = closing {
            if character == end {
                closing = None;
            }
        } else if is_escaped {
            is_escaped = false;
        } else {
            match character {
                '"' => closing = Some('"'),
                '[' => closing = Some(']'),
                '\\' => is_escaped = true,
                ';' => break,
                _ => plain.push(character),
            }
        }
    }
    if !plain.contains('%') {
        return NumberStyle::AsStored;
    }
    let decimals = plain.split_once('.').map_or(0, |(_, after)| {
        after
            .chars()
            .filter(|character| matches!(character, '0' | '#' | '?'))
            .count()
    });
    NumberStyle::Percent(decimals.clamp(PERCENT_DECIMALS_MIN, PERCENT_DECIMALS_MAX))
}

/// How the number formats Excel builds in show a number.
fn built_in_style(format: u32) -> NumberStyle {
    match format {
        9 | 10 => NumberStyle::Percent(PERCENT_DECIMALS_MIN),
        format if is_built_in_date(format) => NumberStyle::Date,
        _ => NumberStyle::AsStored,
    }
}

/// Whether a number format shows a day, month or year. Text in quotes and brackets is left out.
fn is_date_format(code: &str) -> bool {
    let mut closing = None;
    code.chars().any(|character| match closing {
        Some(end) => {
            if character == end {
                closing = None;
            }
            false
        }
        None => {
            closing = match character {
                '"' => Some('"'),
                '[' => Some(']'),
                _ => None,
            };
            matches!(character, 'y' | 'Y' | 'd' | 'D')
        }
    })
}

/// The number formats Excel builds in that show a date.
fn is_built_in_date(format: u32) -> bool {
    matches!(format, 14..=17 | 22 | 27..=31 | 36 | 50..=54 | 57 | 58)
}

fn number_styles(text: &str) -> Option<Vec<NumberStyle>> {
    let mut reader = Reader::from_str(text);
    let mut custom = BTreeMap::new();
    let mut formats = Vec::new();
    let mut in_cell_styles = false;
    loop {
        match reader.read_event().ok()? {
            Event::Start(element) | Event::Empty(element) => match element.local_name().as_ref() {
                "numFmt" => {
                    if let (Some(id), Some(code)) = (
                        attribute(&element, "numFmtId"),
                        attribute(&element, "formatCode"),
                    ) {
                        custom.insert(id, number_style(&code));
                    }
                }
                "cellXfs" => in_cell_styles = true,
                "xf" if in_cell_styles => {
                    let id = attribute(&element, "numFmtId").unwrap_or_default();
                    formats.push(custom.get(&id).copied().unwrap_or_else(|| {
                        id.parse().map_or(NumberStyle::AsStored, built_in_style)
                    }));
                }
                _ => {}
            },
            Event::End(element) if element.local_name().as_ref() == "cellXfs" => {
                in_cell_styles = false;
            }
            Event::Eof => return Some(formats),
            _ => {}
        }
    }
}

/// What a cell style says about its cells.
#[derive(Clone, Copy)]
struct Format {
    /// The same number for every style with one font and fill.
    look: u32,
    /// Whether a person can change the cell once the sheet is protected.
    is_locked: bool,
}

/// Stands for a cell the sheet does not list.
const NO_CELL: u32 = u32::MAX;

/// How the cells of a sheet are formatted.
pub(crate) struct Formats {
    styles: Arc<[Format]>,
    /// The style of each cell by row and then by column; `NO_CELL` where the sheet lists none.
    cells: HashMap<u32, Vec<u32>>,
    rows: HashMap<u32, usize>,
    /// The first and last column, from 0, with their style.
    columns: Vec<(u32, u32, usize)>,
}

impl Formats {
    fn of(&self, row: u32, column: u32) -> Option<Format> {
        let style = self
            .cells
            .get(&row)
            .and_then(|cells| cells.get(column as usize).copied())
            .filter(|style| *style != NO_CELL)
            .map(|style| style as usize)
            .or_else(|| self.rows.get(&row).copied())
            .or_else(|| {
                self.columns
                    .iter()
                    .find(|(from, to, _)| (*from..=*to).contains(&column))
                    .map(|(_, _, style)| *style)
            });
        self.styles.get(style.unwrap_or(0)).copied()
    }

    /// The font and fill of a cell, as a number that cells looking the same share.
    pub(crate) fn look(&self, row: u32, column: u32) -> Option<u32> {
        self.of(row, column).map(|format| format.look)
    }

    /// Whether the cell stays closed once its sheet is protected, as every cell does by default.
    pub(crate) fn is_locked(&self, row: u32, column: u32) -> bool {
        self.of(row, column).is_none_or(|format| format.is_locked)
    }

    fn read(sheet: &str, styles: Arc<[Format]>) -> Option<Self> {
        let mut reader = Reader::from_str(sheet);
        let mut formats = Self {
            styles,
            cells: HashMap::new(),
            rows: HashMap::new(),
            columns: Vec::new(),
        };
        let style = |element: &BytesStart<'_>, name: &str| {
            attribute(element, name).and_then(|style| style.parse::<usize>().ok())
        };
        loop {
            match reader.read_event().ok()? {
                Event::Start(element) | Event::Empty(element) => {
                    match element.local_name().as_ref() {
                        "c" => {
                            let (column, row) = cell_position(&attribute(&element, "r")?)?;
                            if row <= ROWS_MAX && column < COLUMNS_MAX {
                                let style = style(&element, "s").unwrap_or(0);
                                let cells = formats.cells.entry(row).or_default();
                                let at = column as usize;
                                if cells.len() <= at {
                                    cells.resize(at + 1, NO_CELL);
                                }
                                cells[at] = u32::try_from(style).unwrap_or(0);
                            }
                        }
                        "row" => {
                            let row = attribute(&element, "r").and_then(|row| row.parse().ok());
                            let is_own = attribute(&element, "customFormat")
                                .is_some_and(|own| matches!(own.as_str(), "1" | "true"));
                            if let (Some(row), Some(style), true) =
                                (row, style(&element, "s"), is_own)
                                && row <= ROWS_MAX
                            {
                                formats.rows.insert(row, style);
                            }
                        }
                        "col" if formats.columns.len() < COLUMNS_MAX as usize => {
                            let end = |name| attribute(&element, name)?.parse::<u32>().ok();
                            if let (Some(from), Some(to), Some(style)) =
                                (end("min"), end("max"), style(&element, "style"))
                            {
                                formats.columns.push((
                                    from.checked_sub(1)?,
                                    to.checked_sub(1)?,
                                    style,
                                ));
                            }
                        }
                        _ => {}
                    }
                }
                Event::Eof => return Some(formats),
                _ => {}
            }
        }
    }
}

/// The formats of the cell styles in a workbook's styles part, in order.
fn cell_formats(text: &str) -> Option<Vec<Format>> {
    let mut reader = Reader::from_str(text);
    // Each font and fill as a number, the same for two that are written the same.
    let mut known: HashMap<&str, usize> = HashMap::new();
    let (mut fonts, mut fills): (Vec<usize>, Vec<usize>) = (Vec::new(), Vec::new());
    let mut looks: HashMap<(Option<usize>, Option<usize>), u32> = HashMap::new();
    let mut formats: Vec<Format> = Vec::new();
    // The list being read, and where the font or fill in it starts.
    let mut list = String::new();
    let mut from = 0;
    loop {
        let start = usize::try_from(reader.buffer_position()).ok()?;
        let event = reader.read_event().ok()?;
        let end = usize::try_from(reader.buffer_position()).ok()?;
        let is_empty = matches!(event, Event::Empty(_));
        let mut closed = None;
        match event {
            Event::Start(element) | Event::Empty(element) => {
                let name = element.local_name();
                let name: &str = name.as_ref();
                match (list.as_str(), name) {
                    ("", "fonts" | "fills" | "cellXfs") if !is_empty => name.clone_into(&mut list),
                    ("fonts", "font") | ("fills", "fill") => {
                        from = start;
                        closed = is_empty.then_some(end);
                    }
                    ("cellXfs", "xf") => {
                        let part = |list: &[usize], name| {
                            let id: usize = attribute(&element, name)?.parse().ok()?;
                            list.get(id).copied()
                        };
                        let next = u32::try_from(looks.len()).ok()?;
                        let look = *looks
                            .entry((part(&fonts, "fontId"), part(&fills, "fillId")))
                            .or_insert(next);
                        formats.push(Format {
                            look,
                            is_locked: true,
                        });
                    }
                    ("cellXfs", "protection") => {
                        formats.last_mut()?.is_locked = attribute(&element, "locked")
                            .is_none_or(|locked| !matches!(locked.as_str(), "0" | "false"));
                    }
                    _ => {}
                }
            }
            Event::End(element) => {
                let name = element.local_name();
                match (list.as_str(), name.as_ref()) {
                    ("fonts", "font") | ("fills", "fill") => closed = Some(end),
                    (open, name) if open == name => list.clear(),
                    _ => {}
                }
            }
            Event::Eof => return Some(formats),
            _ => {}
        }
        if let Some(end) = closed {
            let next = known.len();
            let number = *known.entry(text.get(from..end)?).or_insert(next);
            if list == "fonts" {
                fonts.push(number);
            } else {
                fills.push(number);
            }
        }
    }
}

impl Workbook {
    pub(crate) fn open(bytes: Vec<u8>) -> Option<Self> {
        Self::read(Archive::open(bytes)?, false)
    }

    pub(crate) fn visitor(bytes: Vec<u8>) -> Option<Self> {
        let mut archive = Archive::open(bytes)?;
        archive.restrict(VISITOR_ARCHIVE_BYTES);
        if archive.names().iter().any(|name| {
            name.rsplit(['/', '\\'])
                .next()
                .is_some_and(|base| base.eq_ignore_ascii_case("vbaProject.bin"))
        }) {
            return None;
        }
        let types = archive.text("[Content_Types].xml")?;
        if !types
            .contains("application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml")
        {
            return None;
        }
        Self::read(archive, true)
    }

    fn read(mut archive: Archive, visitor: bool) -> Option<Self> {
        let workbook = archive.text("xl/workbook.xml")?;
        let relations = archive.text("xl/_rels/workbook.xml.rels")?;
        if visitor
            && (workbook.len() > VISITOR_METADATA_BYTES || relations.len() > VISITOR_METADATA_BYTES)
        {
            return None;
        }
        let targets = relation_targets(&relations)?;
        let names = sheet_names(&workbook)?;
        let hidden = names
            .iter()
            .filter(|(_, _, hidden)| *hidden)
            .map(|(name, _, _)| name.clone())
            .collect();
        if visitor
            && (names.len() > VISITOR_SHEETS
                || targets
                    .values()
                    .any(|path| path.len() > VISITOR_TARGET_BYTES))
        {
            return None;
        }
        let sheets = names
            .into_iter()
            .filter_map(|(name, id, _)| {
                let target = targets.get(&id)?;
                let path = match target.strip_prefix('/') {
                    Some(absolute) => absolute.to_owned(),
                    None => format!("xl/{target}"),
                };
                Some((name, path))
            })
            .collect();
        let shared = match archive.text("xl/sharedStrings.xml") {
            Some(text) => shared_strings(&text)?,
            None => Vec::new(),
        };
        Some(Self {
            archive,
            sheets,
            hidden,
            shared,
            visitor,
            shown: None,
            formats: None,
            reach: Reach {
                room: TEXT_BYTES_MAX,
                is_cut: false,
                is_too_large: false,
            },
        })
    }

    /// Reads a cell styled as a date as `2026-03-31` instead of the day count it is stored as, and
    /// one styled as a percentage as `99.9%` instead of `0.999`.
    pub(crate) fn show_numbers(&mut self) {
        let is_1904 = self.archive.text("xl/workbook.xml").is_some_and(|book| {
            book.contains("date1904=\"1\"") || book.contains("date1904=\"true\"")
        });
        let day_zero = if is_1904 {
            chrono::NaiveDate::from_ymd_opt(1904, 1, 1)
        } else {
            chrono::NaiveDate::from_ymd_opt(1899, 12, 30)
        };
        self.shown = self
            .archive
            .text("xl/styles.xml")
            .and_then(|styles| number_styles(&styles))
            .zip(day_zero)
            .map(|(styles, day_zero)| Shown { styles, day_zero });
    }

    pub(crate) fn sheet_names(&self) -> impl Iterator<Item = &str> {
        self.sheets.iter().map(|(name, _)| name.as_str())
    }

    /// Whether the workbook hides the sheet with exactly this name.
    pub(crate) fn is_hidden(&self, name: &str) -> bool {
        self.hidden.iter().any(|hidden| hidden == name)
    }

    /// The part that holds the sheet named `name` (case-insensitive), and its XML.
    pub(crate) fn sheet_part(&mut self, name: &str) -> Option<(String, String)> {
        let path = self.path(name)?;
        let text = self.archive.text(&path)?;
        Some((path, text))
    }

    /// The text of a part of the package, such as `xl/workbook.xml`.
    pub(crate) fn part(&mut self, path: &str) -> Option<String> {
        self.archive.text(path)
    }

    /// The path of the part that holds the sheet named `name` (case-insensitive).
    pub(crate) fn path(&self, name: &str) -> Option<String> {
        let named = |matches: &dyn Fn(&str) -> bool| {
            self.sheets
                .iter()
                .find(|(sheet, _)| matches(sheet))
                .map(|(_, path)| path.clone())
        };
        // Two sheets may differ only in a trailing space, so the exact name goes first.
        named(&|sheet| sheet == name)
            .or_else(|| named(&|sheet| sheet.trim().eq_ignore_ascii_case(name)))
    }

    /// The cells of the sheet named `name` (case-insensitive), or `None` when it is missing or
    /// unreadable.
    pub(crate) fn cells(&mut self, name: &str) -> Option<Cells> {
        let (_, text) = self.sheet_part(name)?;
        sheet_cells(
            &text,
            &self.shared,
            self.visitor,
            self.shown.as_ref(),
            &mut self.reach,
        )
    }

    /// The cells of the sheet named `name`, as `cells` reads them, and how they are formatted when
    /// that can be told.
    pub(crate) fn formatted_cells(&mut self, name: &str) -> Option<(Cells, Option<Formats>)> {
        let (_, text) = self.sheet_part(name)?;
        let cells = sheet_cells(
            &text,
            &self.shared,
            self.visitor,
            self.shown.as_ref(),
            &mut self.reach,
        )?;
        Some((cells, self.formats(&text)))
    }

    /// How the cells of a sheet, given as its XML, are formatted.
    pub(crate) fn formats(&mut self, sheet: &str) -> Option<Formats> {
        if self.formats.is_none() {
            let styles = self.archive.text_apart("xl/styles.xml");
            self.formats = Some(
                styles
                    .and_then(|styles| cell_formats(&styles))
                    .map(Arc::from),
            );
        }
        Formats::read(sheet, self.formats.clone()??)
    }

    /// Whether a sheet read so far has cells past the last row or column that is read.
    pub(crate) fn is_cut(&self) -> bool {
        self.reach.is_cut
    }

    /// Whether a sheet could not be read because the cells hold too much text.
    pub(crate) fn is_too_large(&self) -> bool {
        self.reach.is_too_large
    }
}

pub(crate) fn relation_targets(text: &str) -> Option<BTreeMap<String, String>> {
    let mut reader = Reader::from_str(text);
    let mut targets = BTreeMap::new();
    loop {
        match reader.read_event().ok()? {
            Event::Start(element) | Event::Empty(element)
                if element.local_name().as_ref() == "Relationship" =>
            {
                if let (Some(id), Some(target)) =
                    (attribute(&element, "Id"), attribute(&element, "Target"))
                {
                    targets.insert(id, target);
                }
            }
            Event::Eof => return Some(targets),
            _ => {}
        }
    }
}

/// Each sheet's name with its relationship and whether it is hidden.
fn sheet_names(text: &str) -> Option<Vec<(String, String, bool)>> {
    let mut reader = Reader::from_str(text);
    let mut sheets = Vec::new();
    loop {
        match reader.read_event().ok()? {
            Event::Start(element) | Event::Empty(element)
                if element.local_name().as_ref() == "sheet" =>
            {
                if let (Some(name), Some(id)) =
                    (attribute(&element, "name"), attribute(&element, "id"))
                {
                    let hidden =
                        attribute(&element, "state").is_some_and(|state| state != "visible");
                    sheets.push((name, id, hidden));
                }
            }
            Event::Eof => return Some(sheets),
            _ => {}
        }
    }
}

/// Text of every `<t>` inside the current element until its end, leaving out phonetic runs.
fn shared_strings(text: &str) -> Option<Vec<String>> {
    let mut reader = Reader::from_str(text);
    let mut strings = Vec::new();
    let mut current: Option<String> = None;
    let mut in_text = false;
    let mut phonetic = 0usize;
    loop {
        match reader.read_event().ok()? {
            Event::Start(element) => match element.local_name().as_ref() {
                "si" => current = Some(String::new()),
                "t" => in_text = true,
                "rPh" => phonetic += 1,
                _ => {}
            },
            Event::Empty(element) if element.local_name().as_ref() == "si" => {
                strings.push(String::new());
            }
            Event::End(element) => match element.local_name().as_ref() {
                "si" => strings.push(current.take()?),
                "t" => in_text = false,
                "rPh" => phonetic = phonetic.saturating_sub(1),
                _ => {}
            },
            Event::Text(content) if in_text && phonetic == 0 => {
                current.as_mut()?.push_str(&content.xml10_content());
            }
            Event::CData(content) if in_text && phonetic == 0 => {
                current.as_mut()?.push_str(&content);
            }
            Event::GeneralRef(entity) if in_text && phonetic == 0 => {
                current.as_mut()?.push(reference(&entity)?);
            }
            Event::Eof => return Some(strings),
            _ => {}
        }
    }
}

/// Splits a cell reference such as `AB12` into a 0-based column index and a row number.
pub(crate) fn cell_position(reference: &str) -> Option<(u32, u32)> {
    let split = reference.find(|character: char| character.is_ascii_digit())?;
    let (letters, digits) = reference.split_at(split);
    if letters.is_empty() || letters.len() > 3 {
        return None;
    }
    let mut column = 0u32;
    for byte in letters.bytes() {
        if !byte.is_ascii_uppercase() {
            return None;
        }
        column = column * 26 + u32::from(byte - b'A') + 1;
    }
    Some((column - 1, digits.parse().ok()?))
}

fn sheet_cells(
    text: &str,
    shared: &[String],
    visitor: bool,
    shown: Option<&Shown>,
    reach: &mut Reach,
) -> Option<Cells> {
    let mut remaining = VISITOR_CELL_BYTES;
    let mut reader = Reader::from_str(text);
    let mut cells = Cells::new();
    // The position of the cell being read, its type, and the value text gathered so far.
    let mut cell: Option<(u32, u32)> = None;
    let mut kind = String::new();
    let mut style = None;
    let mut value = String::new();
    let mut in_value = false;
    loop {
        match reader.read_event().ok()? {
            Event::Start(element) => match element.local_name().as_ref() {
                "c" => {
                    let (column, row) = cell_position(&attribute(&element, "r")?)?;
                    kind = attribute(&element, "t").unwrap_or_default();
                    style = attribute(&element, "s").and_then(|style| style.parse().ok());
                    value.clear();
                    cell = Some((column, row));
                }
                "v" | "t" => in_value = cell.is_some(),
                _ => {}
            },
            Event::End(element) => match element.local_name().as_ref() {
                "v" | "t" => in_value = false,
                "c" => {
                    let Some((column, row)) = cell.take() else {
                        continue;
                    };
                    let number = matches!(kind.as_str(), "" | "n")
                        .then(|| shown?.text(style, &value))
                        .flatten();
                    let text = match kind.as_str() {
                        _ if number.is_some() => number.as_ref()?,
                        "s" => shared.get(value.trim().parse::<usize>().ok()?)?,
                        // As a person sees it.
                        "b" => {
                            value = match value.trim() {
                                "1" | "true" => "TRUE",
                                "0" | "false" => "FALSE",
                                _ => &value,
                            }
                            .to_owned();
                            &value
                        }
                        _ => &value,
                    };
                    if visitor {
                        remaining = remaining.checked_sub(text.len() + 64)?;
                        if row > ROWS_MAX || column >= COLUMNS_MAX {
                            return None;
                        }
                    }
                    if text.trim().is_empty() {
                        continue;
                    }
                    if row > ROWS_MAX {
                        reach.is_cut = true;
                        return Some(cells);
                    }
                    if column < COLUMNS_MAX {
                        if !visitor {
                            let Some(left) = reach.room.checked_sub(text.len()) else {
                                reach.is_too_large = true;
                                return None;
                            };
                            reach.room = left;
                        }
                        cells.entry(row).or_default().insert(column, text.clone());
                    } else {
                        reach.is_cut = true;
                    }
                }
                _ => {}
            },
            Event::Text(content) if in_value => value.push_str(&content.xml10_content()),
            Event::CData(content) if in_value => {
                value.push_str(&content);
            }
            Event::GeneralRef(entity) if in_value => value.push(reference(&entity)?),
            Event::Eof => return Some(cells),
            _ => {}
        }
    }
}
