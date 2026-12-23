//! The line a grant download stamps on every page of a PDF: who the file was shared with, when,
//! and through which Trust Center, so a copy that travels further still names its grant.
//!
//! The line is appended as an incremental update (ISO 32000-1, 7.5.6), so the stored file stays
//! byte for byte at the start of the copy, and a signature still covers the bytes it signed. It is
//! written in the face the policy PDFs embed, so every letter of a name or title prints as itself.
//!
//! The stored file is untrusted input. A PDF that cannot carry the line is not served without it:
//! publishing it on request is refused with the reason, and so is a download of one published
//! before that check. The one exception is an encrypted PDF, such as a report its auditor locked
//! against changes: an operator may accept that it goes out as stored. Every file that is not a
//! PDF is served as stored. The stamp runs in a child process with its own limits (`process`), so
//! that a file the PDF library reads at a cost out of proportion to its size stops that process,
//! not the server.

use std::{
    collections::{HashMap, HashSet},
    sync::atomic::{AtomicBool, Ordering},
};

use chrono::{DateTime, Datelike as _, TimeZone as _, Utc};
use lopdf::{
    Dictionary, Document, IncrementalDocument, Object, ObjectId, Stream, StringFormat,
    content::{Content, Operation},
    xref::XrefRecovery,
};
use open_compliance_controls::{
    pdf_guard,
    pdf_load::{add_font_objects, load_in_child, pages},
};

use super::MAX_WATERMARK_BYTES;
use crate::{
    control_register::policies::pdf::{embedded_line, isolated},
    limits::{EMAIL_MAX, TITLE_MAX},
};

const PDF_MEDIA_TYPE: &str = "application/pdf";
/// Largest size of the line, in points; a line too long for the page is set smaller.
const FONT_SIZE: f32 = 8.0;
/// Distance of the line from the bottom and side edges of the page as displayed, in points.
const MARGIN: f32 = 36.0;
/// Fill of the line, from 0 (black) to 1 (white), so that it stays light.
const GRAY: f32 = 0.5;
/// The line's font resource on a page is this name and the first free number.
const FONT_NAME: &str = "Watermark";

use open_compliance_controls::pdf_process as process;
pub use process::Unstampable;

pub fn stamp_command() -> i32 {
    process::run_command(stamp_bounded)
}

#[cfg(all(target_os = "linux", test))]
use process::{STAMP_SLOTS, processors, stamp_slots};

pub use process::STAMP_COMMAND;
#[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
pub use process::memory_budget;
#[cfg(any(test, feature = "test-support"))]
pub use process::{STAMP_MEMORY, STAMP_TIME, hold_every_stamp_slot, stamp_with_program};

/// Whether a stamp runs on a thread of this process instead of in a child process. Only tests
/// set it: their program is a test binary, which has no stamp command.
static ON_THIS_PROCESS: AtomicBool = AtomicBool::new(cfg!(test));

/// Runs every later stamp of this process on one of its own threads, for tests whose program has
/// no stamp command.
#[cfg(any(test, feature = "test-support"))]
pub fn stamp_on_this_process() {
    ON_THIS_PROCESS.store(true, Ordering::Relaxed);
}

/// The line stamped on a PDF that `email` downloads through `title` at `at`.
pub(crate) fn line(email: &str, title: &str, at: DateTime<Utc>) -> String {
    format!(
        "Shared with {email} on {} via {title}",
        at.format("%-d %B %Y"),
        title = isolated(title)
    )
}

/// Whether a file of this type is stamped: only a PDF is, and one that cannot be is not served.
pub(crate) fn stamps(content_type: &str) -> bool {
    content_type.eq_ignore_ascii_case(PDF_MEDIA_TYPE)
}

/// Reserve capacity before loading the blob, without holding a database connection.
pub(crate) struct StampSlot(Option<tokio::sync::OwnedSemaphorePermit>);

pub(crate) async fn reserve(content_type: &str) -> StampSlot {
    let permit = if stamps(content_type) {
        Some(process::reserve().await)
    } else {
        None
    };
    StampSlot(permit)
}

impl StampSlot {
    /// The bytes a grant download serves: a PDF with `line` on every page, any other file as stored.
    pub(crate) async fn served(self, bytes: Vec<u8>, line: String) -> Result<Vec<u8>, Unstampable> {
        let Some(slot) = self.0 else {
            return Ok(bytes);
        };
        off_the_workers(slot, line, bytes).await
    }

    /// Whether every grant download of this file can carry its line: the stamp runs with the longest
    /// line a download can have, in every printable ASCII letter, so that its font is as large as an
    /// address's, on the day whose date the line prints longest this year.
    pub(crate) async fn check(self, bytes: Vec<u8>) -> Result<(), Unstampable> {
        let Some(slot) = self.0 else {
            return Ok(());
        };
        let letters = || ('!'..='~').cycle();
        let longest = line(
            &letters().take(EMAIL_MAX).collect::<String>(),
            &letters().take(TITLE_MAX).collect::<String>(),
            longest_date(Utc::now().year()),
        );
        off_the_workers(slot, longest, bytes).await.map(drop)
    }
}

/// The day of `year` whose date the line prints longest: the 28th, which every month has with two
/// digits, of the month with the longest name.
fn longest_date(year: i32) -> DateTime<Utc> {
    (1..=12)
        .filter_map(|month| Utc.with_ymd_and_hms(year, month, 28, 0, 0, 0).single())
        .max_by_key(|day| line("", "", *day).len())
        .unwrap_or_else(Utc::now)
}

/// Stamps `pdf` with `line` once a stamp slot is free, in a child process, or on a blocking
/// thread in tests. The slot stays taken until the stamp ends, also when the request that asked
/// for it is gone; a panic in the PDF library counts as an unreadable file.
async fn off_the_workers(
    slot: tokio::sync::OwnedSemaphorePermit,
    line: String,
    pdf: Vec<u8>,
) -> Result<Vec<u8>, Unstampable> {
    pdf_guard::check_header(&pdf, MAX_WATERMARK_BYTES).map_err(Unstampable::from)?;
    let on_this_process = ON_THIS_PROCESS.load(Ordering::Relaxed);
    tokio::spawn(async move {
        let _slot = slot;
        if on_this_process {
            tokio::task::spawn_blocking(move || stamp_bounded(&pdf, &line))
                .await
                .unwrap_or(Err(Unstampable::Unreadable))
        } else {
            process::stamp_in_child(&line, &pdf).await
        }
    })
    .await
    .unwrap_or(Err(Unstampable::Unreadable))
}

/// The stamp command installs its process limits before using the full reader.
fn stamp_bounded(pdf: &[u8], line: &str) -> Result<Vec<u8>, Unstampable> {
    if pdf.len() > MAX_WATERMARK_BYTES {
        return Err(Unstampable::TooLarge);
    }
    let previous = load_in_child(pdf)?;
    stamp_document(pdf, line, previous)
}

fn stamp_document(pdf: &[u8], line: &str, previous: Document) -> Result<Vec<u8>, Unstampable> {
    // lopdf opens a file encrypted for an empty password, and the copy must keep its protection.
    if previous.is_encrypted() || previous.was_encrypted() {
        return Err(Unstampable::Encrypted);
    }
    // A table rebuilt by scanning has no offset that an update could point back to.
    if previous.xref_recovery == Some(XrefRecovery::Reconstructed) {
        return Err(Unstampable::Unreadable);
    }
    let pages = pages(&previous)?;
    let mut update = IncrementalDocument::create_from(pdf.to_vec(), previous);
    stamp_pages(&mut update, &pages, line)?;
    let mut stamped = Vec::with_capacity(pdf.len());
    update
        .save_to(&mut stamped)
        .map_err(|_| Unstampable::Unreadable)?;
    if stamped.len() > MAX_WATERMARK_BYTES {
        return Err(Unstampable::TooLarge);
    }
    Ok(stamped)
}

/// Draws the line after each page's own content, which is wrapped in a save and a restore of
/// the graphics state so that nothing it leaves behind can move or hide the line.
fn stamp_pages(
    update: &mut IncrementalDocument,
    pages: &[ObjectId],
    line: &str,
) -> Result<(), Unstampable> {
    // The bundled faces, which the policy PDFs embed and test.
    let text = embedded_line(line).map_err(|_| Unstampable::Unreadable)?;
    let fonts = text
        .fonts
        .iter()
        .map(|font| add_font_objects(&mut update.new_document, font))
        .collect::<lopdf::Result<Vec<ObjectId>>>()?;
    // Streams of one page are read as one, so each of these is set apart by a line break.
    let save = update
        .new_document
        .try_add_object(Stream::new(Dictionary::new(), b"q\n".to_vec()))?;
    let mut tree = HashMap::new();
    // Each entry the copy adds takes at least a byte, so a copy whose entries alone pass the limit
    // is refused before it is built, also when many pages list one long array of contents.
    let mut room = MAX_WATERMARK_BYTES.saturating_sub(update.get_prev_documents_bytes().len());
    for &page in pages {
        let holders = holders(update.get_prev_documents(), &mut tree, page);
        let holder = holders.resources.unwrap_or(page);
        let font_names = fonts
            .iter()
            .map(|&font| add_font(update, holder, font))
            .collect::<Result<Vec<_>, _>>()?;
        update.opt_clone_object_to_new_document(page)?;
        let previous = update.get_prev_documents();
        let (size, matrix) = placement(previous, holders, text.width)?;
        let mut contents = vec![Object::Reference(save)];
        contents.extend(
            previous
                .get_page_contents(page)
                .into_iter()
                .map(Object::Reference),
        );
        let mut operations = vec![
            Operation::new("Q", vec![]),
            Operation::new("q", vec![]),
            Operation::new("BT", vec![]),
            Operation::new("g", vec![GRAY.into()]),
            Operation::new("Tm", Vec::from(matrix.map(Object::from))),
        ];
        for run in &text.runs {
            let name = font_names.get(run.face).ok_or(Unstampable::Unreadable)?;
            let parts = run.parts.iter().flat_map(|(left, codes)| {
                [
                    Object::from(*left),
                    Object::String(codes.clone(), StringFormat::Hexadecimal),
                ]
            });
            operations.extend([
                Operation::new("Tf", vec![Object::Name(name.clone()), size.into()]),
                Operation::new("Ts", vec![(run.rise * size).into()]),
                Operation::new("TJ", vec![Object::Array(parts.collect())]),
            ]);
        }
        operations.extend([Operation::new("ET", vec![]), Operation::new("Q", vec![])]);
        let mut shown = b"\n".to_vec();
        shown.extend(Content { operations }.encode()?);
        let shown = update
            .new_document
            .try_add_object(Stream::new(Dictionary::new(), shown))?;
        contents.push(Object::Reference(shown));
        room = room
            .checked_sub(contents.len())
            .ok_or(Unstampable::TooLarge)?;
        update
            .new_document
            .get_dictionary_mut(page)?
            .set("Contents", contents);
    }
    Ok(())
}

/// Adds the line's font to the resources a page uses, in the page or the page tree node `holder`
/// that has them, of which the update writes its own copy, and returns its name there. The pages
/// that share resources share one copy and one name for the font.
fn add_font(
    update: &mut IncrementalDocument,
    holder: ObjectId,
    font: ObjectId,
) -> Result<Vec<u8>, Unstampable> {
    update.opt_clone_object_to_new_document(holder)?;
    let holder = update.new_document.get_dictionary_mut(holder)?;
    if !holder.has(b"Resources") {
        holder.set("Resources", Dictionary::new());
    }
    let mut resources = holder.get_mut(b"Resources")?;
    if let Object::Reference(id) = *resources {
        update.opt_clone_object_to_new_document(id)?;
        resources = update.new_document.get_object_mut(id)?;
    }
    let resources = resources.as_dict_mut()?;
    if !resources.has(b"Font") {
        resources.set("Font", Dictionary::new());
    }
    let mut fonts = resources.get_mut(b"Font")?;
    if let Object::Reference(id) = *fonts {
        update.opt_clone_object_to_new_document(id)?;
        fonts = update.new_document.get_object_mut(id)?;
    }
    let fonts = fonts.as_dict_mut()?;
    let added = fonts
        .iter()
        .find(|(_, value)| matches!(value, Object::Reference(id) if *id == font));
    if let Some((name, _)) = added {
        return Ok(name.clone());
    }
    // One more name than the page has fonts, so one of them is free.
    let name = (0..=fonts.len())
        .map(|number| format!("{FONT_NAME}{number}").into_bytes())
        .find(|name| !fonts.has(name))
        .ok_or(Unstampable::Unreadable)?;
    fonts.set(name.clone(), font);
    Ok(name)
}

/// The page or page tree node whose dictionary holds each entry a page may inherit (ISO
/// 32000-1, 7.7.3.4); none when neither the page nor any node above it has the entry.
#[derive(Clone, Copy, Default)]
struct Holders {
    resources: Option<ObjectId>,
    media_box: Option<ObjectId>,
    crop_box: Option<ObjectId>,
    rotate: Option<ObjectId>,
}

/// The holders of the entries `page` inherits, found by following `/Parent` as a viewer does.
/// Each node is read once for all the pages below it, as `tree` keeps what was found for it, so
/// that a deep tree costs no more than its size; a loop of parents ends where it closes.
fn holders(document: &Document, tree: &mut HashMap<ObjectId, Holders>, page: ObjectId) -> Holders {
    let mut chain = Vec::new();
    let mut on_chain = HashSet::new();
    let mut above = Holders::default();
    let mut next = Some(page);
    while let Some(id) = next {
        if let Some(known) = tree.get(&id) {
            above = *known;
            break;
        }
        if !on_chain.insert(id) {
            break;
        }
        chain.push(id);
        next = document
            .get_dictionary(id)
            .and_then(|node| node.get(b"Parent"))
            .and_then(Object::as_reference)
            .ok();
    }
    for &id in chain.iter().rev() {
        let node = document.get_dictionary(id).ok();
        let held = |key: &[u8], inherited: Option<ObjectId>| {
            if node.is_some_and(|node| node.has(key)) {
                Some(id)
            } else {
                inherited
            }
        };
        above = Holders {
            resources: held(b"Resources", above.resources),
            media_box: held(b"MediaBox", above.media_box),
            crop_box: held(b"CropBox", above.crop_box),
            rotate: held(b"Rotate", above.rotate),
        };
        tree.insert(id, above);
    }
    above
}

/// The value of `key` in its holder.
fn held<'a>(document: &'a Document, holder: Option<ObjectId>, key: &[u8]) -> Option<&'a Object> {
    let value = document.get_dictionary(holder?).ok()?.get(key).ok()?;
    document.dereference(value).ok().map(|(_, value)| value)
}

/// The font size and text matrix that run the line along the foot of the page as displayed,
/// after the page's rotation (ISO 32000-1, 7.7.3.3), inside its visible box. The line is set at
/// `FONT_SIZE`, or smaller when that is too wide to fit between the margins; `width` is its width
/// at a size of 1.
fn placement(
    document: &Document,
    holders: Holders,
    width: f32,
) -> Result<(f32, [f32; 6]), Unstampable> {
    let [left, bottom, right, top] = visible_box(document, holders)?;
    let rotation = match held(document, holders.rotate, b"Rotate") {
        Some(rotate) => (rotate.as_float()? as i64).rem_euclid(360),
        None => 0,
    };
    let (across, matrix) = match rotation {
        90 => (
            top - bottom,
            [0.0, 1.0, -1.0, 0.0, right - MARGIN, bottom + MARGIN],
        ),
        180 => (
            right - left,
            [-1.0, 0.0, 0.0, -1.0, right - MARGIN, top - MARGIN],
        ),
        270 => (
            top - bottom,
            [0.0, -1.0, 1.0, 0.0, left + MARGIN, top - MARGIN],
        ),
        _ => (
            right - left,
            [1.0, 0.0, 0.0, 1.0, left + MARGIN, bottom + MARGIN],
        ),
    };
    let size = FONT_SIZE.min((across - 2.0 * MARGIN) / width);
    if !size.is_finite() || size <= 0.0 {
        return Err(Unstampable::Unreadable);
    }
    Ok((size, matrix))
}

/// The page's crop box, or its media box when it has none, as left, bottom, right and top.
fn visible_box(document: &Document, holders: Holders) -> lopdf::Result<[f32; 4]> {
    let missing = || lopdf::Error::DictKey("MediaBox".to_owned());
    let found = held(document, holders.crop_box, b"CropBox")
        .or_else(|| held(document, holders.media_box, b"MediaBox"))
        .ok_or_else(missing)?;
    let corners = found
        .as_array()?
        .iter()
        .map(|corner| {
            document
                .dereference(corner)
                .and_then(|(_, corner)| corner.as_float())
        })
        .collect::<lopdf::Result<Vec<f32>>>()?;
    let [x0, y0, x1, y1] = corners[..] else {
        return Err(missing());
    };
    Ok([x0.min(x1), y0.min(y1), x0.max(x1), y0.max(y1)])
}

#[cfg(test)]
mod tests;
