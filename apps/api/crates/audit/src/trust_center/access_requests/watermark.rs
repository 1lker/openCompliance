//! The line a grant download stamps on every page of a PDF: who the file was shared with, when,
//! and through which Trust Center, so a copy that travels further still names its grant.
//!
//! The line is appended as an incremental update (ISO 32000-1, 7.5.6), so the stored file stays
//! byte for byte at the start of the copy, and a signature still covers the bytes it signed. It is
//! written in the face the policy PDFs embed, so every letter of a name or title prints as itself.
//!
//! The stored file is untrusted input. A PDF that cannot carry the line is never served without
//! it: publishing it on request is refused with the reason, and so is a download of one published
//! before that check. Every file that is not a PDF is served as stored. The stamp runs in a child
//! process with its own limits (`process`), so that a file the PDF library reads at a cost out of
//! proportion to its size stops that process, not the server.

use std::{
    cell::Cell,
    collections::{HashMap, HashSet},
    num::NonZeroUsize,
    sync::{
        Arc, LazyLock,
        atomic::{AtomicBool, Ordering},
    },
};

use chrono::{DateTime, Datelike as _, TimeZone as _, Utc};
use lopdf::{
    DecompressError, Dictionary, Document, IncrementalDocument, LoadOptions, Object, ObjectId,
    ObjectStream, Stream, StringFormat,
    content::{Content, Operation},
    dictionary,
    xref::XrefRecovery,
};
use open_compliance_controls::pdf_guard;
use tokio::sync::Semaphore;

use super::MAX_WATERMARK_BYTES;
use crate::{
    ErrorCode,
    control_register::policies::pdf::{EmbeddedLine, embedded_line},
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

mod process;

#[cfg(all(target_os = "linux", any(test, feature = "test-support")))]
pub use process::memory_budget;
pub use process::{STAMP_COMMAND, stamp_command};
#[cfg(any(test, feature = "test-support"))]
pub use process::{STAMP_MEMORY, STAMP_TIME, stamp_with_program};

/// Stamps that run at once: no more than one for each processor, so that downloads of large PDFs
/// cannot take every processor, nor every thread of the blocking pool that file reads also use;
/// and on Linux no more than the memory budget holds at `STAMP_MEMORY` each, so that stamps do
/// not push the server into swap. Counted once, at the first stamp.
static STAMP_SLOTS: LazyLock<usize> = LazyLock::new(stamp_slots);
static STAMPS: LazyLock<Arc<Semaphore>> = LazyLock::new(|| Arc::new(Semaphore::new(*STAMP_SLOTS)));

/// A budget that cannot be read leaves one slot, as a budget below one stamp does.
#[cfg(target_os = "linux")]
fn stamp_slots() -> usize {
    let per_stamp = u64::try_from(process::STAMP_MEMORY).unwrap_or(u64::MAX);
    process::memory_budget().map_or(1, |budget| process::slots(processors(), budget, per_stamp))
}

/// Elsewhere no address space limit applies, so only the processors bound the stamps.
#[cfg(not(target_os = "linux"))]
fn stamp_slots() -> usize {
    processors()
}

fn processors() -> usize {
    std::thread::available_parallelism().map_or(1, NonZeroUsize::get)
}

/// Takes every stamp slot until the permit is dropped, for tests of what waits for one.
#[cfg(any(test, feature = "test-support"))]
pub async fn hold_every_stamp_slot() -> tokio::sync::OwnedSemaphorePermit {
    let slots = u32::try_from(*STAMP_SLOTS).expect("stamp slots fit a semaphore");
    Arc::clone(&STAMPS)
        .acquire_many_owned(slots)
        .await
        .expect("the stamp semaphore is never closed")
}

/// Whether a stamp runs on a thread of this process instead of in a child process. Only tests
/// set it: their program is a test binary, which has no stamp command.
static ON_THIS_PROCESS: AtomicBool = AtomicBool::new(cfg!(test));

/// Runs every later stamp of this process on one of its own threads, for tests whose program has
/// no stamp command.
#[cfg(any(test, feature = "test-support"))]
pub fn stamp_on_this_process() {
    ON_THIS_PROCESS.store(true, Ordering::Relaxed);
}

thread_local! {
    /// How many more bytes the object streams of the PDF this thread is loading may inflate to,
    /// or why one of them was refused. Set before each load; a thread that never set it refuses
    /// every object stream.
    static OBJECT_STREAM_ROOM: Cell<Result<usize, Unstampable>> =
        const { Cell::new(Err(Unstampable::Unreadable)) };
}

/// Why a PDF cannot carry the line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unstampable {
    /// The file, what it inflates to, or the stamped copy is past the evidence store's limit.
    TooLarge,
    /// The file is encrypted, and a copy must neither drop nor bypass its protection.
    Encrypted,
    /// The file cannot be read as a PDF whose every page the line reaches.
    Unreadable,
    /// The server cannot establish enough memory to start the stamp safely.
    InsufficientMemory,
}

impl Unstampable {
    pub(crate) fn code(self) -> ErrorCode {
        match self {
            Self::TooLarge => ErrorCode::PdfTooLarge,
            Self::Encrypted => ErrorCode::PdfEncrypted,
            Self::Unreadable => ErrorCode::PdfUnreadable,
            Self::InsufficientMemory => ErrorCode::PdfInsufficientMemory,
        }
    }
}

impl From<lopdf::Error> for Unstampable {
    fn from(_: lopdf::Error) -> Self {
        Self::Unreadable
    }
}

/// The line stamped on a PDF that `email` downloads through `title` at `at`.
pub(crate) fn line(email: &str, title: &str, at: DateTime<Utc>) -> String {
    format!(
        "Shared with {email} on {} via {title}",
        at.format("%-d %B %Y")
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
        Some(
            Arc::clone(&STAMPS)
                .acquire_owned()
                .await
                .expect("the stamp semaphore is never closed"),
        )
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
    if pdf.len() > MAX_WATERMARK_BYTES {
        return Err(Unstampable::TooLarge);
    }
    let on_this_process = ON_THIS_PROCESS.load(Ordering::Relaxed);
    tokio::spawn(async move {
        let _slot = slot;
        if on_this_process {
            tokio::task::spawn_blocking(move || stamp(&pdf, &line))
                .await
                .unwrap_or(Err(Unstampable::Unreadable))
        } else {
            process::stamp_in_child(&line, &pdf).await
        }
    })
    .await
    .unwrap_or(Err(Unstampable::Unreadable))
}

/// The in-process path uses the static document loader.
fn stamp(pdf: &[u8], line: &str) -> Result<Vec<u8>, Unstampable> {
    let previous = pdf_guard::load(pdf, MAX_WATERMARK_BYTES).map_err(|reason| match reason {
        pdf_guard::LoadError::Encrypted => Unstampable::Encrypted,
        pdf_guard::LoadError::TooLarge => Unstampable::TooLarge,
        pdf_guard::LoadError::Unsupported => Unstampable::Unreadable,
    })?;
    stamp_document(pdf, line, previous)
}

/// The stamp command installs its process limits before using the full reader.
fn stamp_in_child(pdf: &[u8], line: &str) -> Result<Vec<u8>, Unstampable> {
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

/// Every page of the page tree once, in order (ISO 32000-1, 7.7.3). Unlike lopdf's own walk,
/// which stops after as many kids as the file has objects and below a set depth, it reaches every
/// page a viewer shows, and visits each node and each array of kids once however often the tree
/// lists it. A kid that is neither a page nor a node, or is missing, refuses the file.
fn pages(document: &Document) -> Result<Vec<ObjectId>, Unstampable> {
    let root = document.catalog()?.get(b"Pages")?.as_reference()?;
    let mut pages = Vec::new();
    let mut seen = HashSet::new();
    let mut pending = vec![root];
    while let Some(id) = pending.pop() {
        if !seen.insert(id) {
            continue;
        }
        let node = document.get_dictionary(id)?;
        let kind = node.get(b"Type").and_then(Object::as_name).ok();
        match kind {
            Some(b"Page") => pages.push(id),
            None if !node.has(b"Kids") => pages.push(id),
            Some(b"Pages") | None => {
                let mut kids = node.get(b"Kids")?;
                if let Object::Reference(array) = *kids {
                    if !seen.insert(array) {
                        continue;
                    }
                    kids = document.get_object(array)?;
                }
                for kid in kids.as_array()?.iter().rev() {
                    pending.push(kid.as_reference()?);
                }
            }
            Some(_) => return Err(Unstampable::Unreadable),
        }
    }
    if pages.is_empty() {
        return Err(Unstampable::Unreadable);
    }
    Ok(pages)
}

/// Reads the PDF. Every stream that loading inflates stays within the evidence store's object
/// limit, and so do its object streams all together; an object stream is read only when its
/// members cannot overlap, so that reading it costs no more than its size.
fn load_in_child(pdf: &[u8]) -> Result<Document, Unstampable> {
    OBJECT_STREAM_ROOM.set(Ok(MAX_WATERMARK_BYTES));
    let options = LoadOptions {
        filter: Some(bounded_object_streams),
        max_decompressed_size: Some(MAX_WATERMARK_BYTES),
        ..LoadOptions::default()
    };
    let loaded = Document::load_mem_with_options(pdf, options);
    OBJECT_STREAM_ROOM.replace(Err(Unstampable::Unreadable))?;
    loaded.map_err(load_error)
}

fn load_error(error: lopdf::Error) -> Unstampable {
    match error {
        lopdf::Error::Decompress(DecompressError::MemoryLimitExceeded { .. }) => {
            Unstampable::TooLarge
        }
        _ => Unstampable::Unreadable,
    }
}

/// lopdf's load filter. It sees each object before lopdf reads an object stream's members out of
/// it, and lets the object stream in only while it fits what is left of the room; every other
/// object passes as it is. lopdf keeps what the filter returns for a member of an object stream,
/// and the object it passed in for any other object, the only kind that can be a stream.
fn bounded_object_streams(id: ObjectId, object: &mut Object) -> Option<(ObjectId, Object)> {
    let Object::Stream(stream) = &*object else {
        return Some((id, object.clone()));
    };
    if stream.dict.has_type(b"ObjStm") {
        let room = OBJECT_STREAM_ROOM.get().and_then(|room| {
            room.checked_sub(object_stream_size(stream, room)?)
                .ok_or(Unstampable::TooLarge)
        });
        OBJECT_STREAM_ROOM.set(room);
        if room.is_err() {
            return None;
        }
    }
    Some((id, Object::Null))
}

/// The inflated size of an object stream, at most `room`, whose members each read in full within
/// their own stretch of it, before the next one starts. Its offsets then increase, as ISO
/// 32000-1 (7.5.7) requires, and no member is read twice however many entries point into it.
fn object_stream_size(stream: &Stream, room: usize) -> Result<usize, Unstampable> {
    let content = stream
        .get_plain_content_with_limit(room)
        .map_err(load_error)?;
    let first = stream
        .dict
        .get(b"First")
        .and_then(Object::as_i64)
        .ok()
        .and_then(|first| usize::try_from(first).ok())
        .ok_or(Unstampable::Unreadable)?;
    let (Some(index), Some(members)) = (content.get(..first), content.get(first..)) else {
        return Err(Unstampable::Unreadable);
    };
    // The index as lopdf reads it: numbers between white space, and comments to the line's end.
    let numbers = std::str::from_utf8(index)
        .map_err(|_| Unstampable::Unreadable)?
        .split(['\r', '\n'])
        .flat_map(|line| {
            line.split('%')
                .next()
                .unwrap_or_default()
                .split_whitespace()
        })
        .map(|number| number.parse::<usize>().map_err(|_| Unstampable::Unreadable))
        .collect::<Result<Vec<usize>, _>>()?;
    let entries: Vec<&[usize]> = numbers.chunks_exact(2).collect();
    for (position, entry) in entries.iter().enumerate() {
        let (number, start) = (entry[0], entry[1]);
        let end = entries
            .get(position + 1)
            .map_or(members.len(), |next| next[1]);
        let own = members
            .get(start..end)
            .filter(|own| !own.is_empty())
            .ok_or(Unstampable::Unreadable)?;
        let mut alone = format!("{number} 0\n").into_bytes();
        let header = i64::try_from(alone.len()).map_err(|_| Unstampable::Unreadable)?;
        alone.extend_from_slice(own);
        let alone = Stream::new(dictionary! { "N" => 1, "First" => header }, alone);
        if ObjectStream::new(&alone)?.objects.len() != 1 {
            return Err(Unstampable::Unreadable);
        }
    }
    Ok(content.len())
}

/// Draws the line after each page's own content, which is wrapped in a save and a restore of
/// the graphics state so that nothing it leaves behind can move or hide the line.
fn stamp_pages(
    update: &mut IncrementalDocument,
    pages: &[ObjectId],
    line: &str,
) -> Result<(), Unstampable> {
    // The bundled face, which the policy PDFs embed and test.
    let text = embedded_line(line).map_err(|_| Unstampable::Unreadable)?;
    let font = add_font_objects(&mut update.new_document, &text)?;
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
        let font_name = add_font(update, holders.resources.unwrap_or(page), font)?;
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
        let operations = vec![
            Operation::new("Q", vec![]),
            Operation::new("q", vec![]),
            Operation::new("BT", vec![]),
            Operation::new("Tf", vec![Object::Name(font_name), size.into()]),
            Operation::new("g", vec![GRAY.into()]),
            Operation::new("Tm", Vec::from(matrix.map(Object::from))),
            Operation::new(
                "Tj",
                vec![Object::String(
                    text.codes.clone(),
                    StringFormat::Hexadecimal,
                )],
            ),
            Operation::new("ET", vec![]),
            Operation::new("Q", vec![]),
        ];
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

/// Adds the line's font, a Type 0 font over the subset of the face that prints it, and returns
/// its ID.
fn add_font_objects(document: &mut Document, text: &EmbeddedLine) -> lopdf::Result<ObjectId> {
    let font = &text.font;
    let length = i64::try_from(font.font_file.len()).unwrap_or(i64::MAX);
    let mut file = Stream::new(dictionary! { "Length1" => length }, font.font_file.clone());
    file.compress()?;
    let file = document.try_add_object(file)?;
    let to_unicode =
        document.try_add_object(Stream::new(Dictionary::new(), font.to_unicode.clone()))?;
    let name = || Object::Name(font.base_font.clone().into_bytes());
    let descriptor = document.try_add_object(dictionary! {
        "Type" => "FontDescriptor",
        "FontName" => name(),
        "Flags" => i64::from(font.flags),
        "FontBBox" => font.bbox.map(Object::from).to_vec(),
        "ItalicAngle" => font.italic_angle,
        "Ascent" => font.ascent,
        "Descent" => font.descent,
        "CapHeight" => font.cap_height,
        "StemV" => font.stem_v,
        "FontFile2" => file,
    })?;
    let widths: Vec<Object> = font.widths.iter().copied().map(Object::from).collect();
    let descendant = document.try_add_object(dictionary! {
        "Type" => "Font",
        "Subtype" => "CIDFontType2",
        "BaseFont" => name(),
        "CIDSystemInfo" => dictionary! {
            "Registry" => Object::string_literal("Adobe"),
            "Ordering" => Object::string_literal("Identity"),
            "Supplement" => 0,
        },
        "FontDescriptor" => descriptor,
        "DW" => 0,
        "W" => vec![Object::Integer(0), Object::Array(widths)],
        "CIDToGIDMap" => "Identity",
    })?;
    document.try_add_object(dictionary! {
        "Type" => "Font",
        "Subtype" => "Type0",
        "BaseFont" => name(),
        "Encoding" => "Identity-H",
        "DescendantFonts" => vec![Object::Reference(descendant)],
        "ToUnicode" => to_unicode,
    })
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
