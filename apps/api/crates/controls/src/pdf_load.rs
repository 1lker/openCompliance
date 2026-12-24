//! What every command that changes a customer's or a stored PDF shares: a reader that costs no more
//! than the file's size, the pages in order, and the bundled faces as font objects. Only for the
//! child process of [`crate::pdf_process`], whose limits hold the rest.

use std::{
    cell::Cell,
    collections::{HashMap, HashSet},
};

use lopdf::{
    DecompressError, Dictionary, Document, LoadOptions, Object, ObjectId, ObjectStream, Stream,
    dictionary, xref::XrefEntry,
};
use open_compliance_core::evidence_store::MAX_OBJECT_BYTES;

use crate::{
    control_register::policies::pdf::{EmbeddedFont, Outlines},
    pdf_process::Unstampable,
};

thread_local! {
    /// How many more bytes the object streams of the PDF this thread is loading may inflate to,
    /// or why one of them was refused. Set before each load; a thread that never set it refuses
    /// every object stream.
    static OBJECT_STREAM_ROOM: Cell<Result<usize, Unstampable>> =
        const { Cell::new(Err(Unstampable::Unreadable)) };
}

/// Reads the PDF. Every stream that loading inflates stays within the evidence store's object
/// limit, and so do its object streams all together; an object stream is read only when its
/// members cannot overlap, so that reading it costs no more than its size.
pub fn load_in_child(pdf: &[u8]) -> Result<Document, Unstampable> {
    OBJECT_STREAM_ROOM.set(Ok(MAX_OBJECT_BYTES));
    let options = LoadOptions {
        filter: Some(bounded_object_streams),
        max_decompressed_size: Some(MAX_OBJECT_BYTES),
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
    let numbers = index_numbers(index)?;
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

/// The index of an object stream as lopdf reads it: numbers between white space, and comments to the
/// line's end. Each pair is a member's object number and where it starts.
fn index_numbers(index: &[u8]) -> Result<Vec<usize>, Unstampable> {
    std::str::from_utf8(index)
        .map_err(|_| Unstampable::Unreadable)?
        .split(['\r', '\n'])
        .flat_map(|line| {
            line.split('%')
                .next()
                .unwrap_or_default()
                .split_whitespace()
        })
        .map(|number| number.parse().map_err(|_| Unstampable::Unreadable))
        .collect()
}

/// The inflated object streams of a loaded file, once it is sure that every reader finds the same
/// objects in them: none lists an object twice, and the cross-reference table points at each member
/// by its true place. lopdf goes by the number alone, and other readers by the place.
pub fn object_streams(document: &Document) -> Result<Vec<Vec<u8>>, Unstampable> {
    let mut members: HashMap<u32, Vec<usize>> = HashMap::new();
    let mut contents = Vec::new();
    for (id, object) in &document.objects {
        let Object::Stream(stream) = object else {
            continue;
        };
        if !stream.dict.has_type(b"ObjStm") {
            continue;
        }
        // Loading held them to the same room all together.
        let content = stream
            .get_plain_content_with_limit(MAX_OBJECT_BYTES)
            .map_err(load_error)?;
        let first = stream.dict.get(b"First").and_then(Object::as_i64)?;
        let index = usize::try_from(first)
            .ok()
            .and_then(|first| content.get(..first))
            .ok_or(Unstampable::Unreadable)?;
        let numbers: Vec<usize> = index_numbers(index)?
            .chunks_exact(2)
            .map(|entry| entry[0])
            .collect();
        if numbers.iter().collect::<HashSet<_>>().len() != numbers.len() {
            return Err(Unstampable::Unreadable);
        }
        members.insert(id.0, numbers);
        contents.push(content);
    }
    let is_true_place = |number: u32, entry: &XrefEntry| match entry {
        XrefEntry::Compressed { container, index } => members
            .get(container)
            .and_then(|numbers| numbers.get(usize::from(*index)))
            .is_some_and(|at| u32::try_from(*at) == Ok(number)),
        _ => true,
    };
    document
        .reference_table
        .entries
        .iter()
        .all(|(number, entry)| is_true_place(*number, entry))
        .then_some(contents)
        .ok_or(Unstampable::Unreadable)
}

/// Every page of the page tree once, in order (ISO 32000-1, 7.7.3). Unlike lopdf's own walk,
/// which stops after as many kids as the file has objects and below a set depth, it reaches every
/// page a viewer shows, and visits each node and each array of kids once however often the tree
/// lists it. A kid that is neither a page nor a node, or is missing, refuses the file.
pub fn pages(document: &Document) -> Result<Vec<ObjectId>, Unstampable> {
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

/// Adds a Type 0 font over the subset of a bundled face, and returns its ID.
pub fn add_font_objects(document: &mut Document, font: &EmbeddedFont) -> lopdf::Result<ObjectId> {
    let length = i64::try_from(font.font_file.len()).unwrap_or(i64::MAX);
    let (file_key, file_entries, subtype) = match font.outlines {
        Outlines::TrueType => (
            "FontFile2",
            dictionary! { "Length1" => length },
            "CIDFontType2",
        ),
        Outlines::Cff => (
            "FontFile3",
            dictionary! { "Subtype" => "CIDFontType0C" },
            "CIDFontType0",
        ),
    };
    let mut file = Stream::new(file_entries, font.font_file.clone());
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
        file_key => file,
    })?;
    let widths: Vec<Object> = font.widths.iter().copied().map(Object::from).collect();
    let mut descendant = dictionary! {
        "Type" => "Font",
        "Subtype" => subtype,
        "BaseFont" => name(),
        "CIDSystemInfo" => dictionary! {
            "Registry" => Object::string_literal("Adobe"),
            "Ordering" => Object::string_literal("Identity"),
            "Supplement" => 0,
        },
        "FontDescriptor" => descriptor,
        "DW" => 0,
        "W" => vec![Object::Integer(0), Object::Array(widths)],
    };
    if matches!(font.outlines, Outlines::TrueType) {
        descendant.set("CIDToGIDMap", "Identity");
    }
    let descendant = document.try_add_object(descendant)?;
    document.try_add_object(dictionary! {
        "Type" => "Font",
        "Subtype" => "Type0",
        "BaseFont" => Object::Name(font.type0_name().into_bytes()),
        "Encoding" => "Identity-H",
        "DescendantFonts" => vec![Object::Reference(descendant)],
        "ToUnicode" => to_unicode,
    })
}
