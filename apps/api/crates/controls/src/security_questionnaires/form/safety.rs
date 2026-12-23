//! Whether a PDF is only a document: nothing in it runs, sends, opens another file or carries one.

use lopdf::{Dictionary, Document, Object, xref::XrefEntry};

use crate::pdf_load::object_streams;

/// How deep the parts of one object may be nested.
const DEPTH_MAX: usize = 64;

/// Entries that start something, carry a file or point to one, or that a change would break.
const REFUSED_KEYS: &[&[u8]] = &[
    b"JS",
    b"JavaScript",
    b"EmbeddedFiles",
    b"EF",
    b"AF",
    b"Collection",
    b"XFA",
    b"NeedsRendering",
    b"RichMediaContent",
    b"Perms",
    b"Encrypt",
];

/// Actions (ISO 32000-1, 12.6.4) that run code, reach out of the file or play something.
const REFUSED_ACTIONS: &[&[u8]] = &[
    b"JavaScript",
    b"Launch",
    b"SubmitForm",
    b"ImportData",
    b"GoToR",
    b"GoToE",
    b"GoToDp",
    b"Thread",
    b"Rendition",
    b"RichMediaExecute",
    b"Movie",
    b"Sound",
    b"GoTo3DView",
];

/// Kinds of object and annotation that carry a file, a program or something to play.
const REFUSED_KINDS: &[&[u8]] = &[
    b"EmbeddedFile",
    b"Filespec",
    b"FileAttachment",
    b"RichMedia",
    b"Screen",
    b"Movie",
    b"Sound",
    b"3D",
    b"PS",
];

/// What an `AA` entry's actions wait for (ISO 32000-1, 12.6.3).
const TRIGGERS: &[&[u8]] = &[
    b"E", b"X", b"D", b"U", b"Fo", b"Bl", b"PO", b"PC", b"PV", b"PI", b"O", b"C", b"K", b"F", b"V",
    b"WC", b"WS", b"DS", b"WP", b"DP",
];

/// What a link a person clicks may open.
const LINKS: &[&[u8]] = &[b"http://", b"https://", b"mailto:", b"tel:"];

/// Names of the above that are refused wherever the file has them, also in what another reader may
/// find and this one does not: an earlier version of an object, or an entry given twice. They are
/// long enough not to turn up in compressed data by chance.
const REFUSED_NAMES: &[&[u8]] = &[
    b"JavaScript",
    b"Launch",
    b"SubmitForm",
    b"ImportData",
    b"EmbeddedFile",
    b"EmbeddedFiles",
    b"RichMedia",
    b"RichMediaExecute",
    b"Rendition",
    b"GoTo3DView",
];
/// The entries whose value is one of these names.
const NAMING_KEYS: &[&[u8]] = &[b"S", b"Type", b"Subtype"];
/// The longest of these names, each character of which may be written as `#` and two digits.
const REFUSED_NAME_BYTES: usize = 16 * 3;

pub(super) fn is_inert(pdf: &[u8], document: &Document) -> bool {
    let Ok(streams) = object_streams(document) else {
        return false;
    };
    !names_something_refused(pdf)
        && !streams
            .iter()
            .any(|content| names_something_refused(content))
        && opens_quietly(document)
        && is_inert_dictionary(document, &document.trailer, 0)
        && document
            .objects
            .values()
            .all(|object| is_inert_object(document, object, 0))
}

/// Whether the bytes hold one of [`REFUSED_NAMES`], also with its characters escaped. One written
/// right after a word, as in "Java/JavaScript", is text unless the word is an entry a name follows.
fn names_something_refused(bytes: &[u8]) -> bool {
    bytes
        .iter()
        .enumerate()
        .filter(|(_, byte)| **byte == b'/')
        .any(|(at, _)| {
            if !REFUSED_NAMES.contains(&name_at(bytes, at).as_slice()) {
                return false;
            }
            let word = bytes[..at]
                .iter()
                .rev()
                .take(REFUSED_NAME_BYTES)
                .take_while(|byte| is_regular(**byte))
                .count();
            word == 0
                || (at > word
                    && bytes[at - word - 1] == b'/'
                    && NAMING_KEYS.contains(&name_at(bytes, at - word - 1).as_slice()))
        })
}

/// Whether a byte is part of a name or a number rather than what ends it.
fn is_regular(byte: u8) -> bool {
    byte.is_ascii_graphic() && !b"()<>[]{}/%".contains(&byte)
}

/// The name that starts with the slash at `at`, as far as the longest one refused goes.
fn name_at(bytes: &[u8], at: usize) -> Vec<u8> {
    let digit = |byte: Option<&u8>| char::from(*byte?).to_digit(16);
    let written = &bytes[at + 1..];
    let mut written = &written[..written.len().min(REFUSED_NAME_BYTES)];
    let mut name = Vec::new();
    while let Some((byte, after)) = written.split_first().filter(|(byte, _)| is_regular(**byte)) {
        match (digit(after.first()), digit(after.get(1))) {
            (Some(high), Some(low)) if *byte == b'#' => {
                name.push(u8::try_from(high * 16 + low).unwrap_or_default());
                written = &after[2..];
            }
            _ => {
                name.push(*byte);
                written = after;
            }
        }
    }
    name
}

/// Whether opening the file only shows a page of it.
fn opens_quietly(document: &Document) -> bool {
    let Ok(catalog) = document.catalog() else {
        return false;
    };
    if !catalog.has(b"OpenAction") {
        return true;
    }
    match catalog.get_deref(b"OpenAction", document) {
        Ok(Object::Dictionary(action)) => {
            !action.has(b"Next")
                && action
                    .get_deref(b"S", document)
                    .and_then(Object::as_name)
                    .is_ok_and(|kind| kind == b"GoTo")
        }
        Ok(Object::Array(_) | Object::Name(_) | Object::String(..)) => true,
        _ => false,
    }
}

fn is_inert_object(document: &Document, object: &Object, depth: usize) -> bool {
    if depth > DEPTH_MAX {
        return false;
    }
    match object {
        Object::Dictionary(dictionary) => is_inert_dictionary(document, dictionary, depth),
        Object::Stream(stream) => {
            // The content of these is in another file.
            !stream.dict.has(b"F")
                && !stream.dict.has(b"Ref")
                && is_inert_dictionary(document, &stream.dict, depth)
        }
        Object::Array(items) => items
            .iter()
            .all(|item| is_inert_object(document, item, depth + 1)),
        // An object the table names and the reader could not read may still be read by a viewer.
        Object::Reference(id) => {
            document.has_object(*id)
                || !matches!(
                    document.reference_table.get(id.0),
                    Some(XrefEntry::Normal { .. } | XrefEntry::Compressed { .. })
                )
        }
        _ => true,
    }
}

fn is_inert_dictionary(document: &Document, dictionary: &Dictionary, depth: usize) -> bool {
    let names = |key: &[u8], refused: &[&[u8]]| {
        dictionary
            .get_deref(key, document)
            .and_then(Object::as_name)
            .is_ok_and(|name| refused.contains(&name))
    };
    let opens_a_link = || {
        dictionary.get_deref(b"URI", document).map_or(true, |link| {
            // The catalog's own entry of this name only holds the base of the links.
            link.as_dict().is_ok()
                || link.as_str().is_ok_and(|link| {
                    let link = link.to_ascii_lowercase();
                    LINKS.iter().any(|start| link.starts_with(start))
                })
        })
    };
    // Actions that start by themselves. The look of a button's state may have the same name: a
    // stream, whose dictionary some readers take for the actions when it has any.
    let starts_something = || match dictionary.get_deref(b"AA", document) {
        Ok(Object::Dictionary(_)) => true,
        Ok(Object::Stream(look)) => TRIGGERS.iter().any(|trigger| look.dict.has(trigger)),
        _ => false,
    };
    !REFUSED_KEYS.iter().any(|key| dictionary.has(key))
        && !starts_something()
        && !names(b"S", REFUSED_ACTIONS)
        && !names(b"Type", REFUSED_KINDS)
        && !names(b"Subtype", REFUSED_KINDS)
        && opens_a_link()
        && dictionary
            .iter()
            .all(|(_, value)| is_inert_object(document, value, depth + 1))
}
