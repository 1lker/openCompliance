//! Whether a PDF is only a document: nothing in it runs, sends, opens another file or carries one.

use lopdf::{Dictionary, Document, Object, xref::XrefEntry};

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

/// What a link a person clicks may open.
const LINKS: &[&[u8]] = &[b"http://", b"https://", b"mailto:", b"tel:"];

pub(super) fn is_inert(document: &Document) -> bool {
    is_inert_dictionary(document, &document.trailer, 0)
        && document
            .objects
            .values()
            .all(|object| is_inert_object(document, object, 0))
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
    !REFUSED_KEYS.iter().any(|key| dictionary.has(key))
        && !names(b"S", REFUSED_ACTIONS)
        && !names(b"Type", REFUSED_KINDS)
        && !names(b"Subtype", REFUSED_KINDS)
        && opens_a_link()
        && dictionary
            .iter()
            .all(|(_, value)| is_inert_object(document, value, depth + 1))
}
