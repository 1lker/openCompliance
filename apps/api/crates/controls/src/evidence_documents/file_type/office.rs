//! Bounded validation of macro-free Office Open XML packages. No part is executed or rendered.

use std::{
    collections::HashSet,
    io::{self, Cursor, Read},
};

use quick_xml::{
    Reader, XmlVersion,
    events::{BytesStart, Event},
};

const MAX_ENTRIES: usize = 2_000;
const MAX_ENTRY: u64 = 32 * 1024 * 1024;
const MAX_TOTAL: u64 = 96 * 1024 * 1024;
const MAX_RATIO: u64 = 200;
const MAX_TYPES: u64 = 2 * 1024 * 1024;
const TYPES: &str = "[Content_Types].xml";
const NS: &str = "http://schemas.openxmlformats.org/package/2006/content-types";

pub(super) fn valid(bytes: &[u8], main_part: &str, main_type: &str) -> bool {
    validate(bytes, main_part, main_type).is_some()
}

fn validate(bytes: &[u8], main_part: &str, main_type: &str) -> Option<()> {
    // Disallow self-extracting archives and ambiguous packages with repeated part names.
    if !bytes.starts_with(b"PK\x03\x04") {
        return None;
    }
    let mut archive = zip::ZipArchive::new(Cursor::new(bytes)).ok()?;
    if archive.is_empty() || archive.len() > MAX_ENTRIES {
        return None;
    }
    let mut names = HashSet::new();
    let mut total = 0u64;
    let mut content_types = None;
    let mut main_found = false;
    for index in 0..archive.len() {
        let mut entry = archive.by_index(index).ok()?;
        let name = entry.name().ok()?.into_owned();
        let normalized = name.to_ascii_lowercase();
        if name.starts_with('/')
            || name.contains(['\\', '%', '\0'])
            || name.split('/').any(|s| s == "." || s == "..")
            || normalized.rsplit('/').next() == Some("vbaproject.bin")
            || !names.insert(normalized)
        {
            return None;
        }
        let size = entry.size();
        let compressed = entry.compressed_size();
        total = total.checked_add(size)?;
        if size > MAX_ENTRY
            || total > MAX_TOTAL
            || (size > 0 && (compressed == 0 || size > compressed.saturating_mul(MAX_RATIO)))
        {
            return None;
        }
        if name == main_part && !entry.is_dir() && size > 0 {
            main_found = true;
        }
        if name == TYPES {
            if entry.is_dir() || size > MAX_TYPES {
                return None;
            }
            let mut data = Vec::new();
            entry
                .by_ref()
                .take(MAX_TYPES + 1)
                .read_to_end(&mut data)
                .ok()?;
            if data.len() as u64 != size {
                return None;
            }
            content_types = Some(data);
        } else {
            // Read every entry to check decompression and CRC, not just ZIP directory metadata.
            let read = io::copy(&mut entry.by_ref().take(MAX_ENTRY + 1), &mut io::sink()).ok()?;
            if read != size {
                return None;
            }
        }
    }
    if !main_found || !valid_types(&content_types?, main_part, main_type) {
        return None;
    }
    Some(())
}

fn attribute(element: &BytesStart<'_>, key: &str) -> Option<String> {
    let mut found = None;
    for attribute in element.attributes() {
        let attribute = attribute.ok()?;
        // Package content-type tokens never need character references. Reject them so a
        // macro-enabled type cannot be hidden behind an XML escape.
        if attribute.value.contains('&') {
            return None;
        }
        if attribute.key.as_ref() == key {
            if found.is_some() {
                return None;
            }
            found = Some(
                attribute
                    .normalized_value(XmlVersion::Implicit1_0)
                    .ok()?
                    .into_owned(),
            );
        }
    }
    found
}

fn valid_types(bytes: &[u8], main_part: &str, main_type: &str) -> bool {
    let Ok(xml) = std::str::from_utf8(bytes) else {
        return false;
    };
    let mut reader = Reader::from_str(xml);
    let mut depth = 0usize;
    let mut root = false;
    let mut closed = false;
    let mut found = false;
    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                if depth > 1 {
                    return false;
                }
                if depth == 0 {
                    if root
                        || e.name().as_ref() != "Types"
                        || attribute(&e, "xmlns").as_deref() != Some(NS)
                    {
                        return false;
                    }
                    root = true;
                } else if depth == 1 && !check_type(&e, main_part, main_type, &mut found) {
                    return false;
                }
                depth += 1;
            }
            Ok(Event::Empty(e))
                if depth == 1 && !check_type(&e, main_part, main_type, &mut found) =>
            {
                return false;
            }
            Ok(Event::Empty(_)) if depth == 1 => {}
            Ok(Event::Empty(_)) => return false,
            Ok(Event::End(_)) => {
                if depth == 0 {
                    return false;
                }
                depth -= 1;
                if depth == 0 {
                    closed = true;
                }
            }
            Ok(Event::DocType(_) | Event::GeneralRef(_) | Event::CData(_) | Event::PI(_))
            | Err(_) => return false,
            Ok(Event::Eof) => return root && closed && depth == 0 && found,
            Ok(Event::Text(e)) if !e.as_ref().bytes().all(|byte| byte.is_ascii_whitespace()) => {
                return false;
            }
            _ => {}
        }
    }
}

fn check_type(e: &BytesStart<'_>, main_part: &str, main_type: &str, found: &mut bool) -> bool {
    let name = e.name();
    if name.as_ref() != "Default" && name.as_ref() != "Override" {
        return false;
    }
    // The root declares the content-types namespace; a child cannot switch namespaces and
    // still describe an Office package part.
    for attr in e.attributes() {
        let Ok(attr) = attr else {
            return false;
        };
        if attr.key.as_ref() == "xmlns" || attr.key.as_ref().starts_with("xmlns:") {
            return false;
        }
    }
    let Some(content_type) = attribute(e, "ContentType") else {
        return false;
    };
    let lower = content_type.to_ascii_lowercase();
    // Excel 4.0 macro sheets and VBA parts need not use a macro-enabled main type.
    if lower.contains("macro") || lower.contains("vba") {
        return false;
    }
    if name.as_ref() == "Override" {
        let Some(part) = attribute(e, "PartName") else {
            return false;
        };
        if part == format!("/{main_part}") {
            if *found || content_type != main_type {
                return false;
            }
            *found = true;
        }
    } else if attribute(e, "Extension").is_none() {
        return false;
    }
    true
}
