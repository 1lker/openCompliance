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
const REL_NS: &str = "http://schemas.openxmlformats.org/package/2006/relationships";
const HYPERLINKS: [&str; 2] = [
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink",
    "http://purl.oclc.org/ooxml/officeDocument/relationships/hyperlink",
];

pub(super) fn valid(bytes: &[u8], main_part: &str, main_type: &str) -> bool {
    validate(bytes, main_part, main_type).is_some()
}

fn validate(bytes: &[u8], main_part: &str, main_type: &str) -> Option<()> {
    // Disallow self-extracting archives and ambiguous packages with repeated part names.
    if !bytes.starts_with(b"PK\x03\x04") || !clean_end(bytes) {
        return None;
    }
    let mut archive = zip::ZipArchive::new(Cursor::new(bytes)).ok()?;
    if archive.is_empty()
        || archive.len() > MAX_ENTRIES
        || archive.offset() != 0
        || archive.has_duplicate_names()
        || archive.has_overlapping_entries().ok()?
    {
        return None;
    }
    let mut names = HashSet::new();
    let mut total = 0u64;
    let mut content_types = None;
    let mut main_found = false;
    let mut first_header = u64::MAX;
    for index in 0..archive.len() {
        let mut entry = archive.by_index(index).ok()?;
        first_header = first_header.min(entry.header_start());
        let name = entry.name().ok()?.into_owned();
        let normalized = name.to_ascii_lowercase();
        if name.starts_with('/')
            || name.contains(['\\', '%', '\0'])
            || name.split('/').any(|s| s == "." || s == "..")
            || normalized.rsplit('/').next() == Some("vbaproject.bin")
            || normalized
                .split('/')
                .any(|part| part.starts_with("activex"))
            || !names.insert(normalized.clone())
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
        if name == TYPES || normalized.ends_with(".rels") {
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
            if name == TYPES {
                content_types = Some(data);
            } else if !valid_relationships(&data) {
                return None;
            }
        } else {
            // Read every entry to check decompression and CRC, not just ZIP directory metadata.
            let read = io::copy(&mut entry.by_ref().take(MAX_ENTRY + 1), &mut io::sink()).ok()?;
            if read != size {
                return None;
            }
        }
    }
    if first_header != 0 || !main_found || !valid_types(&content_types?, main_part, main_type) {
        return None;
    }
    Some(())
}

// Bound the central directory before the ZIP reader allocates it, and refuse trailing data,
// multi-disk and ZIP64 archives. Office evidence is already limited to 8 MiB compressed.
fn clean_end(bytes: &[u8]) -> bool {
    if bytes.len() < 22 {
        return false;
    }
    let start = bytes.len().saturating_sub(22 + u16::MAX as usize);
    for pos in (start..=bytes.len() - 22).rev() {
        if &bytes[pos..pos + 4] != b"PK\x05\x06" {
            continue;
        }
        let u16_at = |offset| u16::from_le_bytes([bytes[pos + offset], bytes[pos + offset + 1]]);
        let u32_at =
            |offset| u32::from_le_bytes(bytes[pos + offset..pos + offset + 4].try_into().unwrap());
        let count = u16_at(10) as usize;
        if pos + 22 + u16_at(20) as usize == bytes.len()
            && u16_at(4) == 0
            && u16_at(6) == 0
            && u16_at(8) as usize == count
            && (1..=MAX_ENTRIES).contains(&count)
            && (u32_at(16) as u64 + u32_at(12) as u64) == pos as u64
        {
            return true;
        }
    }
    false
}

fn relationship_attribute(element: &BytesStart<'_>, key: &str) -> Option<String> {
    let mut found = None;
    for item in element.attributes() {
        let item = item.ok()?;
        if item.key.as_ref() == "xmlns" || item.key.as_ref().contains(':') {
            return None;
        }
        if item.key.as_ref() == key {
            if found.is_some() {
                return None;
            }
            found = Some(
                item.normalized_value(XmlVersion::Implicit1_0)
                    .ok()?
                    .into_owned(),
            );
        }
    }
    found
}

fn relationship(element: &BytesStart<'_>, ids: &mut HashSet<String>) -> bool {
    if element.name().as_ref() != "Relationship" {
        return false;
    }
    let Some(id) = relationship_attribute(element, "Id") else {
        return false;
    };
    let Some(kind) = relationship_attribute(element, "Type") else {
        return false;
    };
    let Some(target) = relationship_attribute(element, "Target") else {
        return false;
    };
    if id.is_empty()
        || target.is_empty()
        || !ids.insert(id)
        || kind.to_ascii_lowercase().contains("activex")
    {
        return false;
    }
    match relationship_attribute(element, "TargetMode").as_deref() {
        Some("External") => HYPERLINKS.contains(&kind.as_str()),
        None | Some("Internal") => !target.contains([':', '\\', '%']) && !target.starts_with("//"),
        _ => false,
    }
}

fn valid_relationships(bytes: &[u8]) -> bool {
    let Ok(xml) = std::str::from_utf8(bytes) else {
        return false;
    };
    let mut reader = Reader::from_str(xml);
    let mut depth = 0usize;
    let mut root = false;
    let mut closed = false;
    let mut ids = HashSet::new();
    loop {
        match reader.read_event() {
            Ok(Event::Start(e))
                if depth == 0
                    && !root
                    && e.name().as_ref() == "Relationships"
                    && attribute(&e, "xmlns").as_deref() == Some(REL_NS) =>
            {
                root = true;
                depth = 1;
            }
            Ok(Event::Empty(e))
                if depth == 0
                    && !root
                    && e.name().as_ref() == "Relationships"
                    && attribute(&e, "xmlns").as_deref() == Some(REL_NS) =>
            {
                root = true;
                closed = true;
            }
            Ok(Event::Start(e)) if depth == 1 && relationship(&e, &mut ids) => depth = 2,
            Ok(Event::Empty(e)) if depth == 1 && relationship(&e, &mut ids) => {}
            Ok(Event::End(_)) if depth > 0 => {
                depth -= 1;
                if depth == 0 {
                    closed = true;
                }
            }
            Ok(Event::Decl(_) | Event::Comment(_)) => {}
            Ok(Event::Text(e)) if e.as_ref().bytes().all(|byte| byte.is_ascii_whitespace()) => {}
            Ok(Event::Eof) => return root && closed && depth == 0,
            _ => return false,
        }
    }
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
    if lower.contains("macro") || lower.contains("vba") || lower.contains("activex") {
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
