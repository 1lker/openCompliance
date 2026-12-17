//! Strict loading of static PDFs with traditional cross-reference tables.
use lopdf::{Document, LoadOptions};

#[derive(Debug)]
pub enum LoadError {
    Encrypted,
    Unsupported,
    TooLarge,
}

// PDF names can encode each byte as #xx. Compare only a bounded prefix and
// leave the following bytes available for parsing the associated offset.
fn after_name<'a>(mut input: &'a [u8], name: &[u8]) -> Option<&'a [u8]> {
    for expected in name {
        let (&first, rest) = input.split_first()?;
        let byte = if first == b'#' {
            let (hex, tail) = rest.split_at_checked(2)?;
            input = tail;
            u8::from_str_radix(std::str::from_utf8(hex).ok()?, 16).ok()?
        } else {
            input = rest;
            first
        };
        if byte != *expected {
            return None;
        }
    }
    input
        .first()
        .is_none_or(|b| whitespace(b) || b"()<>[]{}/%".contains(b))
        .then_some(input)
}

fn whitespace(byte: &u8) -> bool {
    b" \t\r\n\x0c\0".contains(byte)
}

fn skip_space(mut input: &[u8]) -> &[u8] {
    while input.first().is_some_and(whitespace) {
        input = &input[1..];
    }
    input
}

fn table_at(pdf: &[u8], value: &[u8]) -> bool {
    let value = skip_space(value);
    let digits = value.strip_prefix(b"+").unwrap_or(value);
    let end = digits.iter().take_while(|b| b.is_ascii_digit()).count();
    let Some(offset) = std::str::from_utf8(&digits[..end])
        .ok()
        .and_then(|s| s.parse::<usize>().ok())
    else {
        return false;
    };
    pdf.get(offset..)
        .and_then(|section| section.strip_prefix(b"xref"))
        .and_then(|rest| rest.first())
        .is_some_and(whitespace)
}

fn check_tables(pdf: &[u8]) -> Result<(), LoadError> {
    if !pdf.starts_with(b"%PDF-") || !pdf.trim_ascii_end().ends_with(b"%%EOF") {
        return Err(LoadError::Unsupported);
    }
    // Check all named pointers, including those in earlier trailers. This is
    // conservative even for unreachable objects and never follows a cycle.
    for name in pdf.split(|b| *b == b'/').skip(1) {
        if after_name(name, b"Encrypt").is_some() {
            return Err(LoadError::Encrypted);
        }
        if after_name(name, b"ObjStm").is_some() {
            return Err(LoadError::Unsupported);
        }
        if let Some(offset) = after_name(name, b"Prev").or_else(|| after_name(name, b"XRefStm"))
            && !table_at(pdf, offset)
        {
            return Err(LoadError::Unsupported);
        }
    }
    const START: &[u8] = b"startxref";
    let marker = pdf
        .windows(START.len())
        .rposition(|w| w == START)
        .ok_or(LoadError::Unsupported)?;
    if !table_at(pdf, &pdf[marker + START.len()..]) {
        return Err(LoadError::Unsupported);
    }
    Ok(())
}

/// Check the file before the reader resolves any indirect objects. Strict mode
/// keeps the reader on the same offsets, without nearby-offset recovery.
pub fn load(pdf: &[u8], limit: usize) -> Result<Document, LoadError> {
    if pdf.len() > limit {
        return Err(LoadError::TooLarge);
    }
    check_tables(pdf)?;
    let options = LoadOptions {
        strict: true,
        ..LoadOptions::with_max_decompressed_size(limit)
    };
    let doc = Document::load_mem_with_options(pdf, options).map_err(|error| match error {
        lopdf::Error::Decompress(lopdf::DecompressError::MemoryLimitExceeded { .. }) => {
            LoadError::TooLarge
        }
        _ => LoadError::Unsupported,
    })?;
    if doc.is_encrypted() || doc.was_encrypted() || doc.trailer.has(b"Encrypt") {
        return Err(LoadError::Encrypted);
    }
    Ok(doc)
}
