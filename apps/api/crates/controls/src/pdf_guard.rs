//! Byte-level preflight only. These checks do not limit parser memory, CPU or
//! stack use. Full document processing belongs in the bounded PDF command.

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
            if !hex.iter().all(u8::is_ascii_hexdigit) {
                return None;
            }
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

/// Cheap common check for both traditional and modern PDFs.
pub fn check_header(pdf: &[u8], limit: usize) -> Result<(), LoadError> {
    if pdf.len() > limit {
        return Err(LoadError::TooLarge);
    }
    if !pdf.starts_with(b"%PDF-") {
        return Err(LoadError::Unsupported);
    }
    Ok(())
}

fn skip_layout(mut bytes: &[u8]) -> &[u8] {
    loop {
        bytes = skip_space(bytes);
        if !bytes.starts_with(b"%") {
            return bytes;
        }
        let end = bytes
            .iter()
            .position(|b| matches!(b, b'\n' | b'\r'))
            .unwrap_or(bytes.len());
        bytes = &bytes[end..];
    }
}

// Read just the top-level names of the dictionary following a trailer keyword.
// A /Prev elsewhere (in particular in an outline) is not a table pointer.
fn trailer<'a>(pdf: &[u8], mut rest: &'a [u8]) -> Result<&'a [u8], LoadError> {
    let Some(start) = skip_layout(rest).strip_prefix(b"<<") else {
        return Ok(rest);
    };
    rest = start;
    let mut depth = 1usize;
    let mut string = 0usize;
    while let Some((&byte, tail)) = rest.split_first() {
        let current = rest;
        rest = tail;
        if string != 0 {
            match byte {
                b'\\' => rest = rest.get(1..).ok_or(LoadError::Unsupported)?,
                b'(' => string += 1,
                b')' => string -= 1,
                _ => {}
            }
            continue;
        }
        match byte {
            b'(' => string = 1,
            b'%' => rest = skip_layout(current),
            b'<' if rest.starts_with(b"<") => {
                depth += 1;
                rest = &rest[1..];
            }
            b'<' => {
                let end = rest
                    .iter()
                    .position(|b| *b == b'>')
                    .ok_or(LoadError::Unsupported)?;
                rest = &rest[end + 1..];
            }
            b'>' if rest.starts_with(b">") => {
                rest = &rest[1..];
                depth -= 1;
                if depth == 0 {
                    return Ok(rest);
                }
            }
            b'/' if depth == 1 => {
                if let Some(offset) =
                    after_name(rest, b"Prev").or_else(|| after_name(rest, b"XRefStm"))
                    && !table_at(pdf, skip_layout(offset))
                {
                    return Err(LoadError::Unsupported);
                }
            }
            _ => {}
        }
    }
    Err(LoadError::Unsupported)
}

/// Static PDFs use a traditional table in each revision.
pub fn check_static(pdf: &[u8], limit: usize) -> Result<(), LoadError> {
    check_header(pdf, limit)?;
    if !pdf.trim_ascii_end().ends_with(b"%%EOF") {
        return Err(LoadError::Unsupported);
    }
    for name in pdf.split(|b| *b == b'/').skip(1) {
        if after_name(name, b"Encrypt").is_some() {
            return Err(LoadError::Encrypted);
        }
        if after_name(name, b"ObjStm").is_some() {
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
    const TRAILER: &[u8] = b"trailer";
    let mut rest = pdf;
    while let Some(index) = rest.windows(TRAILER.len()).position(|w| w == TRAILER) {
        let boundary = index == 0 || whitespace(&rest[index - 1]);
        rest = &rest[index + TRAILER.len()..];
        if boundary {
            rest = trailer(pdf, rest)?;
        }
    }
    Ok(())
}
