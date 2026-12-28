//! An archive written from readable text, so that the fuzzer changes the files inside a ZIP
//! archive and not its compressed bytes. Each file starts with the byte 0x1E, then its name to the
//! end of the line, then its content.
use std::io::{Cursor, Write};

/// The archive, or `None` when the text names no file or a name twice.
pub fn archive(data: &[u8]) -> Option<Vec<u8>> {
    let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let options =
        zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
    let mut files = 0;
    for file in data.split(|byte| *byte == 0x1e).skip(1) {
        let end = file.iter().position(|byte| *byte == b'\n')?;
        let name = std::str::from_utf8(&file[..end]).ok()?;
        writer.start_file(name, options).ok()?;
        writer.write_all(&file[end + 1..]).ok()?;
        files += 1;
    }
    (files > 0).then(|| writer.finish().ok().map(Cursor::into_inner))?
}
