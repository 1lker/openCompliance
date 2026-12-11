//! The stored (uncompressed) ZIP layout of a handoff package: written entry by entry so document
//! bytes can stream, and read back strictly by the offline verifier.
//!
//! Only the exact layout the exporter writes is accepted on reading: stored entries without
//! encryption or data descriptors, laid out back to back from the first byte, each local header
//! equal to the one [`Writer`] writes for its central record, then the central directory and the
//! end records exactly as [`Writer::finish`] writes them. No byte of the file is left unchecked
//! that another ZIP reader could extract or act on: no gaps, prefixes, extra fields beyond the
//! ZIP64 field the writer emits, comments or file attributes.
//!
//! Archives past the classic limits (an entry, an offset or the central directory at 4 GiB, or
//! 65,535 entries) use the ZIP64 records, written only where a value does not fit.

use std::io::{self, Read, Seek, SeekFrom};

use chrono::{DateTime, Datelike, Timelike, Utc};

const LOCAL_SIGNATURE: u32 = 0x0403_4b50;
const CENTRAL_SIGNATURE: u32 = 0x0201_4b50;
const END_SIGNATURE: u32 = 0x0605_4b50;
const ZIP64_END_SIGNATURE: u32 = 0x0606_4b50;
const ZIP64_LOCATOR_SIGNATURE: u32 = 0x0706_4b50;
const LOCAL_HEADER_LEN: u64 = 30;
const CENTRAL_HEADER_LEN: u64 = 46;
const END_RECORD_LEN: u64 = 22;
const ZIP64_END_RECORD_LEN: u64 = 56;
const ZIP64_LOCATOR_LEN: u64 = 20;
/// The ZIP64 end record's size field counts the bytes after itself.
const ZIP64_END_RECORD_REMAINDER: u64 = ZIP64_END_RECORD_LEN - 12;
/// The end record may be followed by a comment of at most this many bytes. The exporter writes
/// none, but one is looked for so it can be refused as such.
const MAX_COMMENT_LEN: u64 = u16::MAX as u64;
/// Largest central directory read into memory when opening a handoff package, reusing the
/// handoff package's 8 MiB metadata/artifact budget (`audit_engagement::handoff::MAX_DOWNLOAD_BYTES`,
/// matching `evidence_store::MAX_OBJECT_BYTES`).
pub(crate) const MAX_CENTRAL_DIRECTORY_BYTES: u64 =
    crate::audit_engagement::handoff::MAX_DOWNLOAD_BYTES as u64;
/// Maximum bytes from the start of the central directory through the end-of-central-directory
/// record (central directory + optional ZIP64 end record and locator + classic end record).
const MAX_TAIL_BYTES: u64 =
    MAX_CENTRAL_DIRECTORY_BYTES + ZIP64_END_RECORD_LEN + ZIP64_LOCATOR_LEN + END_RECORD_LEN;
/// Maximum bytes of one local header emitted by [`Writer`] (fixed header + u16 name + optional
/// 20-byte ZIP64 size extra field).
const MAX_LOCAL_HEADER_BYTES: u64 = LOCAL_HEADER_LEN + u16::MAX as u64 + 20;
/// Version 2.0 of the format: stored entries in folders.
const VERSION_NEEDED: u16 = 20;
/// Version 4.5 of the format: ZIP64 records.
const VERSION_ZIP64: u16 = 45;
/// The header ID of the ZIP64 extended information extra field.
const ZIP64_EXTRA_ID: u16 = 0x0001;
/// A 32-bit size or offset field that holds this value is in the ZIP64 field instead.
const ZIP64_MARK_32: u32 = u32::MAX;
/// A 16-bit entry count that holds this value is in the ZIP64 end record instead.
const ZIP64_MARK_16: u16 = u16::MAX;
/// File names are UTF-8.
const UTF8_NAMES: u16 = 1 << 11;
/// Encrypted entries and entries whose sizes follow their data are refused on reading.
const UNSUPPORTED_FLAGS: u16 = 1 | 1 << 3 | 1 << 6;
const STORED: u16 = 0;
/// DOS dates start in 1980.
const DOS_EPOCH_YEAR: i32 = 1980;

/// A file name longer than a ZIP entry name can be.
#[derive(Debug, Eq, PartialEq)]
pub struct TooLarge;

/// Writes the headers of a stored archive. The caller sends each local header followed by the
/// entry's bytes, then the bytes [`Writer::finish`] returns.
pub struct Writer {
    time: u16,
    date: u16,
    offset: u64,
    central: Vec<u8>,
    entries: u64,
}

impl Writer {
    pub fn new(modified: DateTime<Utc>) -> Self {
        let year = u16::try_from((modified.year() - DOS_EPOCH_YEAR).clamp(0, 127)).unwrap_or(0);
        let date = (year << 9) | ((modified.month() as u16) << 5) | modified.day() as u16;
        let time = ((modified.hour() as u16) << 11)
            | ((modified.minute() as u16) << 5)
            | (modified.second() as u16 / 2);
        Self::with_stamp(time, date)
    }

    fn with_stamp(time: u16, date: u16) -> Self {
        Self {
            time,
            date,
            offset: 0,
            central: Vec::new(),
            entries: 0,
        }
    }

    /// The local header for the next entry. Its bytes must follow it immediately.
    pub fn entry(&mut self, name: &str, bytes: &[u8]) -> Result<Vec<u8>, TooLarge> {
        let size = u64::try_from(bytes.len()).map_err(|_| TooLarge)?;
        self.header(name, size, crc32(bytes))
    }

    /// The local header for the next entry of `size` bytes with this CRC-32.
    fn header(&mut self, name: &str, size: u64, crc: u32) -> Result<Vec<u8>, TooLarge> {
        let name_len = u16::try_from(name.len()).map_err(|_| TooLarge)?;
        let offset = self.offset;
        let large_size = size >= u64::from(ZIP64_MARK_32);
        let large_offset = offset >= u64::from(ZIP64_MARK_32);
        let small = |value: u64, large: bool| -> Result<u32, TooLarge> {
            if large {
                Ok(ZIP64_MARK_32)
            } else {
                u32::try_from(value).map_err(|_| TooLarge)
            }
        };

        let mut local_extra = Vec::new();
        if large_size {
            put16(&mut local_extra, ZIP64_EXTRA_ID);
            put16(&mut local_extra, 16);
            put64(&mut local_extra, size);
            put64(&mut local_extra, size);
        }
        let local_version = if large_size {
            VERSION_ZIP64
        } else {
            VERSION_NEEDED
        };
        let local_header_base = usize::try_from(LOCAL_HEADER_LEN).map_err(|_| TooLarge)?;
        let mut local = Vec::with_capacity(
            local_header_base
                .checked_add(name.len())
                .and_then(|len| len.checked_add(local_extra.len()))
                .ok_or(TooLarge)?,
        );
        put32(&mut local, LOCAL_SIGNATURE);
        put16(&mut local, local_version);
        self.common(&mut local, crc, small(size, large_size)?, name_len);
        put16(
            &mut local,
            u16::try_from(local_extra.len()).map_err(|_| TooLarge)?,
        );
        local.extend_from_slice(name.as_bytes());
        local.extend_from_slice(&local_extra);

        let mut fields = Vec::new();
        if large_size {
            put64(&mut fields, size);
            put64(&mut fields, size);
        }
        if large_offset {
            put64(&mut fields, offset);
        }
        let mut central_extra = Vec::new();
        if !fields.is_empty() {
            put16(&mut central_extra, ZIP64_EXTRA_ID);
            put16(
                &mut central_extra,
                u16::try_from(fields.len()).map_err(|_| TooLarge)?,
            );
            central_extra.extend_from_slice(&fields);
        }
        let central_version = if central_extra.is_empty() {
            VERSION_NEEDED
        } else {
            VERSION_ZIP64
        };
        put32(&mut self.central, CENTRAL_SIGNATURE);
        put16(&mut self.central, central_version);
        put16(&mut self.central, central_version);
        let mut common = Vec::new();
        self.common(&mut common, crc, small(size, large_size)?, name_len);
        self.central.extend_from_slice(&common);
        // Extra field length, then no comment, disk number 0, no internal or external attributes.
        put16(
            &mut self.central,
            u16::try_from(central_extra.len()).map_err(|_| TooLarge)?,
        );
        put16(&mut self.central, 0);
        put16(&mut self.central, 0);
        put16(&mut self.central, 0);
        put32(&mut self.central, 0);
        put32(&mut self.central, small(offset, large_offset)?);
        self.central.extend_from_slice(name.as_bytes());
        self.central.extend_from_slice(&central_extra);

        self.entries = self.entries.checked_add(1).ok_or(TooLarge)?;
        let local_len = u64::try_from(local.len()).map_err(|_| TooLarge)?;
        self.offset = self
            .offset
            .checked_add(local_len)
            .and_then(|next| next.checked_add(size))
            .ok_or(TooLarge)?;
        Ok(local)
    }

    fn common(&self, out: &mut Vec<u8>, crc: u32, size: u32, name_len: u16) {
        put16(out, UTF8_NAMES);
        put16(out, STORED);
        put16(out, self.time);
        put16(out, self.date);
        put32(out, crc);
        put32(out, size);
        put32(out, size);
        put16(out, name_len);
    }

    /// The central directory and end records.
    pub fn finish(self) -> Vec<u8> {
        let size = self.central.len() as u64;
        let offset = self.offset;
        let large = self.entries >= u64::from(ZIP64_MARK_16)
            || size >= u64::from(ZIP64_MARK_32)
            || offset >= u64::from(ZIP64_MARK_32);
        let mut out = self.central;
        if large {
            let zip64_end = offset + size;
            put32(&mut out, ZIP64_END_SIGNATURE);
            put64(&mut out, ZIP64_END_RECORD_REMAINDER);
            put16(&mut out, VERSION_ZIP64);
            put16(&mut out, VERSION_ZIP64);
            put32(&mut out, 0);
            put32(&mut out, 0);
            put64(&mut out, self.entries);
            put64(&mut out, self.entries);
            put64(&mut out, size);
            put64(&mut out, offset);
            put32(&mut out, ZIP64_LOCATOR_SIGNATURE);
            put32(&mut out, 0);
            put64(&mut out, zip64_end);
            put32(&mut out, 1);
        }
        let (count, size, offset) = if large {
            (ZIP64_MARK_16, ZIP64_MARK_32, ZIP64_MARK_32)
        } else {
            (self.entries as u16, size as u32, offset as u32)
        };
        put32(&mut out, END_SIGNATURE);
        put16(&mut out, 0);
        put16(&mut out, 0);
        put16(&mut out, count);
        put16(&mut out, count);
        put32(&mut out, size);
        put32(&mut out, offset);
        put16(&mut out, 0);
        out
    }
}

/// The length of the stored archive [`Writer`] writes for entries with these names and sizes.
pub(crate) fn archive_len<'a>(
    entries: impl IntoIterator<Item = (&'a str, u64)>,
) -> Result<u64, TooLarge> {
    let mut writer = Writer::with_stamp(0, 0);
    let mut len = 0;
    for (name, size) in entries {
        len += writer.header(name, size, 0)?.len() as u64 + size;
    }
    Ok(len + writer.finish().len() as u64)
}

/// One entry as the central directory records it.
#[derive(Debug)]
pub struct Entry {
    pub name: String,
    pub(crate) size: u64,
    crc: u32,
    /// Where the entry's bytes start, after its local header.
    data_offset: u64,
}

/// Why an archive cannot be read.
#[derive(Debug, Eq, PartialEq)]
pub enum ReadError {
    /// No end record: the file is cut short or is not a ZIP archive.
    Truncated,
    /// The records contradict each other, point outside the file, or are not laid out exactly as
    /// the exporter writes them.
    Malformed,
    /// The central directory exceeds the verifier's memory bound.
    TooLarge,
    /// An entry uses compression, encryption or another feature the exporter never writes.
    Unsupported(String),
    Io(io::ErrorKind),
}

impl From<io::Error> for ReadError {
    fn from(error: io::Error) -> Self {
        Self::Io(error.kind())
    }
}

/// What a central directory record states, read before it is compared with what the writer
/// writes for it.
struct Recorded {
    name: String,
    crc: u32,
    size: u64,
    time: u16,
    date: u16,
}

/// The entries of an archive, in central directory order, once the whole file is confirmed to
/// be laid out exactly as [`Writer`] writes it.
pub fn entries(file: &mut (impl Read + Seek)) -> Result<Vec<Entry>, ReadError> {
    let len = file.seek(SeekFrom::End(0))?;
    if len < END_RECORD_LEN {
        return Err(ReadError::Truncated);
    }
    let max_eocd_tail = END_RECORD_LEN + MAX_COMMENT_LEN;
    let tail_len = len.min(max_eocd_tail);
    let tail = read_at(file, len - tail_len, tail_len, max_eocd_tail)?;
    let end_len = usize::try_from(END_RECORD_LEN).map_err(|_| ReadError::Malformed)?;
    let search_max = tail.len().checked_sub(end_len).ok_or(ReadError::Truncated)?;
    let end = (0..=search_max)
        .rev()
        .find(|&at| {
            let comment_matches = get16(&tail, at + 20)
                .ok()
                .and_then(|comment| {
                    at.checked_add(end_len)?
                        .checked_add(usize::from(comment))
                })
                .is_some_and(|total| total == tail.len());
            get32(&tail, at).ok() == Some(END_SIGNATURE) && comment_matches
        })
        .ok_or(ReadError::Truncated)?;
    let record = tail.get(end..).ok_or(ReadError::Malformed)?;
    if get16(record, 20)? != 0 {
        return Err(ReadError::Malformed);
    }
    let end_offset = len
        .checked_sub(END_RECORD_LEN)
        .ok_or(ReadError::Truncated)?;
    let count = get16(record, 10)?;
    if get16(record, 4)? != 0 || get16(record, 6)? != 0 || get16(record, 8)? != count {
        return Err(ReadError::Unsupported("archive split across disks".into()));
    }
    let (central_offset, central_size) = if count == ZIP64_MARK_16
        || get32(record, 12)? == ZIP64_MARK_32
        || get32(record, 16)? == ZIP64_MARK_32
    {
        let zip64_meta_len = ZIP64_END_RECORD_LEN + ZIP64_LOCATOR_LEN;
        let zip64_end = end_offset
            .checked_sub(zip64_meta_len)
            .ok_or(ReadError::Malformed)?;
        let zip64 = read_at(file, zip64_end, zip64_meta_len, zip64_meta_len)?;
        if get32(&zip64, 0)? != ZIP64_END_SIGNATURE {
            return Err(ReadError::Malformed);
        }
        let size = get64(&zip64, 40)?;
        let offset = get64(&zip64, 48)?;
        if offset.checked_add(size) != Some(zip64_end) {
            return Err(ReadError::Malformed);
        }
        (offset, size)
    } else {
        let size = u64::from(get32(record, 12)?);
        let offset = u64::from(get32(record, 16)?);
        if offset.checked_add(size) != Some(end_offset) {
            return Err(ReadError::Malformed);
        }
        (offset, size)
    };
    if central_size > MAX_CENTRAL_DIRECTORY_BYTES {
        return Err(ReadError::TooLarge);
    }
    let tail_size = len
        .checked_sub(central_offset)
        .ok_or(ReadError::Malformed)?;
    if tail_size > MAX_TAIL_BYTES {
        return Err(ReadError::TooLarge);
    }
    let central_len = usize::try_from(central_size).map_err(|_| ReadError::TooLarge)?;
    // Everything from the central directory to the end of the file, as written.
    let written_tail = read_at(file, central_offset, tail_size, MAX_TAIL_BYTES)?;
    let central = written_tail
        .get(..central_len)
        .ok_or(ReadError::Malformed)?;
    let recorded = recorded_entries(central)?;

    let (time, date) = recorded
        .first()
        .map_or((0, 0), |entry| (entry.time, entry.date));
    let mut writer = Writer::with_stamp(time, date);
    let mut entries = Vec::with_capacity(recorded.len());
    let mut locals = Vec::with_capacity(recorded.len());
    for entry in recorded {
        let offset = writer.offset;
        let local = writer
            .header(&entry.name, entry.size, entry.crc)
            .map_err(|_| ReadError::Malformed)?;
        let local_len = u64::try_from(local.len()).map_err(|_| ReadError::Malformed)?;
        let data_offset = offset
            .checked_add(local_len)
            .ok_or(ReadError::Malformed)?;
        entries.push(Entry {
            data_offset,
            name: entry.name,
            size: entry.size,
            crc: entry.crc,
        });
        locals.push((offset, local));
    }
    if writer.offset != central_offset || writer.finish() != written_tail {
        return Err(ReadError::Malformed);
    }
    for (offset, expected) in locals {
        let expected_len = u64::try_from(expected.len()).map_err(|_| ReadError::Malformed)?;
        if read_at(file, offset, expected_len, MAX_LOCAL_HEADER_BYTES)? != expected {
            return Err(ReadError::Malformed);
        }
    }
    Ok(entries)
}

/// The central directory's records, refusing features the exporter never writes. Whether each
/// record is exactly what the writer writes is checked by the caller.
fn recorded_entries(central: &[u8]) -> Result<Vec<Recorded>, ReadError> {
    let central_header_len =
        usize::try_from(CENTRAL_HEADER_LEN).map_err(|_| ReadError::Malformed)?;
    let mut at = 0usize;
    let mut entries = Vec::new();
    while at < central.len() {
        let name_start = at
            .checked_add(central_header_len)
            .ok_or(ReadError::Malformed)?;
        if name_start > central.len() || get32(central, at)? != CENTRAL_SIGNATURE {
            return Err(ReadError::Malformed);
        }
        let flags = get16(central, at + 8)?;
        let method = get16(central, at + 10)?;
        let mut size = u64::from(get32(central, at + 24)?);
        let name_len = usize::from(get16(central, at + 28)?);
        let extra_len = usize::from(get16(central, at + 30)?);
        let comment_len = usize::from(get16(central, at + 32)?);
        let name_end = name_start
            .checked_add(name_len)
            .ok_or(ReadError::Malformed)?;
        let extra_end = name_end
            .checked_add(extra_len)
            .ok_or(ReadError::Malformed)?;
        let next = extra_end
            .checked_add(comment_len)
            .ok_or(ReadError::Malformed)?;
        if next > central.len() {
            return Err(ReadError::Malformed);
        }
        let name_bytes = central
            .get(name_start..name_end)
            .ok_or(ReadError::Malformed)?;
        let name = String::from_utf8(name_bytes.to_vec()).map_err(|_| ReadError::Malformed)?;
        if flags & UNSUPPORTED_FLAGS != 0 || method != STORED {
            return Err(ReadError::Unsupported(name));
        }
        if size == u64::from(ZIP64_MARK_32) {
            let extra = central
                .get(name_end..extra_end)
                .ok_or(ReadError::Malformed)?;
            if extra.len() < 12 || get16(extra, 0)? != ZIP64_EXTRA_ID {
                return Err(ReadError::Malformed);
            }
            size = get64(extra, 4)?;
        }
        entries.push(Recorded {
            name,
            crc: get32(central, at + 16)?,
            size,
            time: get16(central, at + 12)?,
            date: get16(central, at + 14)?,
        });
        at = next;
    }
    Ok(entries)
}

fn read_at(
    file: &mut (impl Read + Seek),
    offset: u64,
    len: u64,
    max_len: u64,
) -> Result<Vec<u8>, ReadError> {
    if len > max_len {
        return Err(ReadError::TooLarge);
    }
    let file_len = file.seek(SeekFrom::End(0))?;
    if offset.checked_add(len).is_none_or(|end| end > file_len) {
        return Err(ReadError::Malformed);
    }
    let alloc_len = usize::try_from(len).map_err(|_| ReadError::TooLarge)?;
    file.seek(SeekFrom::Start(offset))?;
    let mut bytes = vec![0; alloc_len];
    file.read_exact(&mut bytes)?;
    Ok(bytes)
}

/// Streams an entry's bytes to `sink`. Returns whether they match the CRC-32 the archive
/// recorded. The entry's headers were checked by [`entries`].
pub fn read_entry(
    file: &mut (impl Read + Seek),
    entry: &Entry,
    mut sink: impl FnMut(&[u8]),
) -> Result<bool, ReadError> {
    file.seek(SeekFrom::Start(entry.data_offset))?;
    let mut remaining = entry.size;
    let mut crc = Crc32::new();
    let mut buffer = vec![0; 64 * 1024];
    let buf_len = u64::try_from(buffer.len()).map_err(|_| ReadError::Malformed)?;
    while remaining > 0 {
        let take = usize::try_from(remaining.min(buf_len)).map_err(|_| ReadError::Malformed)?;
        let chunk = buffer.get_mut(..take).ok_or(ReadError::Malformed)?;
        file.read_exact(chunk)?;
        crc.update(chunk);
        sink(chunk);
        let taken = u64::try_from(take).map_err(|_| ReadError::Malformed)?;
        remaining -= taken;
    }
    Ok(crc.finish() == entry.crc)
}

fn put16(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn put32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn put64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn get16(bytes: &[u8], at: usize) -> Result<u16, ReadError> {
    let slice: [u8; 2] = at
        .checked_add(2)
        .and_then(|end| bytes.get(at..end))
        .and_then(|slice| slice.try_into().ok())
        .ok_or(ReadError::Malformed)?;
    Ok(u16::from_le_bytes(slice))
}

fn get32(bytes: &[u8], at: usize) -> Result<u32, ReadError> {
    let slice: [u8; 4] = at
        .checked_add(4)
        .and_then(|end| bytes.get(at..end))
        .and_then(|slice| slice.try_into().ok())
        .ok_or(ReadError::Malformed)?;
    Ok(u32::from_le_bytes(slice))
}

fn get64(bytes: &[u8], at: usize) -> Result<u64, ReadError> {
    let slice: [u8; 8] = at
        .checked_add(8)
        .and_then(|end| bytes.get(at..end))
        .and_then(|slice| slice.try_into().ok())
        .ok_or(ReadError::Malformed)?;
    Ok(u64::from_le_bytes(slice))
}

/// The CRC-32 (IEEE 802.3) the ZIP format records for each entry.
struct Crc32(u32);

const CRC_TABLE: [u32; 256] = {
    let mut table = [0; 256];
    let mut index = 0;
    while index < 256 {
        let mut value = index as u32;
        let mut bit = 0;
        while bit < 8 {
            value = if value & 1 == 1 {
                0xEDB8_8320 ^ (value >> 1)
            } else {
                value >> 1
            };
            bit += 1;
        }
        table[index] = value;
        index += 1;
    }
    table
};

impl Crc32 {
    fn new() -> Self {
        Self(u32::MAX)
    }

    fn update(&mut self, bytes: &[u8]) {
        for byte in bytes {
            self.0 = CRC_TABLE[((self.0 ^ u32::from(*byte)) & 0xFF) as usize] ^ (self.0 >> 8);
        }
    }

    fn finish(&self) -> u32 {
        !self.0
    }
}

pub fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = Crc32::new();
    crc.update(bytes);
    crc.finish()
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    fn archive(files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut writer = Writer::new(DateTime::from_timestamp(1_764_806_400, 0).unwrap());
        let mut out = Vec::new();
        for (name, bytes) in files {
            out.extend(writer.entry(name, bytes).unwrap());
            out.extend_from_slice(bytes);
        }
        out.extend(writer.finish());
        out
    }

    #[test]
    fn written_archives_read_back_with_their_lengths() {
        let files: [(&str, &[u8]); 2] = [("a.json", b"{}"), ("documents/1/v1/b.txt", b"hello")];
        let bytes = archive(&files);
        assert_eq!(
            archive_len(files.iter().map(|(name, data)| (*name, data.len() as u64))).unwrap(),
            bytes.len() as u64
        );
        let mut file = Cursor::new(bytes);
        let read = entries(&mut file).unwrap();
        assert_eq!(read.len(), 2);
        let mut content = Vec::new();
        assert!(
            read_entry(&mut file, &read[1], |chunk| content
                .extend_from_slice(chunk))
            .unwrap()
        );
        assert_eq!(read[1].name, "documents/1/v1/b.txt");
        assert_eq!(content, b"hello");
    }

    #[test]
    fn the_checksum_matches_the_reference_value() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    }

    #[test]
    fn a_cut_short_archive_is_reported_as_truncated() {
        let bytes = archive(&[("a.json", b"{}")]);
        for len in [0, 10, bytes.len() - 1] {
            assert_eq!(
                entries(&mut Cursor::new(&bytes[..len])).unwrap_err(),
                ReadError::Truncated
            );
        }
    }

    #[test]
    fn a_changed_byte_fails_the_recorded_checksum() {
        let mut bytes = archive(&[("a.json", b"{\"a\":1}")]);
        let at = LOCAL_HEADER_LEN as usize + "a.json".len() + 5;
        bytes[at] = b'2';
        let mut file = Cursor::new(bytes);
        let read = entries(&mut file).unwrap();
        assert!(!read_entry(&mut file, &read[0], |_| {}).unwrap());
    }

    #[test]
    fn more_entries_than_a_classic_end_record_counts_read_back_through_zip64() {
        let names: Vec<String> = (0..=u32::from(u16::MAX))
            .map(|index| format!("f/{index}"))
            .collect();
        let files: Vec<(&str, &[u8])> = names
            .iter()
            .map(|name| (name.as_str(), &b"x"[..]))
            .collect();
        let bytes = archive(&files);
        assert_eq!(
            archive_len(files.iter().map(|(name, data)| (*name, data.len() as u64))).unwrap(),
            bytes.len() as u64
        );
        let end = bytes.len() - END_RECORD_LEN as usize;
        assert_eq!(get16(&bytes, end + 10).unwrap(), ZIP64_MARK_16);
        let mut file = Cursor::new(bytes);
        let read = entries(&mut file).unwrap();
        assert_eq!(read.len(), names.len());
        let mut content = Vec::new();
        assert!(
            read_entry(&mut file, &read[names.len() - 1], |chunk| content
                .extend_from_slice(chunk))
            .unwrap()
        );
        assert_eq!(read[names.len() - 1].name, names[names.len() - 1]);
        assert_eq!(content, b"x");
    }

    /// A file of `len` bytes holding `parts` at their offsets and zeros elsewhere, so a layout
    /// past 4 GiB can be read without writing its data.
    struct Sparse {
        len: u64,
        parts: Vec<(u64, Vec<u8>)>,
        position: u64,
        bytes_read: u64,
    }

    impl Read for Sparse {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            let take = (buffer.len() as u64).min(self.len.saturating_sub(self.position)) as usize;
            buffer[..take].fill(0);
            for (offset, bytes) in &self.parts {
                let end = offset + bytes.len() as u64;
                let from = self.position.max(*offset);
                let until = (self.position + take as u64).min(end);
                if from < until {
                    buffer[(from - self.position) as usize..(until - self.position) as usize]
                        .copy_from_slice(
                            &bytes[(from - offset) as usize..(until - offset) as usize],
                        );
                }
            }
            self.position += take as u64;
            self.bytes_read += take as u64;
            Ok(take)
        }
    }

    impl Seek for Sparse {
        fn seek(&mut self, position: SeekFrom) -> io::Result<u64> {
            self.position = match position {
                SeekFrom::Start(at) => at,
                SeekFrom::End(delta) => self.len.checked_add_signed(delta).unwrap(),
                SeekFrom::Current(delta) => self.position.checked_add_signed(delta).unwrap(),
            };
            Ok(self.position)
        }
    }

    #[test]
    fn an_entry_and_an_offset_past_4_gib_read_back_through_zip64() {
        let large = u64::from(u32::MAX) + 1;
        let small = b"after the large entry";
        let mut writer = Writer::new(DateTime::from_timestamp(1_764_806_400, 0).unwrap());
        let mut parts = Vec::new();
        let first = writer.header("documents/1/v1/large.bin", large, 7).unwrap();
        let mut offset = first.len() as u64 + large;
        parts.push((0, first));
        let second = writer.entry("handoff.json", small).unwrap();
        let second_len = second.len() as u64;
        parts.push((offset, second));
        offset += second_len;
        parts.push((offset, small.to_vec()));
        offset += small.len() as u64;
        let end = writer.finish();
        let len = offset + end.len() as u64;
        parts.push((offset, end));
        assert_eq!(
            archive_len([
                ("documents/1/v1/large.bin", large),
                ("handoff.json", small.len() as u64)
            ])
            .unwrap(),
            len
        );
        let mut file = Sparse {
            len,
            parts,
            position: 0,
            bytes_read: 0,
        };
        let read = entries(&mut file).unwrap();
        assert_eq!(read[0].size, large);
        let mut content = Vec::new();
        assert!(
            read_entry(&mut file, &read[1], |chunk| content
                .extend_from_slice(chunk))
            .unwrap()
        );
        assert_eq!(content, small);
    }

    #[test]
    fn an_oversized_central_directory_is_refused_before_allocating() {
        let max_probe_read =
            END_RECORD_LEN + MAX_COMMENT_LEN + ZIP64_END_RECORD_LEN + ZIP64_LOCATOR_LEN;

        // Classic EOCD claiming a central directory 1 byte above MAX_CENTRAL_DIRECTORY_BYTES.
        let classic_central = MAX_CENTRAL_DIRECTORY_BYTES + 1;
        let mut classic_eocd = Vec::new();
        put32(&mut classic_eocd, END_SIGNATURE);
        put16(&mut classic_eocd, 0);
        put16(&mut classic_eocd, 0);
        put16(&mut classic_eocd, 1);
        put16(&mut classic_eocd, 1);
        put32(&mut classic_eocd, u32::try_from(classic_central).unwrap());
        put32(&mut classic_eocd, 0);
        put16(&mut classic_eocd, 0);
        let mut classic_file = Sparse {
            len: classic_central + END_RECORD_LEN,
            parts: vec![(classic_central, classic_eocd)],
            position: 0,
            bytes_read: 0,
        };
        assert_eq!(entries(&mut classic_file).unwrap_err(), ReadError::TooLarge);
        assert!(
            classic_file.bytes_read <= max_probe_read,
            "oversized classic central directory must be refused before reading it (read {} bytes)",
            classic_file.bytes_read
        );

        // ZIP64 EOCD claiming a 1 GiB central directory.
        let huge_central = 1024_u64 * 1024 * 1024;
        let mut zip64_tail = Vec::new();
        put32(&mut zip64_tail, ZIP64_END_SIGNATURE);
        put64(&mut zip64_tail, ZIP64_END_RECORD_REMAINDER);
        put16(&mut zip64_tail, VERSION_ZIP64);
        put16(&mut zip64_tail, VERSION_ZIP64);
        put32(&mut zip64_tail, 0);
        put32(&mut zip64_tail, 0);
        put64(&mut zip64_tail, 1);
        put64(&mut zip64_tail, 1);
        put64(&mut zip64_tail, huge_central);
        put64(&mut zip64_tail, 0);
        put32(&mut zip64_tail, ZIP64_LOCATOR_SIGNATURE);
        put32(&mut zip64_tail, 0);
        put64(&mut zip64_tail, huge_central);
        put32(&mut zip64_tail, 1);
        put32(&mut zip64_tail, END_SIGNATURE);
        put16(&mut zip64_tail, 0);
        put16(&mut zip64_tail, 0);
        put16(&mut zip64_tail, ZIP64_MARK_16);
        put16(&mut zip64_tail, ZIP64_MARK_16);
        put32(&mut zip64_tail, ZIP64_MARK_32);
        put32(&mut zip64_tail, ZIP64_MARK_32);
        put16(&mut zip64_tail, 0);
        let mut zip64_file = Sparse {
            len: huge_central + zip64_tail.len() as u64,
            parts: vec![(huge_central, zip64_tail)],
            position: 0,
            bytes_read: 0,
        };
        assert_eq!(entries(&mut zip64_file).unwrap_err(), ReadError::TooLarge);
        assert!(
            zip64_file.bytes_read <= max_probe_read,
            "oversized ZIP64 central directory must be refused before reading it (read {} bytes)",
            zip64_file.bytes_read
        );
    }

    #[test]
    fn a_lying_central_directory_is_refused_without_panicking() {
        // 1. Classic EOCD claiming central_size larger than the file.
        let mut bad_classic = Vec::new();
        put32(&mut bad_classic, END_SIGNATURE);
        put16(&mut bad_classic, 0);
        put16(&mut bad_classic, 0);
        put16(&mut bad_classic, 1);
        put16(&mut bad_classic, 1);
        put32(&mut bad_classic, u32::MAX - 1);
        put32(&mut bad_classic, 0);
        put16(&mut bad_classic, 0);
        assert_eq!(
            entries(&mut Cursor::new(bad_classic)).unwrap_err(),
            ReadError::Malformed
        );

        // 2. ZIP64 EOCD whose offset + size overflows u64.
        let mut overflow_zip64 = Vec::new();
        put32(&mut overflow_zip64, ZIP64_END_SIGNATURE);
        put64(&mut overflow_zip64, ZIP64_END_RECORD_REMAINDER);
        put16(&mut overflow_zip64, VERSION_ZIP64);
        put16(&mut overflow_zip64, VERSION_ZIP64);
        put32(&mut overflow_zip64, 0);
        put32(&mut overflow_zip64, 0);
        put64(&mut overflow_zip64, 1);
        put64(&mut overflow_zip64, 1);
        put64(&mut overflow_zip64, 64);
        put64(&mut overflow_zip64, u64::MAX - 16);
        put32(&mut overflow_zip64, ZIP64_LOCATOR_SIGNATURE);
        put32(&mut overflow_zip64, 0);
        put64(&mut overflow_zip64, 0);
        put32(&mut overflow_zip64, 1);
        put32(&mut overflow_zip64, END_SIGNATURE);
        put16(&mut overflow_zip64, 0);
        put16(&mut overflow_zip64, 0);
        put16(&mut overflow_zip64, ZIP64_MARK_16);
        put16(&mut overflow_zip64, ZIP64_MARK_16);
        put32(&mut overflow_zip64, ZIP64_MARK_32);
        put32(&mut overflow_zip64, ZIP64_MARK_32);
        put16(&mut overflow_zip64, 0);
        assert_eq!(
            entries(&mut Cursor::new(overflow_zip64)).unwrap_err(),
            ReadError::Malformed
        );

        // 3. Central directory record claiming name_len past the end of the central directory.
        let mut truncated_name = vec![0u8; CENTRAL_HEADER_LEN as usize];
        truncated_name[0..4].copy_from_slice(&CENTRAL_SIGNATURE.to_le_bytes());
        truncated_name[28..30].copy_from_slice(&500_u16.to_le_bytes());
        let central_len = u32::try_from(truncated_name.len()).unwrap();
        put32(&mut truncated_name, END_SIGNATURE);
        put16(&mut truncated_name, 0);
        put16(&mut truncated_name, 0);
        put16(&mut truncated_name, 1);
        put16(&mut truncated_name, 1);
        put32(&mut truncated_name, central_len);
        put32(&mut truncated_name, 0);
        put16(&mut truncated_name, 0);
        assert_eq!(
            entries(&mut Cursor::new(truncated_name)).unwrap_err(),
            ReadError::Malformed
        );

        // 4. Central directory record claiming a ZIP64 entry size of u64::MAX (offset overflow).
        let mut overflow_entry = Vec::new();
        put32(&mut overflow_entry, CENTRAL_SIGNATURE);
        put16(&mut overflow_entry, VERSION_ZIP64);
        put16(&mut overflow_entry, VERSION_ZIP64);
        put16(&mut overflow_entry, UTF8_NAMES);
        put16(&mut overflow_entry, STORED);
        put16(&mut overflow_entry, 0);
        put16(&mut overflow_entry, 0);
        put32(&mut overflow_entry, 0);
        put32(&mut overflow_entry, ZIP64_MARK_32);
        put32(&mut overflow_entry, ZIP64_MARK_32);
        put16(&mut overflow_entry, 1); // name_len = "a"
        put16(&mut overflow_entry, 12); // extra_len = 4 header + 8 u64 size
        put16(&mut overflow_entry, 0);
        put16(&mut overflow_entry, 0);
        put16(&mut overflow_entry, 0);
        put32(&mut overflow_entry, 0);
        put32(&mut overflow_entry, 0);
        overflow_entry.push(b'a');
        put16(&mut overflow_entry, ZIP64_EXTRA_ID);
        put16(&mut overflow_entry, 8);
        put64(&mut overflow_entry, u64::MAX);
        let overflow_central_len = u32::try_from(overflow_entry.len()).unwrap();
        put32(&mut overflow_entry, END_SIGNATURE);
        put16(&mut overflow_entry, 0);
        put16(&mut overflow_entry, 0);
        put16(&mut overflow_entry, 1);
        put16(&mut overflow_entry, 1);
        put32(&mut overflow_entry, overflow_central_len);
        put32(&mut overflow_entry, 0);
        put16(&mut overflow_entry, 0);
        assert_eq!(
            entries(&mut Cursor::new(overflow_entry)).unwrap_err(),
            ReadError::Malformed
        );
    }
}
