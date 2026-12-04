//! The stored (uncompressed) ZIP layout of a handoff package: written entry by entry so document
//! bytes can stream, and read back strictly by the offline verifier.
//!
//! Only what the exporter writes is accepted on reading: stored entries without encryption, data
//! descriptors or ZIP64 records. Each entry is read through its central directory record and
//! its local header, which must agree.

use std::io::{self, Read, Seek, SeekFrom};

use chrono::{DateTime, Datelike, Timelike, Utc};

const LOCAL_SIGNATURE: u32 = 0x0403_4b50;
const CENTRAL_SIGNATURE: u32 = 0x0201_4b50;
const END_SIGNATURE: u32 = 0x0605_4b50;
const LOCAL_HEADER_LEN: u64 = 30;
const CENTRAL_HEADER_LEN: u64 = 46;
const END_RECORD_LEN: u64 = 22;
/// The end record may be followed by a comment of at most this many bytes.
const MAX_COMMENT_LEN: u64 = u16::MAX as u64;
/// Version 2.0 of the format: stored entries in folders.
const VERSION_NEEDED: u16 = 20;
/// File names are UTF-8.
const UTF8_NAMES: u16 = 1 << 11;
/// Encrypted entries and entries whose sizes follow their data are refused on reading.
const UNSUPPORTED_FLAGS: u16 = 1 | 1 << 3 | 1 << 6;
const STORED: u16 = 0;
/// DOS dates start in 1980.
const DOS_EPOCH_YEAR: i32 = 1980;

/// Why an archive cannot be written within the classic ZIP limits.
#[derive(Debug, Eq, PartialEq)]
pub(crate) struct TooLarge;

/// Writes the headers of a stored archive. The caller sends each local header followed by the
/// entry's bytes, then the bytes [`Writer::finish`] returns.
pub(crate) struct Writer {
    time: u16,
    date: u16,
    offset: u64,
    central: Vec<u8>,
    entries: u16,
}

impl Writer {
    pub(crate) fn new(modified: DateTime<Utc>) -> Self {
        let year = u16::try_from((modified.year() - DOS_EPOCH_YEAR).clamp(0, 127)).unwrap_or(0);
        let date = (year << 9) | ((modified.month() as u16) << 5) | modified.day() as u16;
        let time = ((modified.hour() as u16) << 11)
            | ((modified.minute() as u16) << 5)
            | (modified.second() as u16 / 2);
        Self {
            time,
            date,
            offset: 0,
            central: Vec::new(),
            entries: 0,
        }
    }

    /// The local header for the next entry. Its bytes must follow it immediately.
    pub(crate) fn entry(&mut self, name: &str, bytes: &[u8]) -> Result<Vec<u8>, TooLarge> {
        let size = u32::try_from(bytes.len()).map_err(|_| TooLarge)?;
        let name_len = u16::try_from(name.len()).map_err(|_| TooLarge)?;
        let offset = u32::try_from(self.offset).map_err(|_| TooLarge)?;
        self.entries = self.entries.checked_add(1).ok_or(TooLarge)?;
        let crc = crc32(bytes);
        let mut local = Vec::with_capacity(LOCAL_HEADER_LEN as usize + name.len());
        put32(&mut local, LOCAL_SIGNATURE);
        put16(&mut local, VERSION_NEEDED);
        self.common(&mut local, crc, size, name_len);
        put16(&mut local, 0);
        local.extend_from_slice(name.as_bytes());

        put32(&mut self.central, CENTRAL_SIGNATURE);
        put16(&mut self.central, VERSION_NEEDED);
        put16(&mut self.central, VERSION_NEEDED);
        let mut fields = Vec::new();
        self.common(&mut fields, crc, size, name_len);
        self.central.extend_from_slice(&fields);
        // Extra field, comment, disk number, internal and external attributes.
        put16(&mut self.central, 0);
        put16(&mut self.central, 0);
        put16(&mut self.central, 0);
        put16(&mut self.central, 0);
        put32(&mut self.central, 0);
        put32(&mut self.central, offset);
        self.central.extend_from_slice(name.as_bytes());

        self.offset += local.len() as u64 + u64::from(size);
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

    /// The central directory and end record.
    pub(crate) fn finish(self) -> Result<Vec<u8>, TooLarge> {
        let size = u32::try_from(self.central.len()).map_err(|_| TooLarge)?;
        let offset = u32::try_from(self.offset).map_err(|_| TooLarge)?;
        let mut out = self.central;
        put32(&mut out, END_SIGNATURE);
        put16(&mut out, 0);
        put16(&mut out, 0);
        put16(&mut out, self.entries);
        put16(&mut out, self.entries);
        put32(&mut out, size);
        put32(&mut out, offset);
        put16(&mut out, 0);
        Ok(out)
    }
}

/// The length of a stored archive holding entries with these name lengths and sizes.
pub(crate) fn archive_len(entries: impl IntoIterator<Item = (usize, u64)>) -> u64 {
    entries
        .into_iter()
        .map(|(name, size)| LOCAL_HEADER_LEN + CENTRAL_HEADER_LEN + 2 * name as u64 + size)
        .sum::<u64>()
        + END_RECORD_LEN
}

/// One entry as the central directory records it.
#[derive(Debug)]
pub(crate) struct Entry {
    pub(crate) name: String,
    pub(crate) size: u64,
    crc: u32,
    local_offset: u64,
}

/// Why an archive cannot be read.
#[derive(Debug, Eq, PartialEq)]
pub(crate) enum ReadError {
    /// No end record: the file is cut short or is not a ZIP archive.
    Truncated,
    /// The records contradict each other or point outside the file.
    Malformed,
    /// An entry uses compression, encryption or another feature the exporter never writes.
    Unsupported(String),
    Io(io::ErrorKind),
}

impl From<io::Error> for ReadError {
    fn from(error: io::Error) -> Self {
        Self::Io(error.kind())
    }
}

/// The entries of an archive, in central directory order.
pub(crate) fn entries(file: &mut (impl Read + Seek)) -> Result<Vec<Entry>, ReadError> {
    let len = file.seek(SeekFrom::End(0))?;
    if len < END_RECORD_LEN {
        return Err(ReadError::Truncated);
    }
    let tail_len = len.min(END_RECORD_LEN + MAX_COMMENT_LEN);
    file.seek(SeekFrom::Start(len - tail_len))?;
    let mut tail = vec![0; tail_len as usize];
    file.read_exact(&mut tail)?;
    let end = (0..=tail.len() - END_RECORD_LEN as usize)
        .rev()
        .find(|&at| {
            get32(&tail, at) == END_SIGNATURE
                && at + END_RECORD_LEN as usize + usize::from(get16(&tail, at + 20)) == tail.len()
        })
        .ok_or(ReadError::Truncated)?;
    let record = &tail[end..];
    let count = get16(record, 10);
    if get16(record, 4) != 0 || get16(record, 6) != 0 || get16(record, 8) != count {
        return Err(ReadError::Unsupported("archive split across disks".into()));
    }
    let central_size = u64::from(get32(record, 12));
    let central_offset = u64::from(get32(record, 16));
    let end_offset = len - tail_len + end as u64;
    if central_offset + central_size != end_offset {
        return Err(ReadError::Malformed);
    }
    file.seek(SeekFrom::Start(central_offset))?;
    let mut central = vec![0; central_size as usize];
    file.read_exact(&mut central)?;
    let mut at = 0;
    let mut entries = Vec::with_capacity(usize::from(count));
    for _ in 0..count {
        if at + CENTRAL_HEADER_LEN as usize > central.len()
            || get32(&central, at) != CENTRAL_SIGNATURE
        {
            return Err(ReadError::Malformed);
        }
        let flags = get16(&central, at + 8);
        let method = get16(&central, at + 10);
        let crc = get32(&central, at + 16);
        let compressed = u64::from(get32(&central, at + 20));
        let size = u64::from(get32(&central, at + 24));
        let name_len = usize::from(get16(&central, at + 28));
        let extra_len = usize::from(get16(&central, at + 30));
        let comment_len = usize::from(get16(&central, at + 32));
        let local_offset = u64::from(get32(&central, at + 42));
        let name_start = at + CENTRAL_HEADER_LEN as usize;
        let next = name_start + name_len + extra_len + comment_len;
        if next > central.len() {
            return Err(ReadError::Malformed);
        }
        let name = String::from_utf8(central[name_start..name_start + name_len].to_vec())
            .map_err(|_| ReadError::Malformed)?;
        if flags & UNSUPPORTED_FLAGS != 0 || method != STORED || compressed != size {
            return Err(ReadError::Unsupported(name));
        }
        if local_offset + LOCAL_HEADER_LEN + name_len as u64 + size > central_offset {
            return Err(ReadError::Malformed);
        }
        entries.push(Entry {
            name,
            size,
            crc,
            local_offset,
        });
        at = next;
    }
    if at != central.len() {
        return Err(ReadError::Malformed);
    }
    Ok(entries)
}

/// Streams an entry's bytes to `sink` after checking its local header against the central
/// directory. Returns whether the bytes match the CRC-32 the archive recorded.
pub(crate) fn read_entry(
    file: &mut (impl Read + Seek),
    entry: &Entry,
    mut sink: impl FnMut(&[u8]),
) -> Result<bool, ReadError> {
    file.seek(SeekFrom::Start(entry.local_offset))?;
    let mut header = [0; LOCAL_HEADER_LEN as usize];
    file.read_exact(&mut header)?;
    let name_len = usize::from(get16(&header, 26));
    let extra_len = u64::from(get16(&header, 28));
    if get32(&header, 0) != LOCAL_SIGNATURE
        || get16(&header, 6) & UNSUPPORTED_FLAGS != 0
        || get16(&header, 8) != STORED
        || u64::from(get32(&header, 22)) != entry.size
        || name_len != entry.name.len()
    {
        return Err(ReadError::Malformed);
    }
    let mut name = vec![0; name_len];
    file.read_exact(&mut name)?;
    if name != entry.name.as_bytes() {
        return Err(ReadError::Malformed);
    }
    file.seek(SeekFrom::Current(extra_len as i64))?;
    let mut remaining = entry.size;
    let mut crc = Crc32::new();
    let mut buffer = vec![0; 64 * 1024];
    while remaining > 0 {
        let take = remaining.min(buffer.len() as u64) as usize;
        file.read_exact(&mut buffer[..take])?;
        crc.update(&buffer[..take]);
        sink(&buffer[..take]);
        remaining -= take as u64;
    }
    Ok(crc.finish() == entry.crc)
}

fn put16(out: &mut Vec<u8>, value: u16) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn put32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn get16(bytes: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([bytes[at], bytes[at + 1]])
}

fn get32(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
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

fn crc32(bytes: &[u8]) -> u32 {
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
        out.extend(writer.finish().unwrap());
        out
    }

    #[test]
    fn written_archives_read_back_with_their_lengths() {
        let files: [(&str, &[u8]); 2] = [("a.json", b"{}"), ("documents/1/v1/b.txt", b"hello")];
        let bytes = archive(&files);
        assert_eq!(
            archive_len(
                files
                    .iter()
                    .map(|(name, data)| (name.len(), data.len() as u64))
            ),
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
}
