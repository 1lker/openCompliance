//! Reads the entries of a ZIP archive (C5, Excel or EPUB) within fixed bounds,
//! so a crafted archive cannot exhaust memory.

use std::io::{Cursor, Read};

/// Most entries an archive may hold; publisher files hold a few dozen.
const ENTRIES_MAX: usize = 2_000;
/// Most bytes one entry may unpack to.
const ENTRY_BYTES_MAX: u64 = 32 * 1024 * 1024;
/// Most bytes all read entries together may unpack to.
const TOTAL_BYTES_MAX: u64 = 96 * 1024 * 1024;

pub(crate) struct Archive {
    inner: zip::ZipArchive<Cursor<Vec<u8>>>,
    read: u64,
    limit: u64,
}

impl Archive {
    pub(crate) fn open(bytes: Vec<u8>) -> Option<Self> {
        let inner = zip::ZipArchive::new(Cursor::new(bytes)).ok()?;
        (inner.len() <= ENTRIES_MAX).then_some(Self {
            inner,
            read: 0,
            limit: TOTAL_BYTES_MAX,
        })
    }

    pub(crate) fn restrict(&mut self, limit: u64) {
        self.limit = self.limit.min(limit);
    }

    /// Entry names in archive order, directories left out.
    pub(crate) fn names(&mut self) -> Vec<String> {
        (0..self.inner.len())
            .filter_map(|index| {
                let entry = self.inner.by_index(index).ok()?;
                if entry.is_dir() {
                    return None;
                }
                entry.name().ok().map(|name| name.into_owned())
            })
            .collect()
    }

    /// The entry's bytes, or `None` when it is missing or too large.
    pub(crate) fn bytes(&mut self, name: &str) -> Option<Vec<u8>> {
        let entry = self.inner.by_name(name).ok()?;
        let allowed = ENTRY_BYTES_MAX.min(self.limit.saturating_sub(self.read));
        if entry.size() > allowed {
            return None;
        }
        let mut bytes = Vec::new();
        // The declared size can lie, so the read itself stops one byte past the bound.
        entry.take(allowed + 1).read_to_end(&mut bytes).ok()?;
        if bytes.len() as u64 > allowed {
            return None;
        }
        self.read += bytes.len() as u64;
        Some(bytes)
    }

    /// The text of an entry that has the whole limit to itself, so that reading it leaves the
    /// others as much as they had.
    pub(crate) fn text_apart(&mut self, name: &str) -> Option<String> {
        let read = std::mem::take(&mut self.read);
        let text = self.text(name);
        self.read = read;
        text
    }

    /// The entry's text, or `None` when it is missing, too large or not UTF-8.
    pub(crate) fn text(&mut self, name: &str) -> Option<String> {
        let text = String::from_utf8(self.bytes(name)?).ok()?;
        Some(
            text.strip_prefix('\u{feff}')
                .map(str::to_owned)
                .unwrap_or(text),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::super::fixtures::zip;

    #[test]
    fn reads_entries_and_refuses_an_entry_past_the_bound() {
        let mut archive = super::Archive::open(zip(&[("a/b.yml", "\u{feff}x: 1")])).unwrap();
        assert_eq!(archive.names(), ["a/b.yml"]);
        assert_eq!(archive.text("a/b.yml").as_deref(), Some("x: 1"));
        assert_eq!(archive.text("missing"), None);
        let big = "0".repeat(super::ENTRY_BYTES_MAX as usize + 1);
        let mut archive = super::Archive::open(zip(&[("big", &big)])).unwrap();
        assert_eq!(archive.text("big"), None);
        assert!(super::Archive::open(b"not a zip".to_vec()).is_none());
    }
}
