//! English ISO/IEC 42001:2023 EPUB. Read management system clauses in spine order.
//! Only the numbering and top-level headings are built in. Subtitles and body
//! paragraphs come from the operator's copy. Annex tables are outside this import.

use std::collections::HashMap;

use quick_xml::{Reader, events::Event};

use super::{
    archive::Archive,
    one_line, pack, requirement,
    xml::{attribute, reference},
};
use crate::framework_packs::format::{PackFile, RequirementEntry};

pub(super) const CLAUSES: &[&str] = &[
    "4", "4.1", "4.2", "4.3", "4.4", "5", "5.1", "5.2", "5.3", "6", "6.1", "6.1.1", "6.1.2",
    "6.1.3", "6.1.4", "6.2", "6.3", "7", "7.1", "7.2", "7.3", "7.4", "7.5", "7.5.1", "7.5.2",
    "7.5.3", "8", "8.1", "8.2", "8.3", "8.4", "9", "9.1", "9.2", "9.2.1", "9.2.2", "9.3", "9.3.1",
    "9.3.2", "9.3.3", "10", "10.1", "10.2",
];

fn package_path(container: &str) -> Option<String> {
    let mut reader = Reader::from_str(container);
    loop {
        match reader.read_event().ok()? {
            Event::Start(tag) | Event::Empty(tag) if tag.local_name().as_ref() == b"rootfile" => {
                return attribute(&tag, "full-path");
            }
            Event::Eof => return None,
            _ => {}
        }
    }
}

fn spine(package: &str) -> Option<Vec<String>> {
    let mut reader = Reader::from_str(package);
    let mut manifest = HashMap::new();
    let mut paths = Vec::new();
    let mut identifying = false;
    let mut edition = false;
    loop {
        match reader.read_event().ok()? {
            Event::Start(tag) | Event::Empty(tag) => match tag.local_name().as_ref() {
                b"title" | b"identifier" | b"source" => identifying = true,
                b"item"
                    if attribute(&tag, "media-type").as_deref()
                        == Some("application/xhtml+xml") =>
                {
                    let href = attribute(&tag, "href")?;
                    if href.len() > 1024
                        || manifest.len() >= 2000
                        || manifest.insert(attribute(&tag, "id")?, href).is_some()
                    {
                        return None;
                    }
                }
                b"itemref" if attribute(&tag, "linear").as_deref() != Some("no") => {
                    if paths.len() >= 2000 {
                        return None;
                    }
                    paths.push(manifest.remove(&attribute(&tag, "idref")?)?);
                }
                _ => {}
            },
            Event::Text(value) if identifying => {
                let label = one_line(&value.xml10_content());
                edition |=
                    label.contains("ISO/IEC 42001:2023") || label.contains("iso-iec:42001:ed-1:");
            }
            Event::End(_) => identifying = false,
            Event::Eof => return edition.then_some(paths),
            _ => {}
        }
    }
}

#[derive(Default)]
struct Clauses {
    entries: Vec<RequirementEntry>,
    body: String,
    done: bool,
}

impl Clauses {
    fn finish_body(&mut self) -> Option<()> {
        if let Some(entry) = self.entries.last_mut() {
            entry.description = super::description(&self.body);
            if entry.section != Some(true) && entry.description.is_none() {
                return None;
            }
        }
        self.body.clear();
        Some(())
    }

    fn heading(&mut self, heading: &str) -> Option<()> {
        if heading.starts_with("Annex ") || heading == "Bibliography" {
            self.done = true;
            return Some(());
        }
        let Some((id, title)) = heading.split_once(' ') else {
            return Some(());
        };
        let id = id.trim_end_matches('.');
        if !CLAUSES.contains(&id) {
            return Some(());
        }
        if CLAUSES.get(self.entries.len()) != Some(&id) {
            return None;
        }
        let expected = match id {
            "4" => "Context of the organization",
            "5" => "Leadership",
            "6" => "Planning",
            "7" => "Support",
            "8" => "Operation",
            "9" => "Performance evaluation",
            "10" => "Improvement",
            _ => title,
        };
        if title != expected {
            return None;
        }
        self.finish_body()?;
        let parent = id.rsplit_once('.').map(|(parent, _)| parent.to_owned());
        let section = CLAUSES
            .get(self.entries.len() + 1)
            .is_some_and(|next| next.starts_with(&format!("{id}.")));
        self.entries
            .push(requirement(id.to_owned(), title, parent, "", section));
        Some(())
    }

    fn chapter(&mut self, xhtml: &str) -> Option<()> {
        let mut reader = Reader::from_str(xhtml);
        let mut block = None;
        let mut text = String::new();
        while !self.done {
            match reader.read_event().ok()? {
                Event::Start(tag) => match tag.local_name().as_ref() {
                    b"h1" | b"h2" | b"h3" | b"h4" | b"h5" | b"h6" => block = Some(true),
                    b"p" | b"li" if block.is_none() => block = Some(false),
                    b"span" if block == Some(true) => text.push(' '),
                    _ => {}
                },
                Event::Text(value) if block.is_some() => text.push_str(&value.xml10_content()),
                Event::End(tag) if tag.local_name().as_ref() == b"span" && block == Some(true) => {
                    text.push(' ')
                }
                Event::GeneralRef(entity) if block.is_some() => text.push(reference(&entity)?),
                Event::End(tag)
                    if matches!(
                        tag.local_name().as_ref(),
                        b"h1" | b"h2" | b"h3" | b"h4" | b"h5" | b"h6" | b"p" | b"li"
                    ) =>
                {
                    if block.take() == Some(true) {
                        self.heading(&one_line(&text))?;
                    } else if !self.entries.is_empty() && self.body.len() < 4 * super::TEXT_MAX {
                        self.body.push(' ');
                        self.body.push_str(&text);
                    }
                    text.clear();
                }
                Event::Eof => return block.is_none().then_some(()),
                _ => {}
            }
        }
        Some(())
    }
}

pub(super) fn read(bytes: Vec<u8>) -> Result<PackFile, &'static str> {
    let mut archive = Archive::open(bytes).ok_or("ISO/IEC 42001 EPUB")?;
    if archive.text("mimetype").as_deref() != Some("application/epub+zip") {
        return Err("EPUB mimetype");
    }
    let path = archive
        .text("META-INF/container.xml")
        .and_then(|xml| package_path(&xml))
        .ok_or("EPUB container")?;
    let package = archive.text(&path).ok_or("EPUB package")?;
    if path.len() > 1024 {
        return Err("EPUB container");
    }
    let directory = path.rsplit_once('/').map_or("", |(dir, _)| dir);
    let mut clauses = Clauses::default();
    for href in spine(&package).ok_or("ISO/IEC 42001:2023 EPUB package")? {
        let href = href.trim_start_matches("./");
        let name = if directory.is_empty() {
            href.to_owned()
        } else {
            format!("{directory}/{href}")
        };
        let chapter = archive.text(&name).ok_or("EPUB chapter")?;
        clauses.chapter(&chapter).ok_or("ISO/IEC 42001 clauses")?;
        if clauses.done {
            break;
        }
    }
    if clauses.entries.len() != CLAUSES.len() || clauses.finish_body().is_none() {
        return Err("ISO/IEC 42001 clauses");
    }
    Ok(pack(
        "iso-iec-42001",
        "ISO/IEC 42001",
        "2023-en".to_owned(),
        "ISO/IEC 42001:2023".to_owned(),
        "English EPUB, management system clauses 4 to 10. Annexes are excluded. Long descriptions are shortened and marked […].".to_owned(),
        "Copyright ISO and IEC. Read from the operator's own copy for use under its licence.".to_owned(),
        clauses.entries,
    ))
}

#[cfg(test)]
mod tests {
    use super::super::{ProblemCode, Publisher, fixtures, parse};

    #[test]
    fn reads_the_spine_in_order_and_only_maps_leaf_clauses() {
        let pack = parse(Publisher::IsoIec42001, fixtures::iso_42001_epub()).unwrap();
        assert_eq!(pack.requirement_count(), 32);
        assert!(!pack.mappable().contains("6.1"));
        let entries = &pack.file.requirements;
        let clause = entries.iter().find(|r| r.identifier == "6.1.3").unwrap();
        assert_eq!(clause.parent.as_deref(), Some("6.1"));
        assert_eq!(clause.title, "Sample heading");
        assert_eq!(
            clause.description.as_deref(),
            Some("Example 6.1.3 & notes.")
        );
        assert_eq!(
            entries.last().unwrap().description.as_deref(),
            Some("Example 10.2 & notes.")
        );
    }

    #[test]
    fn rejects_unrelated_archives_wrong_editions_and_incomplete_or_repeated_clauses() {
        let chapters = fixtures::iso_chapters();
        let edition = "ISO/IEC 42001:2023";
        for bytes in [
            fixtures::c5_archive(),
            fixtures::iso_book("ISO/IEC 27001:2022", &chapters),
            fixtures::iso_book(
                edition,
                &chapters.replace("<span>5.3</span>", "<span>5.2</span>"),
            ),
            fixtures::iso_book(
                edition,
                &chapters.replace("<p>Example <em>8.1</em> &amp; notes.</p>", ""),
            ),
            fixtures::iso_book(
                edition,
                chapters.split("<h2><span>10.2</span>").next().unwrap(),
            ),
        ] {
            let problems = parse(Publisher::IsoIec42001, bytes).unwrap_err();
            assert_eq!(problems[0].code, ProblemCode::UnreadablePublisherFile);
        }
    }
}
