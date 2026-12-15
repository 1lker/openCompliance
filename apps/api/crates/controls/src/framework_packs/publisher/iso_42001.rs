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

const MAX_ITEMS: usize = 2_000;

fn relative_path(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= 1024
        && !path.contains([':', '\\', '\0'])
        && path.split('/').all(|part| !part.is_empty() && part != "..")
}

// The streaming reader checks matching end tags but can reach EOF with open elements.
// Visit the whole document, including the closing tags after the last imported clause.
fn document(
    xml: &str,
    root: &str,
    mut visit: impl FnMut(&[String], Event<'_>) -> Option<()>,
) -> Option<()> {
    let mut reader = Reader::from_str(xml);
    let mut parents: Vec<String> = Vec::new();
    let mut seen = false;
    loop {
        let event = reader.read_event().ok()?;
        match &event {
            Event::Start(tag) | Event::Empty(tag) => {
                let name: String = tag.local_name().as_ref().to_owned();
                if parents.is_empty() {
                    if seen || name != root {
                        return None;
                    }
                    seen = true;
                }
                if parents.len() >= 128 || tag.attributes().any(|attr| attr.is_err()) {
                    return None;
                }
                let open = matches!(event, Event::Start(_));
                visit(&parents, event)?;
                if open {
                    parents.push(name);
                }
            }
            Event::End(_) => {
                parents.pop()?;
                visit(&parents, event)?;
            }
            Event::Eof => return (seen && parents.is_empty()).then_some(()),
            Event::Text(text) if parents.is_empty() && !text.xml10_content().trim().is_empty() => {
                return None;
            }
            Event::DocType(dtd) if dtd.contains('[') => return None,
            Event::CData(_) | Event::GeneralRef(_) if parents.is_empty() => return None,
            _ => visit(&parents, event)?,
        }
    }
}

fn package_path(container: &str) -> Option<String> {
    let mut path = None;
    document(container, "container", |parents, event| {
        if let Event::Start(tag) | Event::Empty(tag) = event
            && parents == ["container", "rootfiles"]
            && tag.local_name().as_ref() == "rootfile"
            && path.is_none()
        {
            path = Some(attribute(&tag, "full-path")?);
        }
        Some(())
    })?;
    path.filter(|name| relative_path(name))
}

fn spine(package: &str) -> Option<Vec<String>> {
    let mut manifest = HashMap::new();
    let mut paths = Vec::new();
    let mut edition = false;
    let mut references = 0;
    let mut seen_spine = false;
    document(package, "package", |parents, event| {
        match event {
            Event::Start(tag) | Event::Empty(tag) => match tag.local_name().as_ref() {
                "spine" if parents == ["package"] => {
                    if seen_spine {
                        return None;
                    }
                    seen_spine = true;
                }
                "item" if parents == ["package", "manifest"] => {
                    let id = attribute(&tag, "id")?;
                    let href = attribute(&tag, "href")?;
                    let xhtml = attribute(&tag, "media-type")? == "application/xhtml+xml";
                    if seen_spine
                        || id.is_empty()
                        || href.len() > 1024
                        || manifest.len() >= MAX_ITEMS
                        || manifest.insert(id, xhtml.then_some(href)).is_some()
                    {
                        return None;
                    }
                }
                "itemref" if parents == ["package", "spine"] => {
                    references += 1;
                    if references > MAX_ITEMS {
                        return None;
                    }
                    let id = attribute(&tag, "idref")?;
                    if !manifest.contains_key(&id) {
                        return None;
                    }
                    if attribute(&tag, "linear").as_deref() != Some("no") {
                        let href = manifest.remove(&id)??;
                        if !relative_path(&href) {
                            return None;
                        }
                        paths.push(href);
                    }
                }
                _ => {}
            },
            Event::Text(value)
                if parents.len() == 3
                    && parents[1] == "metadata"
                    && matches!(parents[2].as_str(), "title" | "identifier" | "source") =>
            {
                let label = one_line(&value.xml10_content());
                edition |= label.contains("iso-iec:42001:ed-1:")
                    || label
                        .split_once("ISO/IEC 42001:2023")
                        .is_some_and(|(before, after)| {
                            !before.ends_with(char::is_alphanumeric)
                                && !after.starts_with(char::is_numeric)
                        });
            }
            _ => {}
        }
        Some(())
    })?;
    (edition && !paths.is_empty()).then_some(paths)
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
        let mut block = None;
        let mut text = String::new();
        document(xhtml, "html", |parents, event| {
            if self.done || parents.get(1).map(String::as_str) != Some("body") {
                return Some(());
            }
            match event {
                Event::Start(tag) => match tag.local_name().as_ref() {
                    "h1" | "h2" | "h3" | "h4" | "h5" | "h6" => {
                        if block.is_some() {
                            return None;
                        }
                        block = Some((parents.len(), true));
                    }
                    "p" | "li" if block.is_none() => block = Some((parents.len(), false)),
                    "p" | "li" | "br" if block.is_some() => text.push(' '),
                    "span" if matches!(block, Some((_, true))) => text.push(' '),
                    _ => {}
                },
                Event::Empty(tag) if block.is_some() && tag.local_name().as_ref() == "br" => {
                    text.push(' ');
                }
                Event::Text(value) if block.is_some() => text.push_str(&value.xml10_content()),
                Event::CData(value) if block.is_some() => text.push_str(&value),
                Event::GeneralRef(entity) if block.is_some() => {
                    text.push(if entity.xml10_content() == "nbsp" {
                        ' '
                    } else {
                        reference(&entity)?
                    });
                }
                Event::End(tag) => {
                    if let Some((depth, heading)) = block
                        && depth == parents.len()
                    {
                        if heading {
                            self.heading(&one_line(&text))?;
                        } else if !self.entries.is_empty() && self.body.len() < 4 * super::TEXT_MAX
                        {
                            self.body.push(' ');
                            self.body.push_str(&text);
                        }
                        block = None;
                        text.clear();
                    } else if block.is_some()
                        && (matches!(tag.local_name().as_ref(), "p" | "li")
                            || (tag.local_name().as_ref() == "span"
                                && matches!(block, Some((_, true)))))
                    {
                        text.push(' ');
                    }
                }
                _ => {}
            }
            Some(())
        })
    }
}

pub(super) fn read(bytes: Vec<u8>) -> Result<PackFile, &'static str> {
    let mut archive = Archive::open(bytes).ok_or("ISO/IEC 42001 EPUB")?;
    if archive.text("mimetype").as_deref().map(str::trim_end) != Some("application/epub+zip") {
        return Err("EPUB mimetype");
    }
    let path = archive
        .text("META-INF/container.xml")
        .and_then(|xml| package_path(&xml))
        .ok_or("EPUB container")?;
    let package = archive.text(&path).ok_or("EPUB package")?;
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

    fn package(items: &str, spine: &str) -> String {
        format!(
            r#"<package><metadata><title>ISO/IEC 42001:2023</title></metadata>
            <manifest>{items}</manifest><spine>{spine}</spine></package>"#
        )
    }

    const ITEM: &str = r#"<item id="a" href="a.xhtml" media-type="application/xhtml+xml"/>"#;
    const REF: &str = r#"<itemref idref="a"/>"#;

    #[test]
    fn limits_paths_manifest_and_spine_including_skipped_items() {
        let container = |path: &str| {
            format!(
                r#"<container><rootfiles><rootfile full-path="{path}"/></rootfiles></container>"#
            )
        };
        for name in [
            "../a",
            "/a",
            "dir/../a",
            "https://example.org/a",
            &"a".repeat(1025),
        ] {
            assert!(super::package_path(&container(name)).is_none());
            assert!(super::spine(&package(&ITEM.replace("a.xhtml", name), REF)).is_none());
        }
        let mut items = ITEM.to_owned();
        for id in 1..2000 {
            items.push_str(&format!(
                r#"<item id="i{id}" href="b" media-type="image/png"/>"#
            ));
        }
        assert!(super::spine(&package(&items, REF)).is_some());
        items.push_str(r#"<item id="extra" href="b" media-type="image/png"/>"#);
        assert!(super::spine(&package(&items, REF)).is_none());

        let cover = r#"<item id="cover" href="cover.svg" media-type="image/svg+xml"/>"#;
        let items = format!("{cover}{ITEM}");
        let skip = r#"<itemref idref="cover" linear="no"/>"#;
        assert_eq!(
            super::spine(&package(&items, &format!("{skip}{REF}"))).unwrap(),
            ["a.xhtml"]
        );
        assert!(super::spine(&package(&items, &format!("{}{REF}", skip.repeat(2000)))).is_none());
        assert!(super::spine(&package(&items, &REF.replace("a\"", "cover\""))).is_none());
        assert!(super::spine(&package(&ITEM.repeat(2), REF)).is_none());
    }

    #[test]
    fn rejects_truncation_and_custom_entities_even_after_valid_content() {
        let opf = package(ITEM, REF);
        assert!(super::spine(opf.trim_end_matches("</package>")).is_none());
        assert!(super::spine(&opf.replace("2023", "20230")).is_none());
        for xml in [
            "<html><body><h1>Annex A</h1></body>",
            "<html><body><p>&custom;</p></body></html>",
            r#"<!DOCTYPE html [<!ENTITY custom "sample">]><html><body><p>&custom;</p></body></html>"#,
        ] {
            assert!(super::Clauses::default().chapter(xml).is_none());
        }
    }

    #[test]
    fn reads_nonbreaking_spaces_nested_lists_and_a_mimetype_line_ending() {
        let chapters = fixtures::iso_chapters().replace(
            "<p>Example <em>10.2</em> &amp; notes.</p>",
            "<ul><li><p>One&nbsp;two</p>three<br/>four</li></ul>",
        );
        let bytes = fixtures::iso_book_with_mimetype(
            "ISO/IEC 42001:2023",
            &chapters,
            "application/epub+zip\n",
        );
        let pack = parse(Publisher::IsoIec42001, bytes).unwrap();
        assert_eq!(
            pack.file
                .requirements
                .last()
                .unwrap()
                .description
                .as_deref(),
            Some("One two three four")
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
