//! A Word document (Office Open XML): the package's content types and relationships, one
//! `word/document.xml` and the few paragraph styles it names, in a ZIP archive.

use std::io::{self, Cursor, Write};

use super::{Block, Document, printable};

const MAIN: &str = "http://schemas.openxmlformats.org/wordprocessingml/2006/main";

const CONTENT_TYPES: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/><Override PartName="/word/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"/></Types>"#;

const PACKAGE_RELATIONSHIPS: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>"#;

const DOCUMENT_RELATIONSHIPS: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/></Relationships>"#;

/// Body text at 10.5 pt; the title and two heading levels in bold, kept with what follows them.
const STYLES: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:styles xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:docDefaults><w:rPrDefault><w:rPr><w:sz w:val="21"/><w:szCs w:val="21"/></w:rPr></w:rPrDefault><w:pPrDefault><w:pPr><w:spacing w:after="80" w:line="276" w:lineRule="auto"/></w:pPr></w:pPrDefault></w:docDefaults><w:style w:type="paragraph" w:default="1" w:styleId="Normal"><w:name w:val="Normal"/><w:qFormat/></w:style><w:style w:type="paragraph" w:styleId="Title"><w:name w:val="Title"/><w:basedOn w:val="Normal"/><w:next w:val="Normal"/><w:qFormat/><w:pPr><w:spacing w:after="160"/></w:pPr><w:rPr><w:b/><w:sz w:val="36"/><w:szCs w:val="36"/></w:rPr></w:style><w:style w:type="paragraph" w:styleId="Heading1"><w:name w:val="heading 1"/><w:basedOn w:val="Normal"/><w:next w:val="Normal"/><w:qFormat/><w:pPr><w:keepNext/><w:spacing w:before="320" w:after="80"/><w:outlineLvl w:val="0"/></w:pPr><w:rPr><w:b/><w:sz w:val="26"/><w:szCs w:val="26"/></w:rPr></w:style><w:style w:type="paragraph" w:styleId="Heading2"><w:name w:val="heading 2"/><w:basedOn w:val="Normal"/><w:next w:val="Normal"/><w:qFormat/><w:pPr><w:keepNext/><w:spacing w:before="280" w:after="60"/><w:outlineLvl w:val="1"/></w:pPr><w:rPr><w:b/><w:sz w:val="22"/><w:szCs w:val="22"/></w:rPr></w:style></w:styles>"#;

/// The DOCX file of `document`.
pub fn render(document: &Document) -> io::Result<Vec<u8>> {
    let files = [
        ("[Content_Types].xml", CONTENT_TYPES.to_owned()),
        ("_rels/.rels", PACKAGE_RELATIONSHIPS.to_owned()),
        (
            "word/_rels/document.xml.rels",
            DOCUMENT_RELATIONSHIPS.to_owned(),
        ),
        ("word/styles.xml", STYLES.to_owned()),
        ("word/document.xml", document_xml(document)),
    ];
    let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let options = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated);
    for (name, content) in files {
        writer.start_file(name, options).map_err(io::Error::other)?;
        writer.write_all(content.as_bytes())?;
    }
    Ok(writer.finish().map_err(io::Error::other)?.into_inner())
}

fn document_xml(document: &Document) -> String {
    let mut body = paragraph(Some("Title"), None, &document.title, Run::Plain);
    for block in &document.blocks {
        body.push_str(&match block {
            Block::Heading(text) => paragraph(Some("Heading1"), None, text, Run::Plain),
            Block::Subheading(text) => paragraph(Some("Heading2"), None, text, Run::Plain),
            Block::Field { label, value } => {
                let mut field = paragraph(
                    None,
                    Some(r#"<w:keepNext/><w:spacing w:before="120" w:after="0"/>"#),
                    label,
                    Run::Label,
                );
                field.push_str(&paragraph(None, None, value, Run::Plain));
                field
            }
            Block::Paragraph(text) => paragraph(None, None, text, Run::Plain),
            Block::Note(text) => paragraph(None, None, text, Run::Note),
        });
    }
    format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="{MAIN}"><w:body>{body}<w:sectPr><w:pgSz w:w="11906" w:h="16838"/><w:pgMar w:top="1134" w:right="1134" w:bottom="1134" w:left="1134" w:header="567" w:footer="567" w:gutter="0"/></w:sectPr></w:body></w:document>"#
    )
}

#[derive(Clone, Copy)]
enum Run {
    Plain,
    /// A field's label: bold and grey, smaller than body text.
    Label,
    /// Supporting text: grey and smaller than body text.
    Note,
}

/// One paragraph; each line break in `text` becomes a break inside it.
fn paragraph(style: Option<&str>, spacing: Option<&str>, text: &str, run: Run) -> String {
    let mut properties = String::new();
    if let Some(style) = style {
        properties.push_str(&format!(r#"<w:pStyle w:val="{style}"/>"#));
    }
    if let Some(spacing) = spacing {
        properties.push_str(spacing);
    }
    let run_properties = match run {
        Run::Plain => "",
        Run::Label => {
            r#"<w:rPr><w:b/><w:color w:val="595959"/><w:sz w:val="18"/><w:szCs w:val="18"/></w:rPr>"#
        }
        Run::Note => {
            r#"<w:rPr><w:color w:val="595959"/><w:sz w:val="18"/><w:szCs w:val="18"/></w:rPr>"#
        }
    };
    let lines = text
        .replace("\r\n", "\n")
        .split(['\n', '\r'])
        .map(|line| format!(r#"<w:t xml:space="preserve">{}</w:t>"#, escape(line)))
        .collect::<Vec<_>>()
        .join("<w:br/>");
    let properties = if properties.is_empty() {
        String::new()
    } else {
        format!("<w:pPr>{properties}</w:pPr>")
    };
    format!("<w:p>{properties}<w:r>{run_properties}{lines}</w:r></w:p>")
}

/// XML character data: markup characters escaped, and characters XML 1.0 cannot hold left out.
fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text
        .chars()
        .filter(|c| printable(*c) && !matches!(c, '\u{fffe}' | '\u{ffff}'))
    {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\t' => out.push_str("</w:t><w:tab/><w:t xml:space=\"preserve\">"),
            other => out.push(other),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use std::io::Read;

    use super::*;

    #[test]
    fn writes_a_word_package_with_the_document_text_escaped() {
        let document = Document {
            title: "Interested parties (4.2)".to_owned(),
            blocks: vec![
                Block::Heading("Records".to_owned()),
                Block::Field {
                    label: "What they require".to_owned(),
                    value: "Uptime <99.9%> & reports\nMonthly \u{1}İş".to_owned(),
                },
                Block::Note("Record 4, revision 2".to_owned()),
            ],
        };
        let file = render(&document).unwrap();
        assert!(file.starts_with(b"PK\x03\x04"));
        let mut archive = zip::ZipArchive::new(Cursor::new(file)).unwrap();
        let names: Vec<String> = archive.file_names().map(str::to_owned).collect();
        for name in [
            "[Content_Types].xml",
            "_rels/.rels",
            "word/_rels/document.xml.rels",
            "word/styles.xml",
            "word/document.xml",
        ] {
            assert!(names.iter().any(|n| n == name), "{name} in {names:?}");
        }
        let mut xml = String::new();
        archive
            .by_name("word/document.xml")
            .unwrap()
            .read_to_string(&mut xml)
            .unwrap();
        assert!(xml.contains(r#"<w:pStyle w:val="Title"/></w:pPr><w:r><w:t xml:space="preserve">Interested parties (4.2)</w:t>"#));
        assert!(xml.contains("Uptime &lt;99.9%&gt; &amp; reports</w:t><w:br/><w:t xml:space=\"preserve\">Monthly İş</w:t>"));
        assert!(xml.contains(r#"<w:pStyle w:val="Heading1"/>"#));
        assert!(!xml.contains('\u{1}'));
    }
}
