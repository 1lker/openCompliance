//! A Word document (Office Open XML): the package's content types and relationships, one
//! `word/document.xml` and the few paragraph styles it names, in a ZIP archive. A workspace with a
//! logo gets it as the first line, at the right, from a picture the server wrote itself
//! (`word/media/logo.png`); without one the package is the same as it ever was.

use std::io::{self, Cursor, Write};

use open_compliance_core::workspace_logo::PrintLogo;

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

/// The relationship of the document to its logo picture.
const LOGO_RELATIONSHIP: &str = r#"<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image" Target="media/logo.png"/></Relationships>"#;
/// The box the logo fits in, in points, as in the PDF files, and the EMU one point is.
const LOGO_MAX_WIDTH: f32 = 120.0;
const LOGO_MAX_HEIGHT: f32 = 28.0;
const EMU_PER_POINT: f32 = 12_700.0;

/// The first line of a document with a logo: the picture, at the right.
fn logo_paragraph(logo: &PrintLogo) -> String {
    let (pixels_wide, pixels_high) = (logo.width().max(1) as f32, logo.height().max(1) as f32);
    // Never shown above 144 pixels to the inch, so a small picture stays sharp.
    let scale = (LOGO_MAX_WIDTH / pixels_wide)
        .min(LOGO_MAX_HEIGHT / pixels_high)
        .min(0.5);
    let width = (pixels_wide * scale * EMU_PER_POINT).round() as u32;
    let height = (pixels_high * scale * EMU_PER_POINT).round() as u32;
    let name = escape(logo.workspace_name().unwrap_or("Logo"))
        .replace("</w:t><w:tab/><w:t xml:space=\"preserve\">", " ");
    format!(
        r#"<w:p><w:pPr><w:jc w:val="right"/><w:spacing w:after="240"/></w:pPr><w:r><w:drawing><wp:inline distT="0" distB="0" distL="0" distR="0"><wp:extent cx="{width}" cy="{height}"/><wp:docPr id="1" name="Logo" descr="{name}"/><wp:cNvGraphicFramePr><a:graphicFrameLocks noChangeAspect="1"/></wp:cNvGraphicFramePr><a:graphic><a:graphicData uri="http://schemas.openxmlformats.org/drawingml/2006/picture"><pic:pic><pic:nvPicPr><pic:cNvPr id="1" name="logo.png"/><pic:cNvPicPr/></pic:nvPicPr><pic:blipFill><a:blip r:embed="rId2"/><a:stretch><a:fillRect/></a:stretch></pic:blipFill><pic:spPr><a:xfrm><a:off x="0" y="0"/><a:ext cx="{width}" cy="{height}"/></a:xfrm><a:prstGeom prst="rect"><a:avLst/></a:prstGeom></pic:spPr></pic:pic></a:graphicData></a:graphic></wp:inline></w:drawing></w:r></w:p>"#
    )
}

/// The DOCX file of `document`, under the workspace's `logo` when it has one.
pub fn render(document: &Document, logo: Option<&PrintLogo>) -> io::Result<Vec<u8>> {
    let logo = logo.and_then(|logo| Some((logo_paragraph(logo), logo.png()?)));
    let (content_types, relationships) = match &logo {
        Some(_) => (
            CONTENT_TYPES.replace(
                r#"<Default Extension="rels""#,
                r#"<Default Extension="png" ContentType="image/png"/><Default Extension="rels""#,
            ),
            DOCUMENT_RELATIONSHIPS.replace("</Relationships>", LOGO_RELATIONSHIP),
        ),
        None => (CONTENT_TYPES.to_owned(), DOCUMENT_RELATIONSHIPS.to_owned()),
    };
    let first_line = logo.as_ref().map(|(paragraph, _)| paragraph.as_str());
    let mut files = vec![
        ("[Content_Types].xml", content_types.into_bytes()),
        ("_rels/.rels", PACKAGE_RELATIONSHIPS.as_bytes().to_vec()),
        ("word/_rels/document.xml.rels", relationships.into_bytes()),
        ("word/styles.xml", STYLES.as_bytes().to_vec()),
        (
            "word/document.xml",
            document_xml(document, first_line).into_bytes(),
        ),
    ];
    if let Some((_, png)) = logo {
        files.push(("word/media/logo.png", png));
    }
    let mut writer = zip::ZipWriter::new(Cursor::new(Vec::new()));
    let options = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated);
    for (name, content) in files {
        writer.start_file(name, options).map_err(io::Error::other)?;
        writer.write_all(&content)?;
    }
    Ok(writer.finish().map_err(io::Error::other)?.into_inner())
}

fn document_xml(document: &Document, first_line: Option<&str>) -> String {
    let mut body = first_line.unwrap_or_default().to_owned();
    body.push_str(&paragraph(Some("Title"), None, &document.title, Run::Plain));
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
    let drawing = if first_line.is_some() {
        r#" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" xmlns:wp="http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:pic="http://schemas.openxmlformats.org/drawingml/2006/picture""#
    } else {
        ""
    };
    format!(
        r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="{MAIN}"{drawing}><w:body>{body}<w:sectPr><w:pgSz w:w="11906" w:h="16838"/><w:pgMar w:top="1134" w:right="1134" w:bottom="1134" w:left="1134" w:header="567" w:footer="567" w:gutter="0"/></w:sectPr></w:body></w:document>"#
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
        let file = render(&document, None).unwrap();
        assert!(file.starts_with(b"PK\x03\x04"));
        let mut archive = zip::ZipArchive::new(Cursor::new(file)).unwrap();
        for name in [
            "[Content_Types].xml",
            "_rels/.rels",
            "word/_rels/document.xml.rels",
            "word/styles.xml",
            "word/document.xml",
        ] {
            assert!(archive.by_name(name).is_ok(), "{name}");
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
