//! A Word document (Office Open XML): the package's content types and relationships, one
//! `word/document.xml` and the few paragraph styles it names, in a ZIP archive. Lists in Markdown
//! text are Word lists, defined in `word/numbering.xml` when a document has one. A workspace with a
//! logo gets it as the first line, at the right, from a picture the server wrote itself
//! (`word/media/logo.png`); without one the package is the same as it ever was.

use std::io::{self, Cursor, Write};

use open_compliance_core::workspace_logo::PrintLogo;

use super::{Block, Document, markdown_blocks, printable};
use crate::control_register::policies::pdf::{
    Style as Face,
    markdown::{self, Cell, Span},
};

const MAIN: &str = "http://schemas.openxmlformats.org/wordprocessingml/2006/main";

const CONTENT_TYPES: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/><Override PartName="/word/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"/></Types>"#;

const PACKAGE_RELATIONSHIPS: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>"#;

const DOCUMENT_RELATIONSHIPS: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/></Relationships>"#;

/// Body text at 10.5 pt; the title and two heading levels in bold, kept with what follows them.
const STYLES: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:styles xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:docDefaults><w:rPrDefault><w:rPr><w:sz w:val="21"/><w:szCs w:val="21"/></w:rPr></w:rPrDefault><w:pPrDefault><w:pPr><w:spacing w:after="80" w:line="276" w:lineRule="auto"/></w:pPr></w:pPrDefault></w:docDefaults><w:style w:type="paragraph" w:default="1" w:styleId="Normal"><w:name w:val="Normal"/><w:qFormat/></w:style><w:style w:type="paragraph" w:styleId="Title"><w:name w:val="Title"/><w:basedOn w:val="Normal"/><w:next w:val="Normal"/><w:qFormat/><w:pPr><w:spacing w:after="160"/></w:pPr><w:rPr><w:b/><w:sz w:val="36"/><w:szCs w:val="36"/></w:rPr></w:style><w:style w:type="paragraph" w:styleId="Heading1"><w:name w:val="heading 1"/><w:basedOn w:val="Normal"/><w:next w:val="Normal"/><w:qFormat/><w:pPr><w:keepNext/><w:spacing w:before="320" w:after="80"/><w:outlineLvl w:val="0"/></w:pPr><w:rPr><w:b/><w:sz w:val="26"/><w:szCs w:val="26"/></w:rPr></w:style><w:style w:type="paragraph" w:styleId="Heading2"><w:name w:val="heading 2"/><w:basedOn w:val="Normal"/><w:next w:val="Normal"/><w:qFormat/><w:pPr><w:keepNext/><w:spacing w:before="280" w:after="60"/><w:outlineLvl w:val="1"/></w:pPr><w:rPr><w:b/><w:sz w:val="22"/><w:szCs w:val="22"/></w:rPr></w:style><w:style w:type="paragraph" w:styleId="Heading3"><w:name w:val="heading 3"/><w:basedOn w:val="Normal"/><w:next w:val="Normal"/><w:qFormat/><w:pPr><w:keepNext/><w:spacing w:before="200" w:after="40"/><w:outlineLvl w:val="2"/></w:pPr><w:rPr><w:b/></w:rPr></w:style></w:styles>"#;

/// The relationship of the document to its logo picture.
const LOGO_RELATIONSHIP: &str = r#"<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image" Target="media/logo.png"/></Relationships>"#;
/// The relationship and content type of the list definitions.
const NUMBERING_RELATIONSHIP: &str = r#"<Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/numbering" Target="numbering.xml"/></Relationships>"#;
const NUMBERING_CONTENT_TYPE: &str = r#"<Override PartName="/word/numbering.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.numbering+xml"/></Types>"#;
/// The deepest list level Word has, counted from 0.
const LIST_LEVEL_MAX: u16 = 8;
/// One step of list indentation, in twentieths of a point.
const LIST_INDENT: u32 = 360;
/// The width between the page margins, in twentieths of a point.
const TEXT_WIDTH: usize = 9638;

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
        r#"<w:p><w:pPr><w:spacing w:after="240"/><w:jc w:val="right"/></w:pPr><w:r><w:drawing><wp:inline distT="0" distB="0" distL="0" distR="0"><wp:extent cx="{width}" cy="{height}"/><wp:docPr id="1" name="Logo" descr="{name}"/><wp:cNvGraphicFramePr><a:graphicFrameLocks noChangeAspect="1"/></wp:cNvGraphicFramePr><a:graphic><a:graphicData uri="http://schemas.openxmlformats.org/drawingml/2006/picture"><pic:pic><pic:nvPicPr><pic:cNvPr id="1" name="logo.png"/><pic:cNvPicPr/></pic:nvPicPr><pic:blipFill><a:blip r:embed="rId2"/><a:stretch><a:fillRect/></a:stretch></pic:blipFill><pic:spPr><a:xfrm><a:off x="0" y="0"/><a:ext cx="{width}" cy="{height}"/></a:xfrm><a:prstGeom prst="rect"><a:avLst/></a:prstGeom></pic:spPr></pic:pic></a:graphicData></a:graphic></wp:inline></w:drawing></w:r></w:p>"#
    )
}

/// The DOCX file of `document`, under the workspace's `logo` when it has one.
pub fn render(document: &Document, logo: Option<&PrintLogo>) -> io::Result<Vec<u8>> {
    let logo = logo.and_then(|logo| Some((logo_paragraph(logo), logo.png()?)));
    let first_line = logo.as_ref().map(|(paragraph, _)| paragraph.as_str());
    let mut lists = Lists::default();
    let xml = document_xml(document, first_line, &mut lists);
    let (mut content_types, mut relationships) = match &logo {
        Some(_) => (
            CONTENT_TYPES.replace(
                r#"<Default Extension="rels""#,
                r#"<Default Extension="png" ContentType="image/png"/><Default Extension="rels""#,
            ),
            DOCUMENT_RELATIONSHIPS.replace("</Relationships>", LOGO_RELATIONSHIP),
        ),
        None => (CONTENT_TYPES.to_owned(), DOCUMENT_RELATIONSHIPS.to_owned()),
    };
    let numbering = lists.numbering_xml();
    if numbering.is_some() {
        content_types = content_types.replace("</Types>", NUMBERING_CONTENT_TYPE);
        relationships = relationships.replace("</Relationships>", NUMBERING_RELATIONSHIP);
    }
    let mut files = vec![
        ("[Content_Types].xml", content_types.into_bytes()),
        ("_rels/.rels", PACKAGE_RELATIONSHIPS.as_bytes().to_vec()),
        ("word/_rels/document.xml.rels", relationships.into_bytes()),
        ("word/styles.xml", STYLES.as_bytes().to_vec()),
        ("word/document.xml", xml.into_bytes()),
    ];
    if let Some(numbering) = numbering {
        files.push(("word/numbering.xml", numbering.into_bytes()));
    }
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

fn document_xml(document: &Document, first_line: Option<&str>, lists: &mut Lists) -> String {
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
            Block::Markdown(text) => markdown_blocks(text)
                .iter()
                .map(|block| markdown_block(block, lists))
                .collect(),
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

/// The lists of a document: bullets share one definition, and every numbered list has its own, so
/// each starts at the number it was written with.
#[derive(Default)]
struct Lists {
    bullets: bool,
    /// The level and first number of each numbered list.
    numbered: Vec<(u16, u64)>,
    /// The open numbered list at each level: its place in `numbered` and its next number.
    open: [Option<(usize, u64)>; LIST_LEVEL_MAX as usize + 1],
}

/// The definition every bulleted list uses; numbered lists follow it.
const BULLETS: usize = 1;

impl Lists {
    /// The definition of the list an item belongs to, from its level and its bullet or number.
    fn definition(&mut self, level: u16, marker: &str) -> usize {
        // An item ends the lists nested in the item before it.
        for deeper in self.open.iter_mut().skip(usize::from(level) + 1) {
            *deeper = None;
        }
        let Some(number) = marker
            .strip_suffix('.')
            .and_then(|number| number.parse::<u64>().ok())
        else {
            self.bullets = true;
            return BULLETS;
        };
        let open = &mut self.open[usize::from(level)];
        let list = match *open {
            Some((list, next)) if next == number => list,
            _ => {
                self.numbered.push((level, number));
                self.numbered.len() - 1
            }
        };
        *open = Some((list, number.saturating_add(1)));
        BULLETS + 1 + list
    }

    /// `word/numbering.xml`, when the document has a list.
    fn numbering_xml(&self) -> Option<String> {
        if !self.bullets && self.numbered.is_empty() {
            return None;
        }
        let levels = |format: &str, text: &dyn Fn(u16) -> String| -> String {
            (0..=LIST_LEVEL_MAX)
                .map(|level| {
                    format!(
                        r#"<w:lvl w:ilvl="{level}"><w:start w:val="1"/><w:numFmt w:val="{format}"/><w:lvlText w:val="{}"/><w:lvlJc w:val="left"/><w:pPr><w:ind w:left="{}" w:hanging="{LIST_INDENT}"/></w:pPr></w:lvl>"#,
                        text(level),
                        (u32::from(level) + 1) * LIST_INDENT
                    )
                })
                .collect()
        };
        let bullets = levels("bullet", &|_| "\u{2022}".to_owned());
        let numbers = levels("decimal", &|level| format!("%{}.", level + 1));
        let numbered: String = self
            .numbered
            .iter()
            .enumerate()
            .map(|(list, (level, start))| {
                format!(
                    r#"<w:num w:numId="{}"><w:abstractNumId w:val="1"/><w:lvlOverride w:ilvl="{level}"><w:startOverride w:val="{start}"/></w:lvlOverride></w:num>"#,
                    BULLETS + 1 + list
                )
            })
            .collect();
        Some(format!(
            r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:numbering xmlns:w="{MAIN}"><w:abstractNum w:abstractNumId="0"><w:multiLevelType w:val="hybridMultilevel"/>{bullets}</w:abstractNum><w:abstractNum w:abstractNumId="1"><w:multiLevelType w:val="hybridMultilevel"/>{numbers}</w:abstractNum><w:num w:numId="{BULLETS}"><w:abstractNumId w:val="0"/></w:num>{numbered}</w:numbering>"#
        ))
    }
}

fn indent(depth: u16) -> String {
    format!(
        r#"<w:ind w:left="{}"/>"#,
        u32::from(depth.min(LIST_LEVEL_MAX + 1)) * LIST_INDENT
    )
}

fn markdown_block(block: &markdown::Block, lists: &mut Lists) -> String {
    match block {
        markdown::Block::Heading { level, spans } => {
            // The section's own heading is the first level, so these start at the second.
            let style = if *level == 1 { "Heading2" } else { "Heading3" };
            wrapped(&format!(r#"<w:pStyle w:val="{style}"/>"#), &runs(spans, ""))
        }
        markdown::Block::Paragraph {
            depth,
            marker,
            quote,
            spans,
        } => {
            let color = if *quote {
                r#"<w:color w:val="595959"/>"#
            } else {
                ""
            };
            let properties = match marker {
                Some(marker) => {
                    let level = depth.saturating_sub(1).min(LIST_LEVEL_MAX);
                    let list = lists.definition(level, marker);
                    format!(
                        r#"<w:numPr><w:ilvl w:val="{level}"/><w:numId w:val="{list}"/></w:numPr>"#
                    )
                }
                None if *depth > 0 => indent(*depth),
                None => String::new(),
            };
            wrapped(&properties, &runs(spans, color))
        }
        markdown::Block::Code { depth, text } => wrapped(
            &indent(depth.saturating_add(1)),
            &run(
                r#"<w:rFonts w:ascii="Courier New" w:hAnsi="Courier New" w:cs="Courier New"/>"#,
                text,
            ),
        ),
        markdown::Block::Table { header, rows, .. } => table(header, rows),
        markdown::Block::Rule => wrapped(
            r#"<w:pBdr><w:bottom w:val="single" w:sz="4" w:space="1" w:color="BFBFBF"/></w:pBdr>"#,
            "",
        ),
    }
}

/// A ruled table as wide as the text, its header row shaded and repeated on every page, and the
/// empty line that sets it apart from what follows.
fn table(header: &[Cell], rows: &[Vec<Cell>]) -> String {
    let columns = rows
        .iter()
        .map(Vec::len)
        .chain([header.len()])
        .max()
        .unwrap_or(0);
    if columns == 0 {
        return String::new();
    }
    let width = TEXT_WIDTH / columns;
    let row = |cells: &[Cell], is_header: bool| -> String {
        let (row_properties, shading, bold) = if is_header {
            (
                "<w:trPr><w:tblHeader/></w:trPr>",
                r#"<w:shd w:val="clear" w:color="auto" w:fill="EDEDED"/>"#,
                "<w:b/>",
            )
        } else {
            ("", "", "")
        };
        let cells: String = (0..columns)
            .map(|column| {
                let spans = cells.get(column).map(Vec::as_slice).unwrap_or_default();
                format!(
                    r#"<w:tc><w:tcPr><w:tcW w:w="{width}" w:type="dxa"/>{shading}</w:tcPr>{}</w:tc>"#,
                    wrapped(
                        r#"<w:spacing w:before="40" w:after="40"/>"#,
                        &runs(spans, bold)
                    )
                )
            })
            .collect();
        format!("<w:tr>{row_properties}{cells}</w:tr>")
    };
    let borders: String = ["top", "left", "bottom", "right", "insideH", "insideV"]
        .iter()
        .map(|edge| format!(r#"<w:{edge} w:val="single" w:sz="4" w:space="0" w:color="BFBFBF"/>"#))
        .collect();
    let grid = format!(r#"<w:gridCol w:w="{width}"/>"#).repeat(columns);
    let head = if header.is_empty() {
        String::new()
    } else {
        row(header, true)
    };
    let body: String = rows.iter().map(|cells| row(cells, false)).collect();
    format!(
        r#"<w:tbl><w:tblPr><w:tblW w:w="{}" w:type="dxa"/><w:tblBorders>{borders}</w:tblBorders></w:tblPr><w:tblGrid>{grid}</w:tblGrid>{head}{body}</w:tbl><w:p/>"#,
        width * columns
    )
}

/// The runs of a line of Markdown. `extra` is bold for a header cell or the colour of a quote.
fn runs(spans: &[Span], extra: &str) -> String {
    spans
        .iter()
        .map(|span| {
            let (bold, italic) = match span.style {
                Face::Regular => ("", ""),
                Face::Bold => ("<w:b/>", ""),
                Face::Italic => ("", "<w:i/>"),
                Face::BoldItalic => ("<w:b/>", "<w:i/>"),
            };
            let bold = if extra == bold { "" } else { bold };
            // Word reads run properties in a fixed order: bold, italic, colour.
            let properties = if extra.starts_with("<w:color") {
                format!("{bold}{italic}{extra}")
            } else {
                format!("{extra}{bold}{italic}")
            };
            run(&properties, &span.text)
        })
        .collect()
}

#[derive(Clone, Copy)]
enum Run {
    Plain,
    /// A field's label: bold and grey, smaller than body text.
    Label,
    /// Supporting text: grey and smaller than body text.
    Note,
}

/// One paragraph of `text`, all in one kind of run.
fn paragraph(style: Option<&str>, spacing: Option<&str>, text: &str, kind: Run) -> String {
    let mut properties = String::new();
    if let Some(style) = style {
        properties.push_str(&format!(r#"<w:pStyle w:val="{style}"/>"#));
    }
    if let Some(spacing) = spacing {
        properties.push_str(spacing);
    }
    let run_properties = match kind {
        Run::Plain => "",
        Run::Label => r#"<w:b/><w:color w:val="595959"/><w:sz w:val="18"/><w:szCs w:val="18"/>"#,
        Run::Note => r#"<w:color w:val="595959"/><w:sz w:val="18"/><w:szCs w:val="18"/>"#,
    };
    wrapped(&properties, &run(run_properties, text))
}

/// One run; each line break in `text` becomes a break inside it.
fn run(properties: &str, text: &str) -> String {
    let properties = if properties.is_empty() {
        String::new()
    } else {
        format!("<w:rPr>{properties}</w:rPr>")
    };
    let lines = text
        .replace("\r\n", "\n")
        .split(['\n', '\r'])
        .map(|line| format!(r#"<w:t xml:space="preserve">{}</w:t>"#, escape(line)))
        .collect::<Vec<_>>()
        .join("<w:br/>");
    format!("<w:r>{properties}{lines}</w:r>")
}

/// A paragraph of `content`, with its properties when it has any.
fn wrapped(properties: &str, content: &str) -> String {
    let properties = if properties.is_empty() {
        String::new()
    } else {
        format!("<w:pPr>{properties}</w:pPr>")
    };
    format!("<w:p>{properties}{content}</w:p>")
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
            footer: None,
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
