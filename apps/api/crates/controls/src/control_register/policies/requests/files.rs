//! Keep the source page tree intact, including inherited page boxes and resources.
use super::{AppError, invalid, pdf, unavailable};
use lopdf::{Document, LoadOptions, Object};

pub(super) const MAX_SOURCE: usize = 6 * 1024 * 1024;
const MAX_DECODED: usize = 32 * 1024 * 1024;

fn forbidden(name: &[u8]) -> bool {
    matches!(
        name,
        b"AA"
            | b"OpenAction"
            | b"JS"
            | b"JavaScript"
            | b"Launch"
            | b"SubmitForm"
            | b"ImportData"
            | b"GoToR"
            | b"GoToE"
            | b"URI"
            | b"RichMedia"
            | b"XFA"
            | b"AcroForm"
            | b"EmbeddedFiles"
            | b"EmbeddedFile"
            | b"Filespec"
            | b"Movie"
            | b"Sound"
            | b"Rendition"
            | b"Screen"
            | b"3D"
            | b"Action"
            | b"Annots"
            | b"Collection"
            | b"AF"
            | b"Encrypt"
            | b"F"
            | b"FFilter"
            | b"OPI"
            | b"Ref"
    )
}

fn passive(obj: &Object, depth: usize) -> bool {
    if depth > 64 {
        return false;
    }
    let dict = match obj {
        Object::Dictionary(d) => d,
        Object::Stream(s) => &s.dict,
        Object::Array(a) => return a.iter().all(|o| passive(o, depth + 1)),
        Object::Name(n) => return !forbidden(n),
        _ => return true,
    };
    dict.iter()
        .all(|(key, value)| !forbidden(key) && passive(value, depth + 1))
}

fn parse(bytes: &[u8]) -> Result<Document, AppError> {
    if bytes.len() > MAX_SOURCE
        || !bytes.starts_with(b"%PDF-")
        || !bytes.trim_ascii_end().ends_with(b"%%EOF")
    {
        return Err(invalid());
    }
    let doc = Document::load_mem_with_options(
        bytes,
        LoadOptions {
            strict: true,
            ..LoadOptions::with_max_decompressed_size(MAX_SOURCE)
        },
    )
    .map_err(|_| invalid())?;
    if doc.is_encrypted()
        || doc.was_encrypted()
        || doc.trailer.has(b"Encrypt")
        || doc.max_id > 100_000
        || doc.objects.len() > 50_000
        || !doc.objects.values().all(|obj| passive(obj, 0))
    {
        return Err(invalid());
    }
    let mut budget = MAX_DECODED;
    let mut count = 0;
    for page in doc.page_iter().take(201) {
        count += 1;
        if count > 200 {
            return Err(invalid());
        }
        let content = doc
            .get_page_content_with_limit(page, budget)
            .map_err(|_| invalid())?;
        budget = budget.checked_sub(content.len()).ok_or_else(invalid)?;
        if !content.is_empty() {
            lopdf::content::Content::decode(&content).map_err(|_| invalid())?;
        }
    }
    let root = pages(&doc).map_err(|_| invalid())?;
    let total = doc
        .get_dictionary(root)
        .and_then(|d| d.get(b"Count"))
        .and_then(Object::as_i64)
        .map_err(|_| invalid())?;
    if count == 0 || count != total {
        return Err(invalid());
    }
    Ok(doc)
}

fn pages(doc: &Document) -> lopdf::Result<lopdf::ObjectId> {
    doc.catalog()?.get(b"Pages")?.as_reference()
}

pub(super) fn validate(bytes: Vec<u8>) -> Result<Vec<u8>, AppError> {
    let mut doc = parse(&bytes)?;
    // Rewrite only reachable, parsed objects. Never expose arbitrary upload bytes to a viewer.
    doc.prune_objects();
    let mut frozen = Vec::new();
    doc.save_to(&mut frozen).map_err(|_| invalid())?;
    parse(&frozen)?;
    Ok(frozen)
}

pub(super) fn append(source: &[u8], certificate: pdf::Document) -> Result<Vec<u8>, AppError> {
    let mut doc = parse(source)?;
    let bytes =
        pdf::render("Completion certificate", &[certificate], None).map_err(|_| unavailable())?;
    let mut cert = Document::load_mem(&bytes).map_err(|_| unavailable())?;
    cert.renumber_objects_with(doc.max_id + 1);
    join(&mut doc, cert).map_err(|_| unavailable())
}

fn join(doc: &mut Document, cert: Document) -> lopdf::Result<Vec<u8>> {
    let first = pages(doc)?;
    let last = pages(&cert)?;
    let count = (doc.page_iter().count() + cert.page_iter().count()) as i64;
    doc.max_id = cert.max_id;
    doc.objects.extend(cert.objects);
    let parent=doc.add_object(lopdf::dictionary!{"Type"=>"Pages","Kids"=>vec![Object::Reference(first),Object::Reference(last)],"Count"=>count});
    for child in [first, last] {
        doc.get_dictionary_mut(child)?.set("Parent", parent);
    }
    doc.catalog_mut()?.set("Pages", parent);
    doc.prune_objects();
    let mut out = Vec::new();
    doc.save_to(&mut out)?;
    Ok(out)
}
