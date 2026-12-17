//! Keep the source page tree intact, including inherited page boxes and resources.
use super::{AppError, invalid, pdf, unavailable};
use lopdf::{Document, Object};

use open_compliance_core::limits::{SIGNATURE_PAGES, SIGNATURE_SOURCE_BYTES as MAX_SOURCE};

// Parsing operands can amplify decoded bytes. Bound both the live page and total work.
const MAX_PAGE_BYTES: usize = 512 * 1024;
const MAX_DECODED: usize = 8 * 1024 * 1024;

const MAX_OBJECT_ID: u32 = 100_000;
const MAX_OBJECTS: usize = 50_000;
const MAX_DEPTH: usize = 64;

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
    if depth > MAX_DEPTH {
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
    let doc = crate::pdf_guard::load(bytes, MAX_SOURCE).map_err(|_| invalid())?;
    if doc.max_id > MAX_OBJECT_ID
        || doc.objects.len() > MAX_OBJECTS
        || !doc.objects.values().all(|obj| passive(obj, 0))
    {
        return Err(invalid());
    }
    let mut budget = MAX_DECODED;
    let mut count = 0;
    for page in doc.page_iter().take(SIGNATURE_PAGES + 1) {
        count += 1;
        if count > SIGNATURE_PAGES {
            return Err(invalid());
        }
        let content = doc
            .get_page_content_with_limit(page, budget.min(MAX_PAGE_BYTES))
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
    if count == 0 || usize::try_from(total) != Ok(count) {
        return Err(invalid());
    }
    Ok(doc)
}

fn pages(doc: &Document) -> lopdf::Result<lopdf::ObjectId> {
    doc.catalog()?.get(b"Pages")?.as_reference()
}

pub(super) fn check_source(bytes: &[u8]) -> Result<(), AppError> {
    parse(bytes).map(|_| ())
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
