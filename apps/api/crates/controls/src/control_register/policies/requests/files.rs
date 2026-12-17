//! Keep the source page tree intact, including inherited page boxes and resources.
use super::{AppError, invalid, pdf, unavailable};
use crate::{
    pdf_guard,
    pdf_process::{self, Unstampable},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use lopdf::{Document, LoadOptions, Object};
use serde::{Deserialize, Serialize};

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
    pdf_guard::check_static(bytes, MAX_SOURCE).map_err(|_| invalid())?;
    let options = LoadOptions {
        strict: true,
        ..LoadOptions::with_max_decompressed_size(MAX_SOURCE)
    };
    let doc = Document::load_mem_with_options(bytes, options).map_err(|_| invalid())?;
    if doc.is_encrypted() || doc.was_encrypted() || doc.trailer.has(b"Encrypt") {
        return Err(invalid());
    }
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

fn validate(bytes: &[u8]) -> Result<Vec<u8>, AppError> {
    let mut doc = parse(bytes)?;
    // Rewrite only reachable, parsed objects. Never expose arbitrary upload bytes to a viewer.
    doc.prune_objects();
    let mut frozen = Vec::new();
    doc.save_to(&mut frozen).map_err(|_| invalid())?;
    parse(&frozen)?;
    Ok(frozen)
}

fn append(source: &[u8], certificate: &[u8]) -> Result<Vec<u8>, AppError> {
    let mut doc = parse(source)?;
    let mut cert = parse(certificate)?;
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

pub const PDF_COMMAND: &str = "signature-pdf";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
enum Job {
    Prepare,
    CheckSource,
    Seal {
        certificate: String,
    },
    Verify {
        file_hash: String,
        key_id: String,
        public_key: Vec<u8>,
        signature: Vec<u8>,
    },
}

/// CLI entry only. The shared command installs limits before reading any input.
pub fn pdf_command() -> i32 {
    pdf_process::run_command(process)
}

fn process(pdf: &[u8], metadata: &str) -> Result<Vec<u8>, Unstampable> {
    let job: Job = serde_json::from_str(metadata).map_err(|_| Unstampable::Unreadable)?;
    let result = match job {
        Job::Prepare => validate(pdf),
        Job::CheckSource => parse(pdf).map(|_| pdf.to_vec()),
        Job::Seal { certificate } => {
            let cert = STANDARD
                .decode(certificate)
                .map_err(|_| Unstampable::Unreadable)?;
            append(pdf, &cert)
        }
        Job::Verify {
            file_hash,
            key_id,
            public_key,
            signature,
        } => super::seal::verify(pdf, &file_hash, &key_id, &public_key, &signature)
            .map(|()| pdf.to_vec()),
    }
    .map_err(|_| Unstampable::Unreadable)?;
    if result.len() > open_compliance_core::evidence_store::MAX_OBJECT_BYTES {
        return Err(Unstampable::TooLarge);
    }
    Ok(result)
}

async fn run(job: Job, bytes: Vec<u8>) -> Result<Vec<u8>, Unstampable> {
    let metadata = serde_json::to_string(&job).map_err(|_| Unstampable::Unreadable)?;
    if metadata.len() > open_compliance_core::evidence_store::MAX_OBJECT_BYTES {
        return Err(Unstampable::TooLarge);
    }
    let permit = pdf_process::reserve().await;
    // Keep the slot through child exit, even if the request has gone away.
    let result = tokio::spawn(async move {
        let _slot = permit;
        pdf_process::run(PDF_COMMAND, &metadata, &bytes).await
    })
    .await
    .map_err(|_| Unstampable::Unreadable)??;
    pdf_guard::check_header(
        &result,
        open_compliance_core::evidence_store::MAX_OBJECT_BYTES,
    )?;
    Ok(result)
}

pub(super) async fn prepare(bytes: Vec<u8>) -> Result<Vec<u8>, AppError> {
    pdf_guard::check_static(&bytes, MAX_SOURCE).map_err(|_| invalid())?;
    run(Job::Prepare, bytes).await.map_err(|error| match error {
        Unstampable::InsufficientMemory => unavailable(),
        _ => invalid(),
    })
}

pub(super) async fn check_source(bytes: Vec<u8>) -> Result<Vec<u8>, AppError> {
    pdf_guard::check_static(&bytes, MAX_SOURCE).map_err(|_| invalid())?;
    run(Job::CheckSource, bytes)
        .await
        .map_err(|_| unavailable())
}

pub(super) async fn seal(source: Vec<u8>, certificate: pdf::Document) -> Result<Vec<u8>, AppError> {
    pdf_guard::check_static(&source, MAX_SOURCE).map_err(|_| unavailable())?;
    let certificate = tokio::task::spawn_blocking(move || {
        pdf::render("Completion certificate", &[certificate], None)
    })
    .await
    .map_err(|_| unavailable())?
    .map_err(|_| unavailable())?;
    run(
        Job::Seal {
            certificate: STANDARD.encode(certificate),
        },
        source,
    )
    .await
    .map_err(|_| unavailable())
}

pub(super) async fn verify(bytes: Vec<u8>, seal: &super::Seal) -> Result<Vec<u8>, AppError> {
    let job = Job::Verify {
        file_hash: seal.file_hash.clone(),
        key_id: seal.key_id.clone(),
        public_key: seal.public_key.clone(),
        signature: seal.signature.clone(),
    };
    let verified = run(job, bytes).await.map_err(|_| unavailable())?;
    if open_compliance_core::canonical_json::sha256_hex(&verified) != seal.file_hash {
        return Err(unavailable());
    }
    Ok(verified)
}
