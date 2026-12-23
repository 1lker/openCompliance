//! The stamp command, which stamps each PDF a grant downloads in a child process of the API.

#[cfg(target_os = "linux")]
use std::io::Write as _;
use std::{
    path::Path,
    time::{Duration, Instant},
};

#[cfg(target_os = "linux")]
use flate2::{Compression, write::ZlibEncoder};
#[cfg(target_os = "linux")]
use open_compliance_audit::trust_center::access_requests::watermark::STAMP_TIME;
use open_compliance_audit::trust_center::access_requests::watermark::{
    Unstampable, stamp_with_program,
};
use open_compliance_core::evidence_store::MAX_OBJECT_BYTES;

fn program() -> &'static Path {
    Path::new(env!("CARGO_BIN_EXE_open-compliance-api"))
}

/// The tests here run one at a time. A probe's child takes gigabytes until its limit stops it, and
/// a test that reads the memory budget around its own child must not see that child come and go.
static ONE_AT_A_TIME: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn alone() -> std::sync::MutexGuard<'static, ()> {
    ONE_AT_A_TIME
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

const CONTENT: &[u8] = b"BT /F1 12 Tf 72 720 Td (Probe) Tj ET";

#[cfg(target_os = "linux")]
fn zlib(raw: &[u8]) -> Vec<u8> {
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::best());
    encoder.write_all(raw).unwrap();
    encoder.finish().unwrap()
}

fn object(number: usize, body: &[u8]) -> Vec<u8> {
    [format!("{number} 0 obj\n").as_bytes(), body, b"\nendobj\n"].concat()
}

/// One cross-reference stream entry of widths 1, 4 and 2.
#[cfg(target_os = "linux")]
fn entry(kind: u8, second: u32, third: u16) -> Vec<u8> {
    [&[kind][..], &second.to_be_bytes(), &third.to_be_bytes()].concat()
}

#[cfg(target_os = "linux")]
fn xref_stream(
    number: usize,
    compressed: &[u8],
    index: &[usize],
    size: usize,
    (widths, previous, extra): (&str, Option<usize>, &str),
) -> Vec<u8> {
    let index = index.iter().map(usize::to_string).collect::<Vec<_>>();
    let previous = previous.map_or_else(String::new, |at| format!(" /Prev {at}"));
    let head = format!(
        "<< /Type /XRef /Size {size} /W [{widths}] /Index [{}] /Filter /FlateDecode \
         /Length {}{previous} {extra}>>\nstream\n",
        index.join(" "),
        compressed.len()
    );
    object(
        number,
        &[head.as_bytes(), compressed, b"\nendstream"].concat(),
    )
}

/// A one-page PDF and the offsets of its objects 1 to 5, with `content` as its page.
fn page_objects(content_length: &[u8]) -> (Vec<u8>, Vec<usize>) {
    let bodies: [Vec<u8>; 5] = [
        b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(),
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 /MediaBox [0 0 595 842] >>".to_vec(),
        b"<< /Type /Page /Parent 2 0 R /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>"
            .to_vec(),
        [
            b"<< /Length ",
            content_length,
            b" >>\nstream\n",
            CONTENT,
            b"\nendstream",
        ]
        .concat(),
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>".to_vec(),
    ];
    let mut pdf = b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n".to_vec();
    let mut offsets = Vec::new();
    for (number, body) in (1..).zip(bodies) {
        offsets.push(pdf.len());
        pdf.extend(object(number, &body));
    }
    (pdf, offsets)
}

#[cfg(target_os = "linux")]
fn offset(at: usize) -> u32 {
    u32::try_from(at).unwrap()
}

/// The page's content stream has `/Length 100 0 R`, and object 100 is a member of object stream
/// 6. To read that length, lopdf parses every member of stream 6 before the load filter sees it:
/// `members` members all at one array of `integers` integers.
#[cfg(target_os = "linux")]
fn indirect_length(members: usize, integers: usize) -> Vec<u8> {
    let length_member = format!("{} ", CONTENT.len());
    let mut index = String::from("100 0");
    for number in 101..101 + members {
        index.push_str(&format!(" {number} {}", length_member.len()));
    }
    index.push('\n');
    let raw = [
        index.as_bytes(),
        length_member.as_bytes(),
        b"[",
        &b"0 ".repeat(integers),
        b"]",
    ]
    .concat();
    let compressed = zlib(&raw);
    let stream = [
        format!(
            "<< /Type /ObjStm /N {} /First {} /Filter /FlateDecode /Length {} >>\nstream\n",
            members + 1,
            index.len(),
            compressed.len()
        )
        .as_bytes(),
        &compressed,
        b"\nendstream",
    ]
    .concat();
    let (mut pdf, mut offsets) = page_objects(b"100 0 R");
    offsets.push(pdf.len());
    pdf.extend(object(6, &stream));
    let xref_at = pdf.len();
    let mut entries = entry(0, 0, 65535);
    for &at in &offsets {
        entries.extend(entry(1, offset(at), 0));
    }
    entries.extend(entry(1, offset(xref_at), 0));
    for member in 0..=members {
        entries.extend(entry(2, 6, u16::try_from(member).unwrap()));
    }
    pdf.extend(xref_stream(
        7,
        &zlib(&entries),
        &[0, 8, 100, members + 1],
        101 + members,
        ("1 4 2", None, "/Root 1 0 R "),
    ));
    pdf.extend(format!("startxref\n{xref_at}\n%%EOF\n").as_bytes());
    pdf
}

/// `sections` cross-reference streams chained by `/Prev`, each with as many free entries as fit
/// the store's limit inflated. lopdf keeps every entry of every one.
#[cfg(target_os = "linux")]
fn chained_xref_streams(sections: usize) -> Vec<u8> {
    let per_section = MAX_OBJECT_BYTES / 3;
    let free = zlib(&vec![0; per_section * 3]);
    let total = 1000 + sections * per_section;
    let (mut pdf, offsets) = page_objects(CONTENT.len().to_string().as_bytes());
    let mut previous = None;
    for section in 0..sections {
        let at = pdf.len();
        pdf.extend(xref_stream(
            10 + section,
            &free,
            &[1000 + section * per_section, per_section],
            total,
            ("1 1 1", previous, ""),
        ));
        previous = Some(at);
    }
    let xref_at = pdf.len();
    let mut entries = entry(0, 0, 65535);
    for &at in &offsets {
        entries.extend(entry(1, offset(at), 0));
    }
    pdf.extend(xref_stream(
        6,
        &zlib(&entries),
        &[0, 6],
        total,
        ("1 4 2", previous, "/Root 1 0 R "),
    ));
    pdf.extend(format!("startxref\n{xref_at}\n%%EOF\n").as_bytes());
    pdf
}

fn stamp(pdf: &[u8]) -> (Result<Vec<u8>, Unstampable>, Duration) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let started = Instant::now();
    let stamped = runtime.block_on(stamp_with_program(program(), "Shared with Ana Lopez", pdf));
    (stamped, started.elapsed())
}

/// A one-page PDF with a cross-reference table.
fn one_page_pdf() -> Vec<u8> {
    let (mut pdf, offsets) = page_objects(CONTENT.len().to_string().as_bytes());
    let xref_at = pdf.len();
    pdf.extend(format!("xref\n0 {}\n0000000000 65535 f \n", offsets.len() + 1).as_bytes());
    for at in offsets {
        pdf.extend(format!("{at:010} 00000 n \n").as_bytes());
    }
    pdf.extend(
        format!("trailer\n<< /Size 6 /Root 1 0 R >>\nstartxref\n{xref_at}\n%%EOF\n").as_bytes(),
    );
    pdf
}

#[test]
fn the_stamp_command_stamps_a_pdf_and_says_why_it_refuses_one() {
    let _alone = alone();
    let pdf = one_page_pdf();
    let (stamped, _) = stamp(&pdf);
    let stamped = stamped.unwrap();
    assert!(stamped.starts_with(&pdf) && stamped.len() > pdf.len());
    assert_eq!(
        lopdf::Document::load_mem(&stamped)
            .unwrap()
            .get_pages()
            .len(),
        1
    );

    let mut modern = Vec::new();
    lopdf::Document::load_mem(&pdf)
        .unwrap()
        .save_modern(&mut modern)
        .unwrap();
    let copy = stamp(&modern).0.unwrap();
    assert!(copy.starts_with(&modern) && copy.len() > modern.len());
    assert_eq!(
        lopdf::Document::load_mem(&copy).unwrap().get_pages().len(),
        1
    );

    assert_eq!(stamp(b"not a pdf").0, Err(Unstampable::Unreadable));
    assert_eq!(
        stamp(&vec![b' '; MAX_OBJECT_BYTES + 1]).0,
        Err(Unstampable::TooLarge)
    );
}

/// A file of a few kilobytes that makes lopdf take gigabytes, or as long as it likes, stops the
/// child at its limits, and the server only refuses the file. Only on Linux does the child limit
/// its address space; elsewhere the probe would take that memory until its time runs out.
#[cfg(target_os = "linux")]
#[test]
fn a_pdf_that_takes_unbounded_memory_stops_its_child_and_is_refused() {
    let _alone = alone();
    for (name, pdf) in [
        ("indirect length", indirect_length(64, 1_000_000)),
        ("chained cross-reference streams", chained_xref_streams(100)),
    ] {
        let (stamped, took) = stamp(&pdf);
        assert_eq!(stamped, Err(Unstampable::Stopped), "{name}");
        assert!(
            took < STAMP_TIME + Duration::from_secs(5),
            "{name}: {took:?}"
        );
    }
}

/// The child sets its limits before it reads a byte of the request: its address space is what it
/// holds and one stamp's memory, or the memory budget where that is less.
#[cfg(target_os = "linux")]
#[test]
fn the_stamp_command_limits_its_own_process() {
    let _alone = alone();
    use open_compliance_audit::trust_center::access_requests::watermark::{
        STAMP_COMMAND, STAMP_MEMORY, memory_budget,
    };
    use std::process::{Command, Stdio};

    let budget_before = memory_budget().unwrap();
    let mut child = Command::new(program())
        .arg(STAMP_COMMAND)
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let limits = format!("/proc/{}/limits", child.id());
    let limit = |text: &str, name: &str| -> Option<String> {
        let line = text.lines().find(|line| line.starts_with(name))?;
        line[name.len()..]
            .split_whitespace()
            .next()
            .map(str::to_owned)
    };
    let mut read = String::new();
    for _ in 0..400 {
        read = std::fs::read_to_string(&limits).unwrap_or_default();
        if limit(&read, "Max address space").is_some_and(|soft| soft != "unlimited") {
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    let status =
        std::fs::read_to_string(format!("/proc/{}/status", child.id())).unwrap_or_default();
    let _ = child.kill();
    let _ = child.wait();
    let budget_after = memory_budget().unwrap();

    let address_space: u64 = limit(&read, "Max address space")
        .and_then(|soft| soft.parse().ok())
        .unwrap_or_else(|| panic!("no address space limit: {read}"));
    let held: u64 = status
        .lines()
        .find_map(|line| line.strip_prefix("VmSize:"))
        .and_then(|size| size.trim().strip_suffix("kB"))
        .and_then(|kilobytes| kilobytes.trim().parse::<u64>().ok())
        .unwrap()
        * 1024;
    // The child read the budget between the two reads here.
    let memory = u64::try_from(STAMP_MEMORY).unwrap();
    let least = memory.min(budget_before.min(budget_after));
    let most = memory.min(budget_before.max(budget_after));
    assert!(
        address_space >= least && address_space <= held + most,
        "{read}"
    );
    assert_eq!(
        limit(&read, "Max cpu time"),
        Some(STAMP_TIME.as_secs().to_string())
    );
    assert_eq!(limit(&read, "Max core file size"), Some("0".to_owned()));
}

/// A hard limit the server inherits holds: the child takes it where it is lower than its own,
/// since it may not raise it, and still stamps.
#[cfg(target_os = "linux")]
#[test]
fn the_stamp_command_keeps_a_lower_hard_limit_it_inherits() {
    let _alone = alone();
    use std::{
        io::{Read as _, Write as _},
        process::{Command, Stdio},
    };

    use open_compliance_audit::trust_center::access_requests::watermark::{
        STAMP_COMMAND, STAMP_MEMORY,
    };

    // Below the child's own limits: a second less processor time, and the address space of one
    // stamp's memory, which leaves out what the program holds before it reads the request.
    let processor = STAMP_TIME.as_secs() - 1;
    let address_space = u64::try_from(STAMP_MEMORY).unwrap() / 1024;
    let mut child = Command::new("/bin/sh")
        .arg("-c")
        .arg(format!(
            "ulimit -t {processor} && ulimit -v {address_space} && exec \"$0\" {STAMP_COMMAND}"
        ))
        .arg(program())
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    // The request: the line's length in four big-endian bytes, the line, then the PDF. A child
    // that could not set its limits has ended without reading it.
    let line = b"Shared with Ana Lopez";
    let pdf = one_page_pdf();
    let length = u32::try_from(line.len()).unwrap().to_be_bytes();
    let request = [&length[..], &line[..], &pdf[..]].concat();
    let mut input = child.stdin.take().unwrap();
    let _ = input.write_all(&request);
    drop(input);
    let mut reply = Vec::new();
    child
        .stdout
        .take()
        .unwrap()
        .read_to_end(&mut reply)
        .unwrap();
    let status = child.wait().unwrap();
    assert!(status.success(), "{status}");
    // The outcome byte of a stamped copy, then the copy.
    assert_eq!(reply.first(), Some(&0));
    assert!(reply[1..].starts_with(&pdf) && reply.len() > pdf.len() + 1);
}
