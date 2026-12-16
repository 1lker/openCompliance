use std::time::Instant;

use super::*;

const LINE: &str = "Shared with ana@example.com on 16 December 2026 via Example Trust Center";

#[test]
fn a_request_reads_back_as_its_line_and_its_pdf() {
    let pdf = b"%PDF-1.7\n\xe2\xe3\xcf\xd3 any bytes".to_vec();
    let sent = request(LINE, &pdf).unwrap();
    assert_eq!(read_request(sent.as_slice()), Ok((LINE.to_owned(), pdf)));
    // A request cut short, or whose line is not text, is refused.
    assert_eq!(read_request(&sent[..3]), Err(Unstampable::Unreadable));
    let mut not_text = request("line", b"").unwrap();
    not_text[4] = 0xff;
    assert_eq!(
        read_request(not_text.as_slice()),
        Err(Unstampable::Unreadable)
    );
}

#[test]
fn a_reply_reads_back_as_its_outcome() {
    let stamped = b"%PDF-1.7 stamped".to_vec();
    assert_eq!(
        read_reply([&[STAMPED], stamped.as_slice()].concat()),
        Ok(stamped)
    );
    for reason in [
        Unstampable::TooLarge,
        Unstampable::Encrypted,
        Unstampable::Unreadable,
    ] {
        assert_eq!(read_reply(vec![refusal(reason)]), Err(reason));
    }
    // No reply, an unknown outcome, a refusal with bytes after it and a copy past the limit
    // refuse the file as unreadable.
    let past_the_limit = [&[STAMPED], vec![b' '; MAX_WATERMARK_BYTES + 1].as_slice()].concat();
    for reply in [
        vec![],
        vec![9],
        vec![refusal(Unstampable::TooLarge), 0],
        past_the_limit,
    ] {
        assert_eq!(read_reply(reply), Err(Unstampable::Unreadable));
    }
}

#[tokio::test]
async fn a_child_that_ends_without_a_reply_refuses_the_file() {
    for program in ["true", "false"] {
        let reply = stamp_in(Command::new(program), LINE, b"%PDF-1.7", STAMP_TIME).await;
        assert_eq!(reply, Err(Unstampable::Unreadable), "{program}");
    }
}

#[tokio::test]
async fn a_child_that_does_not_answer_in_time_is_stopped() {
    let mut sleeper = Command::new("sleep");
    sleeper.arg("60");
    let started = Instant::now();
    let reply = stamp_in(sleeper, LINE, b"%PDF-1.7", Duration::from_millis(200)).await;
    assert_eq!(reply, Err(Unstampable::Unreadable));
    assert!(started.elapsed() < STAMP_TIME, "{:?}", started.elapsed());
}

#[test]
fn a_stamp_runs_as_long_as_the_web_client_waits_for_the_check() {
    let timeouts = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../web/src/shared/timeouts.ts"
    ))
    .unwrap();
    let milliseconds: Vec<u128> = timeouts
        .lines()
        .filter_map(|line| {
            line.trim()
                .strip_prefix("export const REQUEST_TIMEOUT_MS = ")
        })
        .filter_map(|value| value.strip_suffix(';')?.replace('_', "").parse().ok())
        .collect();
    assert_eq!(milliseconds, [STAMP_TIME.as_millis()]);
}
