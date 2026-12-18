use super::*;

const LINE: &str = "Shared with ana@example.com on 16 December 2026 via Example Trust Center";

#[tokio::test]
async fn a_child_that_ends_without_a_reply_refuses_the_file() {
    for program in ["true", "false"] {
        let reply = stamp_in(Command::new(program), LINE, b"%PDF-1.7", STAMP_TIME).await;
        assert_eq!(reply, Err(Unstampable::Unreadable), "{program}");
    }
    // A child that reports a memory shortage before reading the request refuses even a full pipe.
    a_shortage_before_reading_the_request_refuses_even_a_full_pipe().await;
}

async fn a_shortage_before_reading_the_request_refuses_even_a_full_pipe() {
    assert!(stamp_budget(Err(io::ErrorKind::NotFound.into()), 0, None).is_err());
    assert!(stamp_budget(Ok(1), 0, None).is_err());
    assert!(stamp_budget(Ok(u64::MAX), 100, Some(101)).is_err());
    let mut child = Command::new("sh");
    child.arg("-c").arg(format!("exit {NO_MEMORY}"));
    let pdf = vec![0; MAX_WATERMARK_BYTES];
    let result = stamp_in(child, LINE, &pdf, STAMP_TIME).await;
    assert_eq!(result, Err(Unstampable::InsufficientMemory));
}
