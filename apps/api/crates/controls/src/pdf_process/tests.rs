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
        Unstampable::InsufficientMemory,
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
    // A child that reports a memory shortage before reading the request refuses even a full pipe.
    a_shortage_before_reading_the_request_refuses_even_a_full_pipe().await;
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

#[test]
fn as_many_stamps_run_at_once_as_the_memory_budget_holds() {
    let per_stamp = 6 << 30;
    // Less than one stamp still leaves one, whose own limit drops to the budget.
    assert_eq!(slots(4, 0, per_stamp), 1);
    assert_eq!(slots(4, per_stamp - 1, per_stamp), 1);
    assert_eq!(slots(4, 3 * per_stamp + per_stamp / 2, per_stamp), 3);
    // Never more than one for each processor.
    assert_eq!(slots(4, 10 * per_stamp, per_stamp), 4);
    assert_eq!(slots(1, u64::MAX, per_stamp), 1);
}

#[test]
fn the_memory_budget_is_what_the_cgroup_limit_leaves_of_the_memory_available() {
    let stat = "anon 104857600\nfile 314572800\nactive_file 209715200\ninactive_file 104857600\n";
    // A 2 GiB limit with 400 MiB in use, of which 100 MiB is file cache the kernel reclaims first.
    assert_eq!(
        room("2147483648\n", "419430400\n", stat),
        Some((2048 - 300) << 20)
    );
    // Use past the limit leaves nothing.
    assert_eq!(room("1048576\n", "2097152\n", ""), Some(0));
    // No limit, or one that cannot be read, leaves the machine's figure alone.
    assert_eq!(room("max\n", "419430400\n", stat), None);
    assert_eq!(room("", "419430400\n", stat), None);
    assert_eq!(budget(8 << 30, None), 8 << 30);
    // The lower of the two holds: a limit past what the machine has does not add memory.
    assert_eq!(budget(8 << 30, Some(1 << 30)), 1 << 30);
    assert_eq!(budget(1 << 30, Some(8 << 30)), 1 << 30);
    assert_eq!(
        kilobytes(
            "MemTotal:       16384000 kB\nMemAvailable:    2048000 kB\n",
            "MemAvailable:"
        ),
        Some(2_048_000 * 1024)
    );
    assert_eq!(kilobytes("MemTotal: 16384000 kB\n", "MemAvailable:"), None);
    // The sandbox's own limits come from every parent in both cgroup hierarchies.
    the_stamp_sandbox_obeys_parent_limits_in_both_hierarchies();
}

#[test]
fn a_stamps_address_space_is_one_stamps_memory_or_the_budget_whichever_is_less() {
    let memory = u64::try_from(STAMP_MEMORY).unwrap();
    let held = 50 << 20;
    assert_eq!(address_space_limit(held, u64::MAX), Some(held + memory));
    assert_eq!(address_space_limit(held, 1 << 30), Some(held + (1 << 30)));
    assert_eq!(address_space_limit(u64::MAX, 1), None);
}

#[test]
fn a_limit_never_rises_above_the_hard_limit_the_process_inherited() {
    assert_eq!(within(None, 10), 10);
    assert_eq!(within(Some(5), 10), 5);
    assert_eq!(within(Some(20), 10), 10);
}

fn the_stamp_sandbox_obeys_parent_limits_in_both_hierarchies() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let write = |name: &str, value: &str| std::fs::write(root.join(name), value).unwrap();
    std::fs::create_dir_all(root.join("team/api")).unwrap();
    write("memory.max", "100");
    write("memory.current", "10");
    write("team/memory.max", "60");
    write("team/memory.current", "20");
    write("team/api/memory.max", "max");
    assert_eq!(hierarchy_room("0::/", root), Some(90));
    assert_eq!(hierarchy_room("0::/team/api", root), Some(40));
    assert_eq!(hierarchy_room("2:cpu:/team/api", root), None);
    std::fs::create_dir_all(root.join("memory/team/api")).unwrap();
    write("memory/team/memory.limit_in_bytes", "75");
    write("memory/team/memory.usage_in_bytes", "60");
    write(
        "memory/team/memory.stat",
        "inactive_file 1\ntotal_inactive_file 5",
    );
    let legacy = "3:cpu,memory:/team/api";
    assert_eq!(hierarchy_room(legacy, root), Some(20));
    assert_eq!(hierarchy_room(&format!("0::/\n{legacy}"), root), Some(20));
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
