//! Shared PDF child process, request framing, concurrency and resource limits.
//!
//! lopdf reads some structures before the load filter sees them: a stream whose length is an
//! object inside an object stream makes it parse every member of that object stream, and a chain
//! of cross-reference streams makes it keep every entry of every one. A file of a few kilobytes
//! can so take gigabytes of memory, or as long as it likes. In a child process the kernel stops
//! that at the limits below, which every PDF within the store's limit fits, and the parent stops
//! it once it has run too long, so the server only refuses the file.
//!
//! The parent writes the request to the child's standard input: the line's length in four
//! big-endian bytes, the line, and the PDF. The child limits itself before it reads a byte of it,
//! stamps, and writes one byte for the outcome to its standard output, followed by the stamped
//! copy when there is one. A memory shortage has its own exit code. Any other failure, a signal, a
//! reply cut short or with none in time, leaves the file refused with the same code as an unreadable one.

use std::{
    io::{self, Read, Write},
    mem::size_of,
    path::Path,
    process::Stdio,
    time::Duration,
};

use lopdf::Object;
use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    process::Command,
};

use crate::{ErrorCode, pdf_guard};
use open_compliance_core::evidence_store::MAX_OBJECT_BYTES as MAX_WATERMARK_BYTES;
use std::{
    num::NonZeroUsize,
    sync::{Arc, LazyLock},
};
use tokio::sync::Semaphore;

/// Why a PDF cannot carry the line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unstampable {
    /// The file, what it inflates to, or the stamped copy is past the evidence store's limit.
    TooLarge,
    /// The file is encrypted, and a copy must neither drop nor bypass its protection.
    Encrypted,
    /// The file cannot be read as a PDF whose every page the line reaches.
    Unreadable,
    /// The server cannot establish enough memory to start the stamp safely.
    InsufficientMemory,
    /// The child could not be started, or was stopped before it answered.
    Stopped,
}

impl Unstampable {
    pub fn code(self) -> ErrorCode {
        match self {
            Self::TooLarge => ErrorCode::PdfTooLarge,
            Self::Encrypted => ErrorCode::PdfEncrypted,
            Self::Unreadable | Self::Stopped => ErrorCode::PdfUnreadable,
            Self::InsufficientMemory => ErrorCode::PdfInsufficientMemory,
        }
    }
}

impl From<lopdf::Error> for Unstampable {
    fn from(_: lopdf::Error) -> Self {
        Self::Unreadable
    }
}

impl From<pdf_guard::LoadError> for Unstampable {
    fn from(reason: pdf_guard::LoadError) -> Self {
        match reason {
            pdf_guard::LoadError::Encrypted => Self::Encrypted,
            pdf_guard::LoadError::TooLarge => Self::TooLarge,
            pdf_guard::LoadError::Unsupported => Self::Unreadable,
        }
    }
}

/// Stamps that run at once: no more than one for each processor, so that downloads of large PDFs
/// cannot take every processor, nor every thread of the blocking pool that file reads also use;
/// and on Linux no more than the memory budget holds at `STAMP_MEMORY` each, so that stamps do
/// not push the server into swap. Counted once, at the first stamp.
pub static STAMP_SLOTS: LazyLock<usize> = LazyLock::new(stamp_slots);
static STAMPS: LazyLock<Arc<Semaphore>> = LazyLock::new(|| Arc::new(Semaphore::new(*STAMP_SLOTS)));

/// A budget that cannot be read leaves one slot, as a budget below one stamp does.
#[cfg(target_os = "linux")]
pub fn stamp_slots() -> usize {
    let per_stamp = u64::try_from(STAMP_MEMORY).unwrap_or(u64::MAX);
    memory_budget().map_or(1, |budget| slots(processors(), budget, per_stamp))
}

/// Elsewhere no address space limit applies, so only the processors bound the stamps.
#[cfg(not(target_os = "linux"))]
pub fn stamp_slots() -> usize {
    processors()
}

pub fn processors() -> usize {
    std::thread::available_parallelism().map_or(1, NonZeroUsize::get)
}

/// Takes every stamp slot until the permit is dropped, for tests of what waits for one.
#[cfg(any(test, feature = "test-support"))]
pub async fn hold_every_stamp_slot() -> tokio::sync::OwnedSemaphorePermit {
    let slots = u32::try_from(*STAMP_SLOTS).expect("stamp slots fit a semaphore");
    Arc::clone(&STAMPS)
        .acquire_many_owned(slots)
        .await
        .expect("the stamp semaphore is never closed")
}

/// One shared budget for the PDF commands.
pub async fn reserve() -> tokio::sync::OwnedSemaphorePermit {
    Arc::clone(&STAMPS)
        .acquire_owned()
        .await
        .expect("the PDF semaphore is never closed")
}

/// The argument that runs the API's program as one stamp.
pub const STAMP_COMMAND: &str = "stamp-pdf";

/// How long one stamp may run, on the processor and on the clock: the web client's budget for the
/// publish or update that checks a PDF shared on request (`REQUEST_TIMEOUT_MS` in
/// `apps/web/src/shared/timeouts.ts`, 10 000 ms). A check that ran longer could only end after the
/// operator's client has given up on it. A download is held to the same time, so a file that
/// passed the check is served.
pub const STAMP_TIME: Duration = Duration::from_secs(10);

/// The memory one stamp may take beyond what its process held before it read the request. `M`
/// is the store's limit, which bounds every PDF the stamp reads and every copy it serves.
/// - Bytes: the request as read, lopdf's copy of the file, and the stamped copy, which is refused
///   once it is past `M`: `3 M`.
/// - Objects: lopdf parses the file, `M` bytes at most, and what its object streams inflate to,
///   `M` bytes in all (`bounded_object_streams`). An object takes two bytes of that text at least
///   (`0 `, `()`, `/a`), so there are `M` objects at most. Each is one `Object` in the vector of
///   its array or dictionary, which while it grows holds up to three times its length (twice its
///   length, and its old buffer while it moves), and a name or a string also holds a block for its
///   bytes, smaller than an `Object`: four `Object`s at most. The update copies each object it
///   changes once, at its length, with its block: two more. Room for `6 M` `Object`s in all.
///
/// It leaves out lopdf's cross-reference map (about 16 to 24 bytes an entry) and the index and
/// hash of each dictionary (about 17 bytes an entry). Both are smaller than one `Object` an
/// object, and the three slots of a growing vector hold that much room: its capacity is at most
/// twice its length, and only one vector moves at a time.
pub const STAMP_MEMORY: usize =
    3 * MAX_WATERMARK_BYTES + 6 * MAX_WATERMARK_BYTES * size_of::<Object>();

/// A refusal before reading stdin can break the request pipe. Use a distinct exit status
/// so the parent can still distinguish a shortage from a malformed document.
const NO_MEMORY: i32 = 75;

/// The outcome byte of a reply that carries the stamped copy.
const STAMPED: u8 = 0;

/// Stamps `pdf` with `line` in a child process of this program.
pub async fn stamp_in_child(line: &str, pdf: &[u8]) -> Result<Vec<u8>, Unstampable> {
    run(STAMP_COMMAND, line, pdf).await
}

pub(crate) async fn run(
    command: &'static str,
    line: &str,
    pdf: &[u8],
) -> Result<Vec<u8>, Unstampable> {
    let program = std::env::current_exe().map_err(|_| {
        tracing::error!("The PDF program could not be found");
        Unstampable::Stopped
    })?;
    // Rust unit tests run as a harness in deps. Cargo builds the real CLI
    // beside that directory for the API integration tests.
    #[cfg(feature = "test-support")]
    let program = match program.parent() {
        Some(dir) if dir.ends_with("deps") => dir.with_file_name("open-compliance-api"),
        _ => program,
    };
    stamp_in(command_of(&program, command), line, pdf, STAMP_TIME).await
}

/// Stamps `pdf` with `line` through `program`'s stamp command, as the server does, for tests that
/// can name the API's program.
#[cfg(any(test, feature = "test-support"))]
pub async fn stamp_with_program(
    program: &Path,
    line: &str,
    pdf: &[u8],
) -> Result<Vec<u8>, Unstampable> {
    stamp_in(command_of(program, STAMP_COMMAND), line, pdf, STAMP_TIME).await
}

fn command_of(program: &Path, operation: &str) -> Command {
    let mut command = Command::new(program);
    command.arg(operation);
    command
}

/// Runs `command` as a stamp of `pdf` with `line`, and stops it once it has run for `time`. The
/// child gets no environment, so none of the server's settings or secrets.
async fn stamp_in(
    mut command: Command,
    line: &str,
    pdf: &[u8],
    time: Duration,
) -> Result<Vec<u8>, Unstampable> {
    let request = request(line, pdf).ok_or(Unstampable::Unreadable)?;
    let mut child = command
        .kill_on_drop(true)
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| {
            tracing::error!("The PDF process could not be started");
            Unstampable::Stopped
        })?;
    let (Some(mut input), Some(output)) = (child.stdin.take(), child.stdout.take()) else {
        let _ = child.kill().await;
        return Err(Unstampable::Unreadable);
    };
    let exchange = async {
        let sent = input.write_all(&request).await;
        drop(input);
        let mut reply = Vec::new();
        let read = output.take(REPLY_LIMIT).read_to_end(&mut reply).await;
        if reply.len() as u64 >= REPLY_LIMIT {
            let _ = child.start_kill();
        }
        let status = child.wait().await.map_err(|_| Unstampable::Unreadable)?;
        if status.code() == Some(NO_MEMORY) {
            tracing::warn!("Insufficient or unknown memory budget for a PDF operation");
            return Err(Unstampable::InsufficientMemory);
        }
        if status.code().is_none() {
            return Err(Unstampable::Stopped);
        }
        if !status.success() || sent.is_err() || read.is_err() {
            return Err(Unstampable::Unreadable);
        }
        read_reply(reply)
    };
    match tokio::time::timeout(time, exchange).await {
        Ok(result) => result,
        Err(_) => {
            let _ = child.kill().await;
            Err(Unstampable::Stopped)
        }
    }
}

/// The longest reply read: the outcome, a copy at the limit, and one byte more, which refuses it.
const REPLY_LIMIT: u64 = MAX_WATERMARK_BYTES as u64 + 2;

/// A request: the line's length in four big-endian bytes, the line, then the PDF.
fn request(line: &str, pdf: &[u8]) -> Option<Vec<u8>> {
    let length = u32::try_from(line.len()).ok()?;
    let mut request = Vec::with_capacity(4 + line.len() + pdf.len());
    request.extend(length.to_be_bytes());
    request.extend(line.as_bytes());
    request.extend(pdf);
    Some(request)
}

/// The line and the PDF of a request, the PDF read to one byte past the limit, which refuses it.
fn read_request(mut input: impl Read) -> Result<(String, Vec<u8>), Unstampable> {
    let mut length = [0; 4];
    input
        .read_exact(&mut length)
        .map_err(|_| Unstampable::Unreadable)?;
    let length = usize::try_from(u32::from_be_bytes(length))
        .ok()
        .filter(|&length| length <= MAX_WATERMARK_BYTES)
        .ok_or(Unstampable::Unreadable)?;
    let mut line = vec![0; length];
    input
        .read_exact(&mut line)
        .map_err(|_| Unstampable::Unreadable)?;
    let line = String::from_utf8(line).map_err(|_| Unstampable::Unreadable)?;
    let mut pdf = Vec::with_capacity(MAX_WATERMARK_BYTES + 1);
    input
        .take(MAX_WATERMARK_BYTES as u64 + 1)
        .read_to_end(&mut pdf)
        .map_err(|_| Unstampable::Unreadable)?;
    Ok((line, pdf))
}

/// The outcome byte of a reply that refuses the file for `reason`.
fn refusal(reason: Unstampable) -> u8 {
    match reason {
        Unstampable::TooLarge => 1,
        Unstampable::Encrypted => 2,
        Unstampable::Unreadable | Unstampable::Stopped => 3,
        Unstampable::InsufficientMemory => 4,
    }
}

/// The stamped copy a reply carries, or why there is none.
fn read_reply(mut reply: Vec<u8>) -> Result<Vec<u8>, Unstampable> {
    match (reply.first().copied(), reply.len()) {
        (Some(STAMPED), length) if length <= MAX_WATERMARK_BYTES + 1 => {
            reply.remove(0);
            Ok(reply)
        }
        (Some(1), 1) => Err(Unstampable::TooLarge),
        (Some(2), 1) => Err(Unstampable::Encrypted),
        (Some(4), 1) => Err(Unstampable::InsufficientMemory),
        _ => Err(Unstampable::Unreadable),
    }
}

/// For the child command only. This lowers the calling process's resource limits
/// before reading one request from stdin. Writes the reply to stdout and returns
/// the child's exit code.
pub fn run_command(handler: fn(&[u8], &str) -> Result<Vec<u8>, Unstampable>) -> i32 {
    if let Err(error) = limit_this_process() {
        return match error.kind() {
            io::ErrorKind::OutOfMemory => NO_MEMORY,
            _ => 1,
        };
    }
    let outcome = read_request(io::stdin().lock()).and_then(|(line, pdf)| handler(&pdf, &line));
    let mut output = io::stdout().lock();
    let written = match &outcome {
        Ok(stamped) => output
            .write_all(&[STAMPED])
            .and_then(|()| output.write_all(stamped)),
        Err(reason) => output.write_all(&[refusal(*reason)]),
    };
    match written.and_then(|()| output.flush()) {
        Ok(()) => 0,
        Err(_) => 1,
    }
}

/// Sets this process's limits: no core file, which would write the document to disk;
/// `STAMP_TIME` on the processor; and on Linux, which the server ships on, as much more address
/// space than the process holds now as one stamp needs or the memory budget leaves, whichever is
/// less, and first pick of the kernel's out-of-memory killer, before the server. A limit that
/// cannot be set refuses the stamp.
fn limit_this_process() -> io::Result<()> {
    lower(Resource::Core, 0)?;
    lower(Resource::Cpu, STAMP_TIME.as_secs())?;
    #[cfg(target_os = "linux")]
    {
        let held = address_space()?;
        let budget = stamp_budget(memory_budget(), held, getrlimit(Resource::As).maximum)?;
        let limit = address_space_limit(held, budget)
            .ok_or_else(|| io::Error::other("address space limit out of range"))?;
        lower(Resource::As, limit)?;
        // The highest score the kernel takes (OOM_SCORE_ADJ_MAX). Raising one's own score needs
        // no privilege; a kernel without it still has the limit above.
        let _ = std::fs::write("/proc/self/oom_score_adj", "1000");
    }
    Ok(())
}

/// The input, parser copy and output must fit before the child allocates its buffers.
#[cfg(any(target_os = "linux", test))]
fn stamp_budget(available: io::Result<u64>, held: u64, hard: Option<u64>) -> io::Result<u64> {
    let room = hard.map_or(u64::MAX, |limit| limit.saturating_sub(held));
    let budget = available.unwrap_or(0).min(room);
    if budget < 3 * MAX_WATERMARK_BYTES as u64 {
        return Err(io::ErrorKind::OutOfMemory.into());
    }
    Ok(budget)
}

/// Sets `resource` to `limit`, soft and hard, or to the hard limit this process inherited where
/// that is lower: a process without privilege may lower its hard limit but never raise it, so the
/// operator's own limit (`ulimit`, systemd's `LimitAS=` or `LimitCPU=`) still holds.
fn lower(resource: Resource, limit: u64) -> io::Result<()> {
    let limit = within(getrlimit(resource).maximum, limit);
    setrlimit(
        resource,
        Rlimit {
            current: Some(limit),
            maximum: Some(limit),
        },
    )?;
    Ok(())
}

/// `limit`, or the inherited hard limit where that is lower; `None` is no limit.
fn within(inherited: Option<u64>, limit: u64) -> u64 {
    inherited.map_or(limit, |hard| hard.min(limit))
}

/// The address space a stamp may reach: what its process holds, `held`, and one stamp's memory,
/// or the memory budget where that is less, so that the kernel refuses the stamp's allocation
/// before the server has to swap.
#[cfg(any(target_os = "linux", test))]
fn address_space_limit(held: u64, budget: u64) -> Option<u64> {
    let memory = u64::try_from(STAMP_MEMORY).ok()?;
    held.checked_add(memory.min(budget))
}

/// How many stamps run at once: as many as the memory budget holds at `per_stamp` each, and one
/// at least, so that a PDF can still be stamped where the budget holds less than one stamp (that
/// stamp's own limit then drops to the budget), and one for each of the `processors` at most.
#[cfg(any(target_os = "linux", test))]
pub fn slots(processors: usize, budget: u64, per_stamp: u64) -> usize {
    let fit = budget.checked_div(per_stamp).unwrap_or(u64::MAX);
    usize::try_from(fit)
        .unwrap_or(usize::MAX)
        .clamp(1, processors.max(1))
}

/// The memory, in bytes, that new work may take now without swapping: what the kernel estimates
/// it can give (`MemAvailable` in `/proc/meminfo`), and no more than the limit of this process's
/// cgroup and each visible ancestor leave, on both cgroup v1 and v2.
/// Swap is not counted, so that stamps do not push the server into it.
#[cfg(target_os = "linux")]
pub fn memory_budget() -> io::Result<u64> {
    let available = std::fs::read_to_string("/proc/meminfo")
        .ok()
        .and_then(|meminfo| kilobytes(&meminfo, "MemAvailable:"))
        .ok_or_else(|| io::Error::other("MemAvailable missing from /proc/meminfo"))?;
    Ok(budget(available, cgroup_room()))
}

/// The memory budget from the machine's `available` memory and what the cgroup's limit leaves.
#[cfg(any(target_os = "linux", test))]
fn budget(available: u64, cgroup_room: Option<u64>) -> u64 {
    cgroup_room.map_or(available, |room| room.min(available))
}

/// On a hybrid host only one hierarchy owns the memory controller.
#[cfg(any(target_os = "linux", test))]
fn membership(cgroups: &str) -> Option<(bool, &Path)> {
    let mut unified = None;
    for line in cgroups.lines() {
        let Some((id, rest)) = line.split_once(':') else {
            continue;
        };
        let Some((controllers, path)) = rest.split_once(':') else {
            continue;
        };
        let Ok(relative) = Path::new(path).strip_prefix("/") else {
            continue;
        };
        if relative
            .components()
            .any(|c| c == std::path::Component::ParentDir)
        {
            continue;
        }
        if controllers.split(',').any(|name| name == "memory") {
            return Some((true, relative));
        }
        if id == "0" && controllers.is_empty() {
            unified = Some((false, relative));
        }
    }
    unified
}

#[cfg(target_os = "linux")]
fn cgroup_room() -> Option<u64> {
    let groups = std::fs::read_to_string("/proc/self/cgroup").ok()?;
    hierarchy_room(&groups, Path::new("/sys/fs/cgroup"))
}

/// A parent can have less room than the leaf because siblings share its limit.
#[cfg(any(target_os = "linux", test))]
fn hierarchy_room(groups: &str, root: &Path) -> Option<u64> {
    let (legacy, path) = membership(groups)?;
    let (base, limit, usage) = if legacy {
        (
            root.join("memory"),
            "memory.limit_in_bytes",
            "memory.usage_in_bytes",
        )
    } else {
        (root.to_owned(), "memory.max", "memory.current")
    };
    path.ancestors()
        .filter_map(|group| {
            let directory = base.join(group);
            let read = |name: &str| std::fs::read_to_string(directory.join(name)).ok();
            let max = read(limit)?;
            if max.trim() == "max" {
                return None;
            }
            let stat = read("memory.stat").unwrap_or_default();
            room(&max, &read(usage)?, &stat)
        })
        .min()
}

/// What a cgroup's limit, `max`, leaves once its use, `current`, is taken, or `None` where `max`
/// reads `max`, no limit. The file cache the kernel reclaims first (`inactive_file` in `stat`)
/// counts as free, as `MemAvailable` counts it for the whole machine: a server that has read many
/// files would otherwise seem to have no room left.
#[cfg(any(target_os = "linux", test))]
fn room(max: &str, current: &str, stat: &str) -> Option<u64> {
    let max: u64 = max.trim().parse().ok()?;
    let current: u64 = current.trim().parse().ok()?;
    let field = |key: &str| stat.lines().find_map(|line| line.strip_prefix(key));
    let reclaimable = field("total_inactive_file ")
        .or_else(|| field("inactive_file "))
        .and_then(|bytes| bytes.trim().parse::<u64>().ok())
        .unwrap_or(0);
    Some(max.saturating_sub(current.saturating_sub(reclaimable)))
}

/// The value of a `key:   1234 kB` line of `/proc/self/status` or `/proc/meminfo`, in bytes.
#[cfg(any(target_os = "linux", test))]
fn kilobytes(text: &str, key: &str) -> Option<u64> {
    text.lines()
        .find_map(|line| line.strip_prefix(key))
        .and_then(|size| size.trim().strip_suffix("kB"))
        .and_then(|kilobytes| kilobytes.trim().parse::<u64>().ok())
        .and_then(|kilobytes| kilobytes.checked_mul(1024))
}

/// The address space this process holds, in bytes (`VmSize` in `/proc/self/status`).
#[cfg(target_os = "linux")]
fn address_space() -> io::Result<u64> {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|status| kilobytes(&status, "VmSize:"))
        .ok_or_else(|| io::Error::other("VmSize missing from /proc/self/status"))
}

#[cfg(test)]
mod tests;
