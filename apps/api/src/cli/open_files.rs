//! How many files and connections the server may have open.

use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};

/// The most the server asks for. The programs it starts inherit the limit, and some of them walk
/// through every number up to it, so an unlimited one would slow them down.
const OPEN_FILES: u64 = 65_536;

/// Raises the soft limit, which container runtimes often leave at 1,024, towards the hard one. The
/// server runs with the limit it was given when that fails.
pub(super) fn allow_many() {
    let given = getrlimit(Resource::Nofile);
    let wanted = given
        .maximum
        .map_or(OPEN_FILES, |hard| hard.min(OPEN_FILES));
    // No soft limit is `None`, which needs no raising.
    if given.current.is_some_and(|soft| soft < wanted) {
        let raised = Rlimit {
            current: Some(wanted),
            maximum: given.maximum,
        };
        if let Err(error) = setrlimit(Resource::Nofile, raised) {
            tracing::warn!(%error, "Could not raise the limit of open files");
        }
    }
    match getrlimit(Resource::Nofile).current {
        Some(limit) => tracing::info!(limit, "Open files allowed"),
        None => tracing::info!("Open files are not limited"),
    }
}
