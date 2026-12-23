//! A consent or install form that is pressed again while its first completion is still at work.
//! The page has no script and the completion reads the provider before it answers, so the repeat
//! must not read as a used or expired state, and the first must not stop when the browser leaves
//! it for the repeat.

use std::{
    collections::HashMap,
    future::Future,
    sync::{LazyLock, Mutex},
    time::Duration,
};

use tokio::sync::watch;

/// How long a repeat of a completion waits for the first, and how long a stored completion keeps
/// answering repeats.
const REPEAT_WAIT: Duration = Duration::from_secs(60);

/// The session and one-time state a completion belongs to, so only the browser that started it
/// can meet it again.
pub type Key = (Vec<u8>, Vec<u8>);

type Completions = Mutex<HashMap<Key, watch::Receiver<Option<bool>>>>;
static COMPLETIONS: LazyLock<Completions> = LazyLock::new(Default::default);

fn forget(key: &Key) {
    COMPLETIONS
        .lock()
        .unwrap_or_else(|held| held.into_inner())
        .remove(key);
}

/// What a completion is, once it has been claimed.
pub enum Claim {
    /// The first press: do the work, then tell how it ended.
    First(Outcome),
    /// A repeat, after the first ended or gave up waiting: whether the first stored its result.
    Repeat(bool),
}

/// Claims the completion of `key`, waiting for an earlier one of the same key. Without a key
/// every call is a first one.
pub async fn claim(key: Option<Key>) -> Claim {
    let (finished, outcome) = watch::channel(None);
    let earlier = key.as_ref().and_then(|key| {
        let mut completions = COMPLETIONS.lock().unwrap_or_else(|held| held.into_inner());
        let earlier = completions.get(key).cloned();
        if earlier.is_none() {
            completions.insert(key.clone(), outcome);
        }
        earlier
    });
    match earlier {
        Some(mut earlier) => {
            let stored = tokio::time::timeout(
                REPEAT_WAIT,
                earlier.wait_for(|outcome: &Option<bool>| outcome.is_some()),
            )
            .await
            .ok()
            .and_then(Result::ok)
            .is_some_and(|outcome| *outcome == Some(true));
            Claim::Repeat(stored)
        }
        None => Claim::First(Outcome {
            key,
            finished,
            told: false,
        }),
    }
}

/// Tells waiting repeats how a completion ended. One that ends without telling (it was dropped
/// or it panicked) counts as not stored, so no entry outlives its completion.
pub struct Outcome {
    key: Option<Key>,
    finished: watch::Sender<Option<bool>>,
    told: bool,
}

impl Outcome {
    /// A stored completion answers repeats a little longer; a failed one is forgotten at once,
    /// so a later repeat is refused as a used state.
    pub fn tell(mut self, stored: bool) {
        self.told = true;
        self.finished.send_replace(Some(stored));
        match self.key.take() {
            Some(key) if stored => {
                tokio::spawn(async move {
                    tokio::time::sleep(REPEAT_WAIT).await;
                    forget(&key);
                });
            }
            Some(key) => forget(&key),
            None => {}
        }
    }
}

impl Drop for Outcome {
    fn drop(&mut self) {
        if !self.told {
            self.finished.send_replace(Some(false));
            if let Some(key) = &self.key {
                forget(key);
            }
        }
    }
}

/// Runs `completion` in its own task, so it finishes also when the browser drops this request
/// for its repeat. The task keeps the route's admission, which `access::guard` reads. Without an
/// admission it runs in place. `None` when the task died.
pub async fn outlive_request<F>(completion: F) -> Option<F::Output>
where
    F: Future + Send + 'static,
    F::Output: Send,
{
    match open_compliance_core::route_guard::ADMISSION.try_with(|admission| *admission) {
        Ok(admission) => {
            tokio::spawn(open_compliance_core::route_guard::ADMISSION.scope(admission, completion))
                .await
                .ok()
        }
        Err(_) => Some(completion.await),
    }
}
