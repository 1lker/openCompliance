//! Answers that send a file in small pieces, each read when the connection has room for it, so
//! that an open download holds a few pieces and not the file.

use std::{
    fs::File,
    future::Future,
    io::{self, Read},
    pin::Pin,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    task::{Context, Poll},
    time::Duration,
};

use axum::body::{Body, Bytes, HttpBody};
use http_body::{Frame, SizeHint};
use tokio::{
    task::{AbortHandle, JoinHandle},
    time::{Instant, sleep_until},
};

/// One piece. The server queues up to 16 of them for a connection that takes them slowly.
const PIECE_BYTES: usize = 8 * 1024;
/// How long a reader may take no piece.
const PIECE_LIMIT: Duration = Duration::from_secs(3 * 60);
/// The longest one file may take to send. The largest stored file fits at the speed of an old modem.
const SEND_LIMIT: Duration = Duration::from_secs(60 * 60);

/// An open file, checked by whoever opened it, from its current position on.
#[derive(Debug)]
pub struct FilePieces {
    file: File,
    size: u64,
}

impl FilePieces {
    pub(crate) fn new(file: File, size: u64) -> Self {
        Self { file, size }
    }

    /// The body that sends the file, then `after`. `held` is let go when the last piece was taken,
    /// the reader is gone, or takes too long.
    pub fn body(self, after: impl Into<Bytes>, held: impl Send + 'static) -> Body {
        Body::new(Pieces::new(
            Next::Read(self.file),
            self.size,
            after.into(),
            held,
        ))
    }
}

impl From<FilePieces> for Body {
    fn from(file: FilePieces) -> Self {
        file.body(Bytes::new(), ())
    }
}

/// `bytes` as a body that keeps `held` as long as it is being sent, like [`FilePieces::body`].
pub fn held_body(bytes: impl Into<Bytes>, held: impl Send + 'static) -> Body {
    Body::new(Pieces::new(Next::Nothing, 0, bytes.into(), held))
}

enum Next {
    Read(File),
    Reading(JoinHandle<io::Result<(File, Bytes)>>),
    Nothing,
}

/// What an open answer holds.
struct Open<H> {
    next: Next,
    after: Bytes,
    /// When the reader last took a piece.
    taken: Instant,
    _held: H,
}

type Shared<H> = Arc<Mutex<Option<Open<H>>>>;

fn lock<H>(open: &Shared<H>) -> MutexGuard<'_, Option<Open<H>>> {
    open.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Lets go of what the answer holds once its reader is too slow. The server asks a body for its
/// next piece only when the reader has room, so the body itself can't notice.
async fn end_when_late<H>(open: Shared<H>) {
    let ends = Instant::now() + SEND_LIMIT;
    loop {
        let late = {
            let mut held = lock(&open);
            let Some(answer) = held.as_ref() else {
                return;
            };
            let late = ends.min(answer.taken + PIECE_LIMIT);
            if Instant::now() >= late {
                *held = None;
                return;
            }
            late
        };
        sleep_until(late).await;
    }
}

struct Pieces<H> {
    open: Shared<H>,
    /// What the file still has to send.
    left: u64,
    /// What follows the file.
    after_left: u64,
    timer: AbortHandle,
}

impl<H: Send + 'static> Pieces<H> {
    fn new(next: Next, left: u64, after: Bytes, held: H) -> Self {
        let after_left = after.len() as u64;
        let open = Arc::new(Mutex::new(Some(Open {
            next,
            after,
            taken: Instant::now(),
            _held: held,
        })));
        Self {
            timer: tokio::spawn(end_when_late(Arc::clone(&open))).abort_handle(),
            open,
            left,
            after_left,
        }
    }
}

impl<H> Drop for Pieces<H> {
    fn drop(&mut self) {
        self.timer.abort();
        // The timer's own share may outlive this for a moment.
        *lock(&self.open) = None;
    }
}

fn read_piece(mut file: File, length: usize) -> io::Result<(File, Bytes)> {
    let mut piece = vec![0; length];
    file.read_exact(&mut piece)?;
    Ok((file, piece.into()))
}

impl<H: Send + 'static> HttpBody for Pieces<H> {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        let this = self.get_mut();
        if this.is_end_stream() {
            return Poll::Ready(None);
        }
        let mut held = lock(&this.open);
        let Some(open) = held.as_mut() else {
            return Poll::Ready(Some(Err(io::ErrorKind::TimedOut.into())));
        };
        let piece = if this.left > 0 {
            loop {
                match std::mem::replace(&mut open.next, Next::Nothing) {
                    Next::Read(file) => {
                        let length = this.left.min(PIECE_BYTES as u64) as usize;
                        open.next = Next::Reading(tokio::task::spawn_blocking(move || {
                            read_piece(file, length)
                        }));
                    }
                    Next::Reading(mut reading) => {
                        let Poll::Ready(read) = Pin::new(&mut reading).poll(context) else {
                            open.next = Next::Reading(reading);
                            return Poll::Pending;
                        };
                        let (file, piece) = match read.map_err(io::Error::other).flatten() {
                            Ok(read) => read,
                            Err(error) => return Poll::Ready(Some(Err(error))),
                        };
                        open.next = Next::Read(file);
                        this.left -= piece.len() as u64;
                        break piece;
                    }
                    // A piece could not be read, which ended the answer.
                    Next::Nothing => {
                        return Poll::Ready(Some(Err(io::ErrorKind::UnexpectedEof.into())));
                    }
                }
            }
        } else {
            let piece = open.after.split_to(open.after.len().min(PIECE_BYTES));
            this.after_left -= piece.len() as u64;
            piece
        };
        open.taken = Instant::now();
        Poll::Ready(Some(Ok(Frame::data(piece))))
    }

    fn is_end_stream(&self) -> bool {
        self.left == 0 && self.after_left == 0
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(self.left + self.after_left)
    }
}
