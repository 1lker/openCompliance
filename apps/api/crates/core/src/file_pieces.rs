//! Answers that send a file in small pieces, each read when the connection has room for it, so
//! that an open download holds a few pieces and not the file.

use std::{
    fs::File,
    future::Future,
    io::{self, Read},
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};

use axum::body::{Body, Bytes, HttpBody};
use http_body::{Frame, SizeHint};
use tokio::{task::JoinHandle, time::Instant};

/// One piece. The server queues up to 16 of them for a connection that takes them slowly.
const PIECE_BYTES: usize = 8 * 1024;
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

    /// The body that sends the file, then `after`. `held` is let go when the last piece was taken
    /// or the reader is gone.
    pub fn body(self, after: impl Into<Bytes>, held: impl Send + Unpin + 'static) -> Body {
        Body::new(Pieces {
            next: Next::Read(self.file),
            left: self.size,
            after: after.into(),
            ends: Instant::now() + SEND_LIMIT,
            _held: held,
        })
    }
}

impl From<FilePieces> for Body {
    fn from(file: FilePieces) -> Self {
        file.body(Bytes::new(), ())
    }
}

/// `bytes` as a body that keeps `held` as long as it is being sent.
pub fn held_body(bytes: impl Into<Bytes>, held: impl Send + Unpin + 'static) -> Body {
    Body::new(Pieces {
        next: Next::Nothing,
        left: 0,
        after: bytes.into(),
        ends: Instant::now() + SEND_LIMIT,
        _held: held,
    })
}

enum Next {
    Read(File),
    Reading(JoinHandle<io::Result<(File, Bytes)>>),
    Nothing,
}

struct Pieces<H> {
    next: Next,
    /// What the file still has to send.
    left: u64,
    after: Bytes,
    ends: Instant,
    _held: H,
}

fn read_piece(mut file: File, length: usize) -> io::Result<(File, Bytes)> {
    let mut piece = vec![0; length];
    file.read_exact(&mut piece)?;
    Ok((file, piece.into()))
}

impl<H: Send + Unpin + 'static> HttpBody for Pieces<H> {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        let this = self.get_mut();
        if Instant::now() >= this.ends && !this.is_end_stream() {
            return Poll::Ready(Some(Err(io::ErrorKind::TimedOut.into())));
        }
        while this.left > 0 {
            match std::mem::replace(&mut this.next, Next::Nothing) {
                Next::Read(file) => {
                    let length = this.left.min(PIECE_BYTES as u64) as usize;
                    this.next = Next::Reading(tokio::task::spawn_blocking(move || {
                        read_piece(file, length)
                    }));
                }
                Next::Reading(mut reading) => {
                    let Poll::Ready(read) = Pin::new(&mut reading).poll(context) else {
                        this.next = Next::Reading(reading);
                        return Poll::Pending;
                    };
                    let (file, piece) = match read.map_err(io::Error::other).flatten() {
                        Ok(read) => read,
                        Err(error) => return Poll::Ready(Some(Err(error))),
                    };
                    this.next = Next::Read(file);
                    this.left -= piece.len() as u64;
                    return Poll::Ready(Some(Ok(Frame::data(piece))));
                }
                // A piece could not be read, which ended the answer.
                Next::Nothing => {
                    return Poll::Ready(Some(Err(io::ErrorKind::UnexpectedEof.into())));
                }
            }
        }
        if this.after.is_empty() {
            return Poll::Ready(None);
        }
        let piece = this.after.split_to(this.after.len().min(PIECE_BYTES));
        Poll::Ready(Some(Ok(Frame::data(piece))))
    }

    fn is_end_stream(&self) -> bool {
        self.left == 0 && self.after.is_empty()
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(self.left + self.after.len() as u64)
    }
}
