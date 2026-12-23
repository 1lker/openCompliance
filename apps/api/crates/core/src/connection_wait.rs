//! How long one request waits for database connections, over all the ones it takes. A read takes
//! two, for the guard and for its handler, and the web app gives up on a read after 10 seconds
//! (`REQUEST_TIMEOUT_MS`), so the waits share one budget.

use std::{
    cell::Cell,
    future::Future,
    pin::Pin,
    time::{Duration, Instant},
};

use sqlx::{PgPool, Postgres, Transaction, pool::PoolConnection};

/// The longest one request, or one piece of scheduled work, waits for database connections.
pub const CONNECTION_WAIT: Duration = Duration::from_secs(8);

/// What a request that has used its budget may still wait, so a free connection always serves it.
const LAST_WAIT: Duration = Duration::from_secs(1);

tokio::task_local! {
    static WAITED: Cell<Duration>;
}

/// Serves one request with a waiting budget of its own.
pub(crate) async fn budgeted<T>(request: impl Future<Output = T>) -> T {
    WAITED.scope(Cell::new(Duration::ZERO), request).await
}

/// Gives the request its full wait again. For a handler that has just spent long on something else,
/// such as receiving a file: its caller waits for that work, not for the limit of a plain read.
pub fn restart() {
    let _ = WAITED.try_with(|waited| waited.set(Duration::ZERO));
}

/// [`PgPool::acquire`] within what is left of the request's budget.
pub(crate) async fn acquire(pool: &PgPool) -> Result<PoolConnection<Postgres>, sqlx::Error> {
    within_budget(Box::pin(pool.acquire())).await
}

/// [`PgPool::begin`] within what is left of the request's budget.
pub async fn begin(pool: &PgPool) -> Result<Transaction<'static, Postgres>, sqlx::Error> {
    within_budget(Box::pin(pool.begin())).await
}

/// Outside a request there is no budget, and the pool's own limit applies. The connection's future
/// is boxed because every handler holds this one: inline, it made a handler overflow its stack.
async fn within_budget<T>(
    connection: Pin<Box<impl Future<Output = Result<T, sqlx::Error>>>>,
) -> Result<T, sqlx::Error> {
    let Ok(waited) = WAITED.try_with(Cell::get) else {
        return connection.await;
    };
    let started = Instant::now();
    let left = CONNECTION_WAIT.saturating_sub(waited).max(LAST_WAIT);
    let answer = tokio::time::timeout(left, connection)
        .await
        .unwrap_or(Err(sqlx::Error::PoolTimedOut));
    WAITED.with(|total| total.set(waited + started.elapsed()));
    answer
}
