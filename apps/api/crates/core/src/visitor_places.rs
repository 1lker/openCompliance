//! Places for work that visitors without an account start: a number for the whole server, of which
//! one address takes only some.

use std::{
    collections::BTreeMap,
    net::IpAddr,
    sync::{Mutex, MutexGuard, PoisonError},
};

use crate::signin_throttle::counted_source;

/// The places taken, by address; `None` for visitors whose address the server can't tell.
type Taken = BTreeMap<Option<IpAddr>, usize>;

/// How the places are shared out.
pub struct Shares {
    /// The places of all visitors together.
    pub all: usize,
    /// The places one address may take.
    pub per_address: usize,
    /// The places one address may take once half of all are taken, so that a few busy addresses
    /// leave room for everyone else.
    pub per_address_when_busy: usize,
    /// The places of all visitors whose address the server can't tell, together.
    pub without_address: usize,
}

pub struct Places {
    shares: Shares,
    taken: Mutex<Taken>,
}

/// A place, given back when dropped, also when the visitor leaves early.
pub struct Place {
    of: &'static Places,
    source: Option<IpAddr>,
}

impl Places {
    pub const fn new(shares: Shares) -> Self {
        Self {
            shares,
            taken: Mutex::new(BTreeMap::new()),
        }
    }

    fn taken(&self) -> MutexGuard<'_, Taken> {
        self.taken.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A place for a visitor from `source`, or `None` when they or all visitors have theirs.
    pub fn take(&'static self, source: Option<IpAddr>) -> Option<Place> {
        let source = source.map(counted_source);
        let mut taken = self.taken();
        let all = taken.values().sum::<usize>();
        let most = match source {
            None => self.shares.without_address,
            Some(_) if all >= self.shares.all / 2 => self.shares.per_address_when_busy,
            Some(_) => self.shares.per_address,
        };
        if all >= self.shares.all || taken.get(&source).is_some_and(|own| *own >= most) {
            return None;
        }
        *taken.entry(source).or_default() += 1;
        Some(Place { of: self, source })
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let mut taken = self.of.taken();
        if let Some(own) = taken.get_mut(&self.source) {
            *own -= 1;
            if *own == 0 {
                taken.remove(&self.source);
            }
        }
    }
}
