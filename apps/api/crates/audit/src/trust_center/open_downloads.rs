//! The files visitors have open at a time. An open file costs the server a connection and a little
//! memory until its reader has taken it, so each one has a place, kept until then.

use open_compliance_core::visitor_places::{Place, Places, Shares};

use super::Visitor;
use crate::{AppError, ErrorCode};

/// Documents and policies. One address has room for the parallel requests of a download manager
/// and for several people behind one company address.
static DOWNLOADS: Places = Places::new(Shares {
    all: 256,
    per_address: 32,
    per_address_when_busy: 4,
    without_address: 128,
});
/// The logo, the icon and the link preview picture. They are small, and a page asks for them
/// without its reader doing anything, so they have places of their own.
static PICTURES: Places = Places::new(Shares {
    all: 256,
    per_address: 64,
    per_address_when_busy: 8,
    without_address: 192,
});

fn take(places: &'static Places, visitor: &Visitor) -> Result<Place, AppError> {
    places
        .take(visitor.source)
        .ok_or_else(|| AppError::too_many_requests(ErrorCode::RateLimited))
}

pub(super) fn download(visitor: &Visitor) -> Result<Place, AppError> {
    take(&DOWNLOADS, visitor)
}

pub(super) fn picture(visitor: &Visitor) -> Result<Place, AppError> {
    take(&PICTURES, visitor)
}
