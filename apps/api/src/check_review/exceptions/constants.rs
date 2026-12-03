//! Limits of a check exception.

/// Longest an exception may run, in calendar months from its proposal. Source: PCI DSS v4.0.1,
/// requirement 12.3.1, "Review of each targeted risk analysis at least once every 12 months to
/// determine whether the results are still valid". A renewal is held to the same limit from its
/// own proposal.
pub(crate) const EXCEPTION_MAX_MONTHS: i32 = 12;
