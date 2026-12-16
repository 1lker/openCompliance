//! The recorded random draw, `sha256-rank-v1`, so anyone holding the population file can repeat
//! it: every row is ranked by the lowercase hex SHA-256 of `<seed>:<population digest>:<ordinal>`
//! (ordinal in decimal, 1-based), ascending, ties broken by ordinal; the draw takes the first
//! `size` rows that no earlier draw sampled.

use std::collections::BTreeSet;

use sha2::{Digest, Sha256};

pub(super) const ALGORITHM: &str = "sha256-rank-v1";

/// The rank of one row under `seed` and `digest`.
fn rank(seed: &str, digest: &str, ordinal: i32) -> String {
    let hash = Sha256::digest(format!("{seed}:{digest}:{ordinal}").as_bytes());
    hash.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The ordinals a random draw of `size` takes from a population of `row_count` rows, ascending.
/// `None` when fewer than `size` rows are left to sample.
pub(super) fn random(
    seed: &str,
    digest: &str,
    row_count: i32,
    size: usize,
    already: &BTreeSet<i32>,
) -> Option<Vec<i32>> {
    let mut ranked: Vec<(String, i32)> = (1..=row_count)
        .filter(|ordinal| !already.contains(ordinal))
        .map(|ordinal| (rank(seed, digest, ordinal), ordinal))
        .collect();
    if ranked.len() < size {
        return None;
    }
    ranked.sort_unstable();
    let mut taken: Vec<i32> = ranked
        .into_iter()
        .take(size)
        .map(|(_, ordinal)| ordinal)
        .collect();
    taken.sort_unstable();
    Some(taken)
}

/// A seed an auditor may type: 1 to 128 letters, digits, `_`, `.`, `:` or `-`.
pub(super) fn valid_seed(seed: &str) -> bool {
    (1..=128).contains(&seed.len())
        && seed
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b':' | b'-'))
}

#[cfg(test)]
mod tests {}
