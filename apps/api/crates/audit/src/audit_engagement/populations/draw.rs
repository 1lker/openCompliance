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
mod tests {
    use super::*;

    const DIGEST: &str = "sha256:0000000000000000000000000000000000000000000000000000000000000000";

    #[test]
    fn the_same_seed_on_the_same_population_draws_the_same_samples() {
        let first = random("auditor-2026", DIGEST, 200, 5, &BTreeSet::new()).unwrap();
        let again = random("auditor-2026", DIGEST, 200, 5, &BTreeSet::new()).unwrap();
        assert_eq!(first, again);
        assert_eq!(first.len(), 5);
        assert!(first.windows(2).all(|pair| pair[0] < pair[1]));
        assert!(first.iter().all(|ordinal| (1..=200).contains(ordinal)));
        let other_seed = random("auditor-2027", DIGEST, 200, 5, &BTreeSet::new()).unwrap();
        assert_ne!(first, other_seed);
    }

    #[test]
    fn the_rank_is_the_documented_hash() {
        // `printf 's:d:1' | sha256sum`
        assert_eq!(
            rank("s", "d", 1),
            "4c49009f462628b6f28095701f9e33e851819f1ffe49c07d5bf32bd1c07bfc5a"
        );
    }

    #[test]
    fn a_later_draw_never_takes_a_row_already_sampled() {
        let first = random("seed", DIGEST, 10, 4, &BTreeSet::new()).unwrap();
        let taken: BTreeSet<i32> = first.iter().copied().collect();
        let second = random("seed", DIGEST, 10, 6, &taken).unwrap();
        assert!(second.iter().all(|ordinal| !taken.contains(ordinal)));
        let mut all: Vec<i32> = first.into_iter().chain(second).collect();
        all.sort_unstable();
        assert_eq!(all, (1..=10).collect::<Vec<_>>());
        assert_eq!(random("seed", DIGEST, 10, 1, &(1..=10).collect()), None);
    }

    #[test]
    fn seeds_are_short_printable_tokens() {
        assert!(valid_seed("2026-Q1:auditor_1.a"));
        assert!(!valid_seed(""));
        assert!(!valid_seed("with space"));
        assert!(!valid_seed(&"a".repeat(129)));
    }
}
