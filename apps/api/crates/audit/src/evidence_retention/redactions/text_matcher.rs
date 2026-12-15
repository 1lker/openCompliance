use std::collections::{BTreeSet, BinaryHeap, VecDeque};

use super::types::REDACTED_PLACEHOLDER;
use crate::{AppError, ErrorCode};

/// Single-pass left-to-right case-insensitive literal replacement of every term in `terms`
/// with `"[REDACTED]"`, testing terms longest-first at each position without re-scanning
/// emitted placeholders.
pub fn replace_case_insensitive_terms(input: &str, terms: &[String]) -> (String, bool) {
    replace_case_insensitive_terms_bounded(input, terms, usize::MAX)
        .unwrap_or_else(|_| (input.to_owned(), false))
}

#[derive(Default)]
struct AcNode {
    next: Vec<(u8, usize)>,
    fail: usize,
    pattern_len: usize,
    dict_link: usize,
    outputs: Vec<usize>,
}

fn find_child(edges: &[(u8, usize)], byte: u8) -> Option<usize> {
    edges
        .binary_search_by_key(&byte, |&(b, _)| b)
        .ok()
        .map(|idx| edges[idx].1)
}

pub(super) struct LeftmostLongestMatcher {
    root_next: [usize; 256],
    nodes: Vec<AcNode>,
    max_pattern_bytes: usize,
}

impl LeftmostLongestMatcher {
    pub(super) fn build(terms: &[String]) -> Option<Self> {
        let mut patterns: BTreeSet<Vec<u8>> = BTreeSet::new();
        for term in terms {
            let lowered: String = term.chars().flat_map(char::to_lowercase).collect();
            if !lowered.is_empty() {
                patterns.insert(lowered.into_bytes());
            }
        }
        if patterns.is_empty() {
            return None;
        }

        let mut nodes = vec![AcNode::default()];
        let mut root_next = [0usize; 256];
        let mut max_pattern_bytes = 0usize;

        for pattern in &patterns {
            max_pattern_bytes = max_pattern_bytes.max(pattern.len());
            let mut state = 0usize;
            for &byte in pattern {
                let next_state = match nodes[state].next.binary_search_by_key(&byte, |&(b, _)| b) {
                    Ok(idx) => nodes[state].next[idx].1,
                    Err(insert_at) => {
                        let child = nodes.len();
                        nodes.push(AcNode::default());
                        nodes[state].next.insert(insert_at, (byte, child));
                        if state == 0 {
                            root_next[byte as usize] = child;
                        }
                        child
                    }
                };
                state = next_state;
            }
            nodes[state].pattern_len = pattern.len();
        }

        let mut queue = VecDeque::new();
        for i in 0..nodes[0].next.len() {
            let child = nodes[0].next[i].1;
            nodes[child].fail = 0;
            nodes[child].dict_link = 0;
            if nodes[child].pattern_len > 0 {
                let len = nodes[child].pattern_len;
                nodes[child].outputs.push(len);
            }
            queue.push_back(child);
        }

        while let Some(u) = queue.pop_front() {
            let edge_count = nodes[u].next.len();
            for i in 0..edge_count {
                let (byte, child) = nodes[u].next[i];
                let mut f = nodes[u].fail;
                while f != 0 && find_child(&nodes[f].next, byte).is_none() {
                    f = nodes[f].fail;
                }
                let fail = if f == 0 {
                    root_next[byte as usize]
                } else {
                    find_child(&nodes[f].next, byte).unwrap_or(0)
                };
                nodes[child].fail = fail;
                let dict_link = if nodes[fail].pattern_len > 0 {
                    fail
                } else {
                    nodes[fail].dict_link
                };
                nodes[child].dict_link = dict_link;
                if nodes[child].pattern_len > 0 {
                    let mut outs = if dict_link != 0 {
                        nodes[dict_link].outputs.clone()
                    } else {
                        Vec::new()
                    };
                    outs.push(nodes[child].pattern_len);
                    nodes[child].outputs = outs;
                }
                queue.push_back(child);
            }
        }

        Some(Self {
            root_next,
            nodes,
            max_pattern_bytes,
        })
    }

    fn step(&self, mut state: usize, byte: u8) -> usize {
        while state != 0 {
            if let Some(child) = find_child(&self.nodes[state].next, byte) {
                return child;
            }
            state = self.nodes[state].fail;
        }
        self.root_next[byte as usize]
    }

    fn match_state(&self, state: usize) -> usize {
        if self.nodes[state].pattern_len > 0 {
            state
        } else {
            self.nodes[state].dict_link
        }
    }

    fn longest_at_most(&self, match_state: usize, max_len: usize) -> Option<usize> {
        let outs = &self.nodes[match_state].outputs;
        let idx = outs.partition_point(|&len| len <= max_len);
        idx.checked_sub(1).map(|i| outs[i])
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct MatchCandidate {
    start_lower: usize,
    end_lower: usize,
    match_state: usize,
}

impl Ord for MatchCandidate {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        // Min-heap by start_lower (leftmost), then max by end_lower (longest).
        other
            .start_lower
            .cmp(&self.start_lower)
            .then_with(|| self.end_lower.cmp(&other.end_lower))
            .then_with(|| other.match_state.cmp(&self.match_state))
    }
}

impl PartialOrd for MatchCandidate {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl LeftmostLongestMatcher {
    pub(super) fn replace_bounded(
        &self,
        input: &str,
        max_bytes: usize,
    ) -> Result<(String, bool), AppError> {
        let mut out = String::with_capacity(input.len().min(max_bytes));
        let mut copied_until = 0usize;
        let mut min_lower = 0usize;
        let mut lower_pos = 0usize;
        let mut state = 0usize;
        let mut emitted_any = false;

        let window_keep = self.max_pattern_bytes.saturating_add(8);
        let initial_window = input.len().saturating_mul(3).min(window_keep).min(4096);
        let mut window: VecDeque<(usize, usize)> = VecDeque::with_capacity(initial_window);
        let mut window_base = 0usize;
        let mut heap: BinaryHeap<MatchCandidate> = BinaryHeap::new();

        let flush_ready = |heap: &mut BinaryHeap<MatchCandidate>,
                           window: &VecDeque<(usize, usize)>,
                           window_base: usize,
                           lower_pos: usize,
                           copied_until: &mut usize,
                           min_lower: &mut usize,
                           emitted_any: &mut bool,
                           out: &mut String,
                           flush_all: bool|
         -> Result<(), AppError> {
            loop {
                while let Some(&top) = heap.peek() {
                    if top.start_lower >= *min_lower {
                        break;
                    }
                    heap.pop();
                    if top.end_lower > *min_lower
                        && let Some(len) =
                            self.longest_at_most(top.match_state, top.end_lower - *min_lower)
                    {
                        heap.push(MatchCandidate {
                            start_lower: top.end_lower - len,
                            end_lower: top.end_lower,
                            match_state: top.match_state,
                        });
                    }
                }

                let Some(&top) = heap.peek() else {
                    break;
                };
                if !flush_all && top.start_lower.saturating_add(self.max_pattern_bytes) > lower_pos
                {
                    break;
                }
                heap.pop();

                let orig_start = window[top.start_lower - window_base].0;
                let orig_end = window[top.end_lower - 1 - window_base].1;
                if orig_start < *copied_until {
                    *min_lower = (*min_lower).max(top.start_lower.saturating_add(1));
                    continue;
                }

                let prefix_len = orig_start - *copied_until;
                if out
                    .len()
                    .saturating_add(prefix_len)
                    .saturating_add(REDACTED_PLACEHOLDER.len())
                    > max_bytes
                {
                    return Err(AppError::payload_too_large(ErrorCode::DocumentTooLarge));
                }
                out.push_str(&input[*copied_until..orig_start]);
                out.push_str(REDACTED_PLACEHOLDER);
                *copied_until = orig_end;
                *emitted_any = true;

                let mut next_min = top.end_lower;
                while next_min < lower_pos && window[next_min - window_base].0 < orig_end {
                    next_min += 1;
                }
                *min_lower = (*min_lower).max(next_min);
            }
            Ok(())
        };

        let mut utf8_buf = [0u8; 4];
        for (byte_start, ch) in input.char_indices() {
            let byte_end = byte_start + ch.len_utf8();
            for lower in ch.to_lowercase() {
                for &byte in lower.encode_utf8(&mut utf8_buf).as_bytes() {
                    window.push_back((byte_start, byte_end));
                    lower_pos += 1;
                    state = self.step(state, byte);

                    if byte_start < copied_until {
                        min_lower = min_lower.max(lower_pos);
                    } else {
                        let m_st = self.match_state(state);
                        if m_st != 0 {
                            let cap = lower_pos.saturating_sub(min_lower);
                            if cap > 0
                                && let Some(len) = self.longest_at_most(m_st, cap)
                            {
                                heap.push(MatchCandidate {
                                    start_lower: lower_pos - len,
                                    end_lower: lower_pos,
                                    match_state: m_st,
                                });
                            }
                        }
                    }

                    flush_ready(
                        &mut heap,
                        &window,
                        window_base,
                        lower_pos,
                        &mut copied_until,
                        &mut min_lower,
                        &mut emitted_any,
                        &mut out,
                        false,
                    )?;

                    while window.len() > window_keep {
                        window.pop_front();
                        window_base += 1;
                    }
                }
            }
        }

        flush_ready(
            &mut heap,
            &window,
            window_base,
            lower_pos,
            &mut copied_until,
            &mut min_lower,
            &mut emitted_any,
            &mut out,
            true,
        )?;

        let tail_len = input.len() - copied_until;
        if out.len().saturating_add(tail_len) > max_bytes {
            return Err(AppError::payload_too_large(ErrorCode::DocumentTooLarge));
        }
        out.push_str(&input[copied_until..]);
        let changed = emitted_any && out != input;
        Ok((out, changed))
    }
}

/// Bounded variant of [`replace_case_insensitive_terms`] that bails out immediately with
/// `413 document_too_large` whenever the redacted output would exceed `max_bytes`.
///
/// Uses a streaming windowed Aho-Corasick automaton over lowercased UTF-8 bytes so execution runs
/// in linear time with `O(max_term_bytes)` working memory (never materializing a full-file
/// character or match vector).
pub fn replace_case_insensitive_terms_bounded(
    input: &str,
    terms: &[String],
    max_bytes: usize,
) -> Result<(String, bool), AppError> {
    let Some(matcher) = LeftmostLongestMatcher::build(terms) else {
        if input.len() > max_bytes {
            return Err(AppError::payload_too_large(ErrorCode::DocumentTooLarge));
        }
        return Ok((input.to_owned(), false));
    };
    matcher.replace_bounded(input, max_bytes)
}
