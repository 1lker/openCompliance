/** Identifiers longer than this many characters are middle-truncated. */
export const IDENTIFIER_MAX_LENGTH = 16;
/** Characters kept after an optional `algorithm:` prefix, and at the end: `sha256:4be1a0…c09a`. */
const HEAD_LENGTH = 6;
const TAIL_LENGTH = 4;
const ELLIPSIS = "…";
const ALGORITHM_PREFIX = /^[a-z0-9]+:/i;

/**
 * Keeps both ends of a long identifier and drops the middle:
 * `sha256:4be1a0…c09a`. A value that would not get shorter stays whole.
 */
export function truncateMiddle(value: string): string {
  if (value.length <= IDENTIFIER_MAX_LENGTH) return value;
  const prefix = ALGORITHM_PREFIX.exec(value)?.[0] ?? "";
  const head = value.slice(0, prefix.length + HEAD_LENGTH);
  const tail = value.slice(-TAIL_LENGTH);
  const truncated = `${head}${ELLIPSIS}${tail}`;
  return truncated.length < value.length ? truncated : value;
}

/** A SHA-256 digest written inside a sentence. */
const DIGEST_IN_TEXT = /sha256:[0-9a-f]{64}/gi;

/** Shortens every digest inside a longer text, for a panel whose full record keeps the whole value. */
export function shortenDigests(text: string): string {
  return text.replace(DIGEST_IN_TEXT, truncateMiddle);
}

/** Keep only the identifier ending, hiding at least the first character even on short IDs. */
export function identifierEnding(value: string): string {
  return ELLIPSIS + value.slice(1).slice(-TAIL_LENGTH);
}
