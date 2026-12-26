/** What a `[Placeholder]` stands for: the text before its " - " hint, so the spellings of one blank share it. */
export function placeholderLabel(token: string): string {
  const inner = token.replace(/^\[/, "").replace(/\]$/, "").trim();
  const hint = inner.indexOf(" - ");
  return (hint >= 0 ? inner.slice(0, hint) : inner).trim();
}

/** How many blanks `tokens` leave to fill in. One blank counts once, however often and in however many spellings it stands in the text. */
export function countPlaceholders(tokens: readonly string[]): number {
  return new Set(tokens.map(placeholderLabel)).size;
}
