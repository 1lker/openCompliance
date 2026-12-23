/** A gap the server left in the text: `[Missing: the period's last day]`. The words are part of the stored document. */
const GAP = /\[Missing:[^\]]*\]/g;

/** Every gap in a text, exactly as written, for the marks of `MarkdownText` and the steps of `MarkdownEditor`. */
export function gapMarks(text: string): string[] {
  return [...new Set(text.match(GAP) ?? [])];
}
