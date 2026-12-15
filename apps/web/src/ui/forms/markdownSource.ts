/**
 * Reading long written text (a policy body) as Markdown. The text stays exactly as the person typed it; these helpers
 * only decide how it is shown and where its sections start.
 *
 * Two kinds of line start a section:
 * - a Markdown heading (`# Purpose`, `## Scope`);
 * - a numbered section title on a line of its own, with an empty line before and after it (`1. Purpose`,
 *   `4.2 Access reviews`), the way the shipped starter templates and most pasted policies are written.
 *
 * A single line break is kept as a line break, as in a plain-text field, so text written before Markdown was shown
 * reads exactly as it did.
 */

export type MarkdownSection = {
  /** 1-based line of the section's title in the source text. */
  line: number;
  /** 1 for a top-level section; one more for each level below. */
  level: 1 | 2 | 3 | 4 | 5 | 6;
  /** The title as written, without the Markdown `#` marks. */
  label: string;
};

const FENCE = /^ {0,3}(`{3,}|~{3,})/;
const ATX_HEADING = /^ {0,3}(#{1,6})[ \t]+(.+?)(?:[ \t]+#+)?[ \t]*$/;
/** `1. Purpose`, `2.3 Access reviews`: a number, then a short title that is not a sentence. */
const NUMBERED_TITLE = /^(\d{1,2}(?:\.\d{1,2}){0,4})\.?[ \t]+(\S.*)$/;
const NUMBERED_TITLE_MAX = 80;

function blank(line: string | undefined): boolean {
  return line === undefined || line.trim() === "";
}

function clampLevel(level: number): MarkdownSection["level"] {
  return Math.min(6, Math.max(1, level)) as MarkdownSection["level"];
}

/** Lines that sit inside a fenced code block, which never start a section and are shown as written. */
function fencedLines(lines: readonly string[]): boolean[] {
  const inside: boolean[] = [];
  let open: string | undefined;
  for (const line of lines) {
    const fence = FENCE.exec(line)?.[1];
    if (open) {
      inside.push(true);
      if (fence && fence[0] === open[0] && fence.length >= open.length) open = undefined;
    } else if (fence) {
      inside.push(true);
      open = fence;
    } else {
      inside.push(false);
    }
  }
  return inside;
}

function numberedTitle(lines: readonly string[], index: number): { level: number; label: string } | undefined {
  const line = lines[index]!.trim();
  if (!blank(lines[index - 1]) || !blank(lines[index + 1])) return undefined;
  if (line.length > NUMBERED_TITLE_MAX || /[.;:,]$/.test(line)) return undefined;
  const match = NUMBERED_TITLE.exec(line);
  if (!match) return undefined;
  return { level: match[1]!.split(".").length, label: line };
}

/** Every section title in `text`, in order. */
export function markdownSections(text: string): MarkdownSection[] {
  const lines = text.split("\n");
  const fenced = fencedLines(lines);
  const sections: MarkdownSection[] = [];
  lines.forEach((line, index) => {
    if (fenced[index]) return;
    const heading = ATX_HEADING.exec(line);
    if (heading) {
      sections.push({ line: index + 1, level: clampLevel(heading[1]!.length), label: heading[2]!.trim() });
      return;
    }
    const numbered = numberedTitle(lines, index);
    if (numbered) sections.push({ line: index + 1, level: clampLevel(numbered.level), label: numbered.label });
  });
  return sections;
}

/**
 * The Markdown to render for `text`: numbered section titles become headings and single line breaks stay line breaks.
 * Every source line keeps its line number, so a rendered block's source line is the line in `text`.
 */
export function renderableMarkdown(text: string): string {
  const lines = text.split("\n");
  const fenced = fencedLines(lines);
  const titles = new Map(markdownSections(text).map((section) => [section.line - 1, section]));
  return lines.map((line, index) => {
    if (fenced[index]) return line;
    const title = titles.get(index);
    if (title) return ATX_HEADING.test(line) ? line : `${"#".repeat(title.level)} ${line.trim()}`;
    if (blank(line) || blank(lines[index + 1]) || fenced[index + 1]) return line;
    return line.endsWith("  ") || line.endsWith("\\") ? line : `${line}  `;
  }).join("\n");
}

/** The 0-based character offset where 1-based `line` starts in `text`. */
export function lineOffset(text: string, line: number): number {
  let offset = 0;
  for (let current = 1; current < line; current += 1) {
    const next = text.indexOf("\n", offset);
    if (next === -1) return text.length;
    offset = next + 1;
  }
  return offset;
}

/** Each place one of `tokens` appears in `text`, in order, the longest token winning where two start together. */
export function tokenRanges(text: string, tokens: readonly string[]): { start: number; end: number }[] {
  const ordered = [...new Set(tokens)].filter((token) => token.length > 0).sort((left, right) => right.length - left.length);
  const ranges: { start: number; end: number }[] = [];
  let cursor = 0;
  while (cursor < text.length) {
    let found: { start: number; end: number } | undefined;
    for (const token of ordered) {
      const at = text.indexOf(token, cursor);
      if (at !== -1 && (!found || at < found.start)) found = { start: at, end: at + token.length };
    }
    if (!found) break;
    ranges.push(found);
    cursor = found.end;
  }
  return ranges;
}

/** A pattern that finds any of `tokens` (longest first), for highlighting them in rendered text. */
export function tokenPattern(tokens: readonly string[]): RegExp | undefined {
  const ordered = [...new Set(tokens)].filter((token) => token.length > 0).sort((left, right) => right.length - left.length);
  if (ordered.length === 0) return undefined;
  return new RegExp(ordered.map((token) => token.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join("|"), "g");
}
