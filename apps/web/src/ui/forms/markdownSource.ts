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
const ATX_HEADING = /^ {0,3}(#{1,6})[ \t]+(\S.*)$/;
/** `1. Purpose`, `2.3 Access reviews`: a number with a dot, then a short title that is not a sentence. */
const NUMBERED_TITLE = /^(\d{1,2}(?:\.\d{1,2}){0,4})\.?[ \t]+\S/;
/** A numbered line with a dot in its number (`1.`, `2.3`), as a list item or a title starts. */
const NUMBERED_LINE = /^\s*\d{1,2}(?:\.\d{1,2}){0,4}\.?[ \t]/;
const DOTTED_NUMBER = /^\s*\d{1,2}\./;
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

/** A heading's title without its optional closing `#` marks. */
function headingLabel(raw: string): string {
  const trimmed = raw.trimEnd();
  const closing = trimmed.replace(/#+$/, "");
  return (closing === trimmed || /[ \t]$/.test(closing) ? closing : trimmed).trim() || trimmed;
}

/** The index of the nearest line before or after `index` with text on it, or -1. */
function nearestText(lines: readonly string[], index: number, step: 1 | -1): number {
  for (let at = index + step; at >= 0 && at < lines.length; at += step) {
    if (!blank(lines[at])) return at;
  }
  return -1;
}

/**
 * A numbered line is a section title when it stands alone between empty lines, has a dot in its number (`1.`, `2.3`,
 * not `7 years`), is short, does not end like a sentence, and is not one item of a loosely written numbered list: the
 * text next to it on either side is not another numbered line that also stands alone between empty lines. A title right
 * after a tightly written list (`4. …` then `5. …` on the next line) stays a title.
 */
function numberedTitle(lines: readonly string[], index: number): { level: number; label: string } | undefined {
  const line = lines[index]!.trim();
  if (!blank(lines[index - 1]) || !blank(lines[index + 1])) return undefined;
  if (line.length > NUMBERED_TITLE_MAX || /[.;:,]$/.test(line)) return undefined;
  const match = NUMBERED_TITLE.exec(line);
  if (!match || !line.slice(0, match[1]!.length + 1).includes(".")) return undefined;
  const looseItem = (at: number) => at >= 0 && NUMBERED_LINE.test(lines[at]!) && DOTTED_NUMBER.test(lines[at]!) && blank(lines[at - 1]) && blank(lines[at + 1]);
  if (looseItem(nearestText(lines, index, -1)) || looseItem(nearestText(lines, index, 1))) return undefined;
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
      sections.push({ line: index + 1, level: clampLevel(heading[1]!.length), label: headingLabel(heading[2]!) });
      return;
    }
    const numbered = numberedTitle(lines, index);
    if (numbered) sections.push({ line: index + 1, level: clampLevel(numbered.level), label: numbered.label });
  });
  return sections;
}

const ALNUM = /[\p{L}\p{N}]/u;
/** Emphasis as people write it: `*word*`, `**words**`, `***words***`, opening after a space or punctuation and closing before one. */
const EMPHASIS = /(?<![\p{L}\p{N}*\\])(\*{1,3})(?=[^\s*])([^*\n]*?[^\s*\\])\1(?![\p{L}\p{N}*])/gu;
/** A list item's `*` marker and a `***` rule, which are Markdown as written. */
const STAR_MARKER = /^(\s*)\*(?=[ \t])/;
const RULE = /^\s*(?:\*\s*){3,}$/;

/**
 * `line` with every `*` and `_` that is not deliberate Markdown escaped, so it shows as typed: `wildcard *:* policies`,
 * `5*3`, `__init__` and `snake_case` keep their characters. Deliberate Markdown is a `*` list marker, a `***` rule and
 * `*emphasis*` or `**strong**` around words; underscores are always shown as typed. Code spans and `<…>` links are left
 * alone.
 */
function escapeStrayMarkers(line: string): string {
  if (RULE.test(line)) return line;
  const kept = new Set<number>();
  const marker = STAR_MARKER.exec(line);
  if (marker) kept.add(marker[1]!.length);
  const protectedRanges: [number, number][] = [];
  for (const match of line.matchAll(/(`+)[^`]*?\1|<[^<>\s]+>/g)) protectedRanges.push([match.index, match.index + match[0].length]);
  const isProtected = (at: number) => protectedRanges.some(([start, end]) => at >= start && at < end);
  for (const match of line.matchAll(EMPHASIS)) {
    if (isProtected(match.index) || !ALNUM.test(match[2]!)) continue;
    const run = match[1]!.length;
    const close = match.index + match[0].length - run;
    for (let offset = 0; offset < run; offset += 1) {
      kept.add(match.index + offset);
      kept.add(close + offset);
    }
  }
  let out = "";
  for (let at = 0; at < line.length; at += 1) {
    const char = line[at]!;
    const escaped = at > 0 && line[at - 1] === "\\";
    if ((char === "*" || char === "_") && !kept.has(at) && !escaped && !isProtected(at)) out += "\\";
    out += char;
  }
  return out;
}

/**
 * The Markdown to render for `text`: numbered section titles become headings, single line breaks stay line breaks, and
 * a `*` or `_` that is not deliberate Markdown shows as typed.
 * Every source line keeps its line number, so a rendered block's source line is the line in `text`.
 */
export function renderableMarkdown(text: string): string {
  const lines = text.split("\n");
  const fenced = fencedLines(lines);
  const titles = new Map(markdownSections(text).map((section) => [section.line - 1, section]));
  return lines.map((line, index) => {
    if (fenced[index]) return line;
    const shown = escapeStrayMarkers(line);
    const title = titles.get(index);
    if (title) return ATX_HEADING.test(line) ? shown : `${"#".repeat(title.level)} ${shown.trim()}`;
    if (blank(line) || blank(lines[index + 1]) || fenced[index + 1]) return shown;
    return shown.endsWith("  ") || shown.endsWith("\\") ? shown : `${shown}  `;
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

/** `content` without the title it opens with, where the page already shows that title. A template opens with it as a plain line. */
export function withoutTitleHeading(content: string, title: string, options?: { plainTemplateTitle: boolean }): string {
  const heading = /^\s*#\s+(\S[^\r\n]*)/.exec(content);
  const match = heading ?? (options?.plainTemplateTitle ? /^\s*(\S[^\r\n]*)\r?\n[ \t]*\r?\n/.exec(content) : null);
  if (!match) return content;
  const found = heading ? withoutClosingMarks(match[1]!) : match[1]!.trim();
  if (found.toLocaleLowerCase() !== title.trim().toLocaleLowerCase()) return content;
  return content.slice(match[0].length).replace(/^\s*\n/, "");
}

/** A heading's text without the `#` marks that may close its line. */
function withoutClosingMarks(line: string): string {
  const text = line.trimEnd();
  let end = text.length;
  while (text[end - 1] === "#") end -= 1;
  return text.slice(0, end).trimEnd();
}

/** Marks that open a Markdown block other than a paragraph: a heading or numbered section title, a list item, a quote, a table row, a rule or a fence. */
const blockMark = /^(?:#{1,6}\s|[-*+]\s|\d+(?:\.\d+)*[.)]\s|\d+\.\d+\s|>|\||```|~~~|[-*_]{3,}\s*$)/;

/** The end of a sentence, with any closing quote, bracket or Markdown mark after it. */
const sentenceEnd = /[.!?。！？…]["'”’»)\]*_`]*$/;

/** A line at least this long, without a sentence's end, was broken by its editor and goes on in the next line; a shorter one is a title or a field. */
const WRAPPED_LINE_MIN = 40;

/**
 * The first line of running text in `text` without its Markdown marks, for a one-line preview; empty when there is none.
 * Lines an editor broke at a fixed width are read as one. A line without a sentence's end, such as an unmarked title or
 * "Document Control", is taken only when no line has one.
 */
export function firstSentenceLine(text: string): string {
  const lines: string[] = [];
  let isOpen = false;
  let inBlock = false;
  for (const raw of text.split(/\r?\n/)) {
    const entry = raw.trim();
    const isBlock = blockMark.test(entry);
    // The indented rest of a list item belongs to the item.
    if (entry === "" || isBlock || (inBlock && /^\s/.test(raw))) {
      inBlock = entry !== "" && (isBlock || inBlock);
      isOpen = false;
      continue;
    }
    inBlock = false;
    if (isOpen) lines[lines.length - 1] += ` ${entry}`;
    else lines.push(entry);
    isOpen = entry.length >= WRAPPED_LINE_MIN && !sentenceEnd.test(entry);
  }
  const line = lines.find((entry) => sentenceEnd.test(entry)) ?? lines[0] ?? "";
  return line
    .replace(/(?<!\\)!?\[([^\]]*)\]\([^)]*\)/g, "$1")
    .replace(/(?<!\\)(\*\*|__|`)(.+?)(?<!\\)\1/g, "$2")
    .replace(/\\([!-/:-@[-`{-~])/g, "$1");
}
