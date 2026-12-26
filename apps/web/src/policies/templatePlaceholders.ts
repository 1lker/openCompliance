import { placeholderLabel } from "../shared/placeholders";

type TemplatePlaceholders = { placeholders: readonly string[]; translations: readonly { placeholders: readonly string[] }[] };

/** "Set by the operator" as the templates write it in each language: a field on the form does not need to say it. */
const SET_BY_OPERATOR = "(?:set by the operator|kuruluş belirler)";
const leadingBoilerplate = new RegExp(`^${SET_BY_OPERATOR}\\s*[,;:-]?\\s*`, "i");
const trailingBoilerplate = new RegExp(`\\s*[,;:-]?\\s*${SET_BY_OPERATOR}$`, "i");

/**
 * Every placeholder the shipped templates declare in any language, as the server reads them when it refuses a draft
 * that still holds one: text typed in square brackets is not a placeholder, only these exact strings are.
 */
export function shippedPlaceholders(templates: readonly TemplatePlaceholders[] | undefined): string[] {
  return [...new Set((templates ?? []).flatMap(({ placeholders, translations }) => (
    [...placeholders, ...translations.flatMap((translation) => translation.placeholders)]
  )))];
}

/**
 * The values typed for one language's placeholders, moved to another language's. Both list the same placeholders in
 * the same order.
 */
export function carryPlaceholderValues(values: Record<string, string>, from: readonly string[], to: readonly string[]): Record<string, string> {
  return Object.fromEntries(from.flatMap((token, index) => {
    const value = values[token];
    const target = to[index];
    return value === undefined || target === undefined ? [] : [[target, value]];
  }));
}

/** One editable placeholder field shown in the Start from a template drawer. */
export type PlaceholderField = {
  /** Stable React key derived from the normalized label. */
  id: string;
  /** Concise label without redundant bracket wrappers or boilerplate suffixes. */
  label: string;
  /** Optional concise example or guidance extracted from the token. */
  description?: string;
  /** Every exact `[Placeholder]` token in the template that this field fills. */
  tokens: string[];
};

export type PlaceholderSpan = {
  token: string;
  start: number;
  end: number;
};

/**
 * Strips the boilerplate `- set by the operator` phrase from token suffixes while keeping
 * concrete examples (such as `e.g., Chief Information Security Officer / Head of Security`).
 */
function cleanPlaceholderHint(raw: string): string | undefined {
  const segments = raw
    .split(" - ")
    .map((segment) =>
      segment
        .replace(leadingBoilerplate, "")
        .replace(trailingBoilerplate, "")
        .trim(),
    )
    .filter((segment) => segment.length > 0);
  return segments.length > 0 ? segments.join(" — ") : undefined;
}

/**
 * Turns raw `[Placeholder]` tokens into concise, de-duplicated form fields:
 * - removes surrounding brackets;
 * - separates short field labels from optional guidance/examples;
 * - drops boilerplate `- set by the operator` suffixes;
 * - groups tokens that share the same label (e.g. `[Policy Owner Role - e.g., ...]` and `[Policy Owner Role]`)
 *   so filling one field substitutes every matching token together.
 */
export function parsePlaceholderFields(tokens: readonly string[]): PlaceholderField[] {
  const fields: PlaceholderField[] = [];
  const byLabel = new Map<string, PlaceholderField>();
  for (const token of tokens) {
    const inner = token.replace(/^\[/, "").replace(/\]$/, "").trim();
    const separatorIndex = inner.indexOf(" - ");
    const label = placeholderLabel(token);
    const description = separatorIndex >= 0 ? cleanPlaceholderHint(inner.slice(separatorIndex + 3)) : undefined;
    const existing = byLabel.get(label);
    if (existing) {
      if (!existing.tokens.includes(token)) existing.tokens.push(token);
      if (!existing.description && description) existing.description = description;
    } else {
      const field: PlaceholderField = {
        id: label,
        label,
        ...(description ? { description } : {}),
        tokens: [token],
      };
      byLabel.set(label, field);
      fields.push(field);
    }
  }
  return fields;
}

/** Characters that open Markdown wherever they stand. */
const INLINE_MARK = /[\\`*[<]/g;
/** An underscore at the edge of a word, which the policy's PDF reads as emphasis. */
const EDGE_UNDERSCORE = /(?<![\p{L}\p{N}])_|_(?![\p{L}\p{N}])/gu;
/** Where a mark goes in a text that would open a heading, list item, quote or table: before its sign, or before the dot of its number (`1. FC`, `1.5 Degrees`). */
const LEADING_MARK = /^(?:\d+(?=[.)])|(?=[#>+|~-]))/;

/** A typed value as Markdown that shows the same characters. A web address keeps its underscores, or its link would break. */
function valueInMarkdown(value: string): string {
  const escaped = value.trim().replace(INLINE_MARK, "\\$&");
  return (value.includes("://") ? escaped : escaped.replace(EDGE_UNDERSCORE, "\\_")).replace(LEADING_MARK, "$&\\");
}

/** `values` as they go into a policy's text, which is Markdown: `*Star* Ltd` keeps its stars and `1. FC Example` its number. */
export function valuesInMarkdown(values: Record<string, string>): Record<string, string> {
  return Object.fromEntries(Object.entries(values).map(([token, value]) => [token, valueInMarkdown(value)]));
}

/**
 * Single-pass substitution of exact `[Placeholder]` tokens in `base` using `values`.
 * Never runs substring replacement over arbitrary prose, never double-substitutes inserted
 * values, and returns the exact output spans of every substituted token so manual edits
 * elsewhere in the text stay separate from placeholder values.
 */
export function renderTemplateText(
  base: string,
  tokens: readonly string[],
  values: Record<string, string>,
): { text: string; spans: PlaceholderSpan[] } {
  const activeTokens = [...new Set(tokens)]
    .filter((token) => token.length > 0 && Boolean(values[token]?.trim()))
    .sort((left, right) => right.length - left.length);
  if (activeTokens.length === 0 || base.length === 0) {
    return { text: base, spans: [] };
  }

  let output = "";
  const spans: PlaceholderSpan[] = [];
  let cursor = 0;

  while (cursor < base.length) {
    let matched: string | undefined;
    if (base[cursor] === "[") {
      for (const token of activeTokens) {
        if (base.startsWith(token, cursor)) {
          matched = token;
          break;
        }
      }
    }
    if (matched) {
      const replacement = values[matched]!.trim();
      const start = output.length;
      output += replacement;
      spans.push({ token: matched, start, end: output.length });
      cursor += matched.length;
    } else {
      const nextBracket = base.indexOf("[", cursor + 1);
      const end = nextBracket === -1 ? base.length : nextBracket;
      output += base.slice(cursor, end);
      cursor = end;
    }
  }

  return { text: output, spans };
}

/**
 * Incorporates a manual edit to the rendered text while keeping untouched substituted
 * `[Placeholder]` tokens as live tokens in the underlying template source.
 */
export function applyManualTemplateEdit(
  base: string,
  tokens: readonly string[],
  values: Record<string, string>,
  nextRendered: string,
): string {
  const { text: prevRendered, spans } = renderTemplateText(base, tokens, values);
  if (spans.length === 0) return nextRendered;
  if (nextRendered === prevRendered) return base;

  let prefix = 0;
  const minLength = Math.min(prevRendered.length, nextRendered.length);
  while (prefix < minLength && prevRendered[prefix] === nextRendered[prefix]) {
    prefix += 1;
  }

  let suffix = 0;
  while (
    suffix < prevRendered.length - prefix
    && suffix < nextRendered.length - prefix
    && prevRendered[prevRendered.length - 1 - suffix] === nextRendered[nextRendered.length - 1 - suffix]
  ) {
    suffix += 1;
  }

  const prevEditEnd = prevRendered.length - suffix;
  const nextEditEnd = nextRendered.length - suffix;

  const restoreRange = (rangeStart: number, rangeEnd: number): string => {
    let result = "";
    let pos = rangeStart;
    for (const span of spans) {
      if (span.end <= pos) continue;
      if (span.start >= rangeEnd) break;
      if (span.start >= rangeStart && span.end <= rangeEnd) {
        result += prevRendered.slice(pos, span.start);
        result += span.token;
        pos = span.end;
      }
    }
    result += prevRendered.slice(pos, rangeEnd);
    return result;
  };

  return (
    restoreRange(0, prefix)
    + nextRendered.slice(prefix, nextEditEnd)
    + restoreRange(prevEditEnd, prevRendered.length)
  );
}
