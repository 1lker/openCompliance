import { TEXT_MAX } from "../shared/limits";

/** What the person changed in the questions found: places only, so that their words stay as they were read. */
export type QuestionChanges = {
  /** The questions found that go on with the one above them. */
  joined: readonly number[];
  /** Where another question starts inside one found: the question, and the place in its text. */
  splits: readonly { question: number; at: number }[];
};

/** A question of the list, made of whole questions found or parts of them. */
export type ListedQuestion = {
  /** Where it starts, which stays the same while the questions around it change. */
  id: string;
  text: string;
  /** Its parts: the question found, the place the part starts at in it, and the place it stands at in `text`. */
  parts: { question: number; at: number; offset: number }[];
};

/** Chinese and Japanese writing, which puts no spaces between words. The server joins by the same rule (`is_unspaced`). */
const STARTS_UNSPACED = /^[\u{2e80}-\u{312f}\u{3190}-\u{a4cf}\u{f900}-\u{faff}\u{ff00}-\u{ff9f}\u{20000}-\u{3ffff}]/u;
const ENDS_UNSPACED = /[\u{2e80}-\u{312f}\u{3190}-\u{a4cf}\u{f900}-\u{faff}\u{ff00}-\u{ff9f}\u{20000}-\u{3ffff}]$/u;
const WORDS = new Intl.Segmenter(undefined, { granularity: "word" });
/** Marks that stand at the end of what they belong to, so no word starts with one. */
const CLOSING_MARK = /^[\p{Pe}\p{Pf}\p{Po}ー]/u;
/** A number or letter that starts an item of a list, such as "11.", "c)" or "(2)". */
const ITEM_LABEL = /^\(?(?:\d{1,3}[a-z]?[.)]|\d{1,3}(?:\.\d{1,3})+|[a-z]\))\s/iu;

/** Whether most questions bring a number or letter of their own, so that ours would say it twice. */
export function haveLabels(questions: string[]): boolean {
  return questions.filter((question) => ITEM_LABEL.test(question)).length * 2 >= questions.length;
}

/** The text in the pieces it may be split between: its words. Together they are the text. */
export function wordsOf(text: string): string[] {
  const words: string[] = [];
  let last = "";
  for (const { segment } of WORDS.segment(text)) {
    const isAfterSpace = /\s$/u.test(last) && !/^\s/u.test(segment);
    const isUnspaced = last !== "" && !/^\s/u.test(segment) && !CLOSING_MARK.test(segment) && (STARTS_UNSPACED.test(segment) || ENDS_UNSPACED.test(last));
    if (last === "" || isAfterSpace || isUnspaced) words.push(last = segment);
    else words[words.length - 1] = last += segment;
  }
  return words;
}

/** The words of a question that name it in a menu's label. */
const NAMING_WORDS = 5;

/** The start of a question, enough to tell it from the others. */
export function startOf(question: string): string {
  const words = wordsOf(question);
  return words.length > NAMING_WORDS ? `${words.slice(0, NAMING_WORDS).join("").trim()}…` : question;
}

/** The word a second question most likely starts with: the one after a question mark, a label, or the start of a sentence. */
export function likelySplit(words: string[]): number {
  const places = words.map((word, at) => ({ at, word, before: (words[at - 1] ?? "").trimEnd(), rest: words.slice(at, at + 2).join("") })).slice(1);
  const likely = places.find(({ before }) => /[?？]$/u.test(before))
    ?? places.find(({ rest }) => ITEM_LABEL.test(rest))
    ?? places.find(({ before, word }) => /[^\d.]{3}[.!]$|[。！]$/u.test(before) && !/^\p{Ll}/u.test(word));
  return likely?.at ?? Math.ceil(words.length / 2);
}

/** The questions found, with the changes made to them. */
export function listed(found: string[], { joined, splits }: QuestionChanges): ListedQuestion[] {
  const isJoined = new Set(joined);
  const places = new Map<number, number[]>();
  for (const { question, at } of splits) places.set(question, [...(places.get(question) ?? []), at]);
  const questions: ListedQuestion[] = [];
  found.forEach((text, question) => {
    const starts = [0, ...(places.get(question) ?? []).sort((a, b) => a - b)];
    starts.forEach((at, index) => {
      const next = starts[index + 1];
      const part = next === undefined ? text.slice(at) : text.slice(at, next).trimEnd();
      const above = questions.at(-1);
      if (at === 0 && isJoined.has(question) && above) {
        const start = above.text + (ENDS_UNSPACED.test(above.text) && STARTS_UNSPACED.test(part) ? "" : " ");
        above.parts.push({ question, at, offset: start.length });
        above.text = start + part;
      } else questions.push({ id: `${question}:${at}`, text: part, parts: [{ question, at, offset: 0 }] });
    });
  });
  return questions;
}

/** The changes with this question joined with the one above it. */
export function joinedWithAbove({ joined, splits }: QuestionChanges, { parts: [first] }: ListedQuestion): QuestionChanges {
  if (!first) return { joined, splits };
  const { question, at } = first;
  return at === 0 ? { joined: [...joined, question], splits }
    : { joined, splits: splits.filter((split) => split.question !== question || split.at !== at) };
}

/** Whether one of the questions is longer than a question may be. */
export function hasTooLong(questions: ListedQuestion[]): boolean {
  // Most are far shorter than the limit, whichever way their characters are counted.
  return questions.some(({ text }) => text.length > TEXT_MAX && [...text].length > TEXT_MAX);
}

/** The changes with this question split in two before its word `word`. */
export function splitBefore({ joined, splits }: QuestionChanges, { text, parts }: ListedQuestion, word: number): QuestionChanges {
  const place = wordsOf(text).slice(0, word).join("").length;
  const part = parts.filter(({ offset }) => offset <= place).at(-1);
  if (!part) return { joined, splits };
  // Between two that were joined, they come apart again.
  if (part.offset === place) return { joined: joined.filter((question) => question !== part.question), splits };
  return { joined, splits: [...splits, { question: part.question, at: part.at + place - part.offset }] };
}
