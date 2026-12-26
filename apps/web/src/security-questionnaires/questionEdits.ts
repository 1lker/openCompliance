/** Writing without spaces between its words, at the start and the end of a text: Han, Hiragana, Katakana and their marks. */
const STARTS_UNSPACED = /^[\p{Script=Han}\p{Script=Hiragana}\p{Script=Katakana}\u3000-\u303f\uff00-\uff65]/u;
const ENDS_UNSPACED = /[\p{Script=Han}\p{Script=Hiragana}\p{Script=Katakana}\u3000-\u303f\uff00-\uff65]$/u;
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

/** The questions with the one at `at` added to the end of the one above it. */
export function joinedWithAbove(questions: string[], at: number): string[] {
  const [above, below] = [questions[at - 1], questions[at]];
  if (!above || !below) return questions;
  const space = ENDS_UNSPACED.test(above) && STARTS_UNSPACED.test(below) ? "" : " ";
  return [...questions.slice(0, at - 1), above + space + below, ...questions.slice(at + 1)];
}

/** The questions with the one at `at` split in two before its word `word`. */
export function splitBefore(questions: string[], at: number, word: number): string[] {
  return questions.flatMap((question, index) => {
    if (index !== at) return [question];
    const words = wordsOf(question);
    return [words.slice(0, word), words.slice(word)].map((part) => part.join("").trim());
  });
}
