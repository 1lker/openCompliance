import { i18n, languageNames, type Language } from "../i18n";
import type { components } from "../generated/schema";

/** A policy revision's text in a second language, with the language of the first one and which of the two prevails. */
export type SecondText = components["schemas"]["PolicySecondText"];
/** The languages of a policy with two texts, without the texts. */
export type PolicyLanguages = components["schemas"]["PolicyLanguages"];
/** A policy text, with its second language when it has one. */
export type PolicyText = { title: string; content: string; secondText?: SecondText | null };

/** The languages a policy text can be in: the ones the app speaks. */
export const POLICY_LANGUAGES = Object.keys(languageNames);

export function isPolicyLanguage(value: unknown): value is Language {
  return typeof value === "string" && Object.hasOwn(languageNames, value);
}

/** The name of a policy language in that language, for a choice between texts. */
export function nativeLanguageName(code: string): string {
  return isPolicyLanguage(code) ? languageNames[code] : code;
}

/** The name of a policy language in the reader's own, for a sentence. */
export function policyLanguageName(code: string): string {
  return new Intl.DisplayNames(i18n.language, { type: "language" }).of(code) ?? code;
}

export function languagesOf({ firstLanguage, language, prevailingLanguage, title }: SecondText): PolicyLanguages {
  return { first: firstLanguage, second: language, prevailing: prevailingLanguage, secondTitle: title };
}

/** The language a reader starts in: the app's own when the policy has it, otherwise the one that prevails. */
export function readingLanguage({ first, second, prevailing }: PolicyLanguages, appLanguage: string): string {
  return [first, second].find((code) => code === appLanguage) ?? prevailing;
}

/** An assigned policy without its text. */
type AssignedTitle = { title: string; languages?: PolicyLanguages | null };

/** The language a member's screens show an assigned policy in; none for a policy in one language. */
export function assignmentLanguage({ languages }: Pick<AssignedTitle, "languages">): string | undefined {
  return languages ? readingLanguage(languages, i18n.language) : undefined;
}

/** An assigned policy's title in the language its text opens in. */
export function assignmentTitle(assignment: AssignedTitle): string {
  const { languages, title } = assignment;
  return languages && assignmentLanguage(assignment) === languages.second ? languages.secondTitle : title;
}

/** The title and text in `language`; the only text of a policy in one language. */
export function textIn(policy: PolicyText, language: string | undefined): { title: string; content: string } {
  const { secondText } = policy;
  return secondText && language === secondText.language
    ? { title: secondText.title, content: secondText.content }
    : { title: policy.title, content: policy.content };
}

export function sameSecondText(left: SecondText | null | undefined, right: SecondText | null | undefined): boolean {
  if (!left || !right) return !left && !right;
  return left.firstLanguage === right.firstLanguage && left.language === right.language && left.title === right.title
    && left.content === right.content && left.prevailingLanguage === right.prevailingLanguage;
}

/**
 * The language whose text the edit leaves possibly outdated, by the server's own rule: the text left alone while the
 * other one changed, or the one already marked when neither did. `notCompared`: someone else saved a text while this
 * one was being changed, so a changed pair keeps a mark.
 */
export function outdatedAfterEdit(before: PolicyText & { outdatedLanguage?: string | null }, after: PolicyText, notCompared = false): string | undefined {
  const was = before.secondText;
  const now = after.secondText;
  if (!was || !now) return undefined;
  const outdated = before.outdatedLanguage ?? undefined;
  const firstChanged = before.title !== after.title || before.content !== after.content;
  const secondChanged = was.title !== now.title || was.content !== now.content;
  // The mark belongs to a text, not to a language: it stays with its text when the language is named anew.
  const marked = outdated === was.firstLanguage ? now.firstLanguage : outdated === was.language ? now.language : undefined;
  if (firstChanged && secondChanged) {
    if (!notCompared) return undefined;
    return marked ?? (now.prevailingLanguage === now.firstLanguage ? now.language : now.firstLanguage);
  }
  if (!firstChanged && !secondChanged) return marked;
  const leftAlone = firstChanged ? now.language : now.firstLanguage;
  return marked === undefined || marked === leftAlone || notCompared ? marked ?? leftAlone : undefined;
}
