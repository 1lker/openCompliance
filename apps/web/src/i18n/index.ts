import { createInstance, type ResourceKey } from "i18next";
import type en from "./en.json";
import languageNames from "../languages.json";
import visitorOnlyNames from "../visitor-languages.json";
import type { ProtectedView } from "../workspace-session/types";
import { hasComponentWords, loadComponentWords } from "./astryxWords";
import { isEnglishSource } from "./englishSource";
import { PUBLIC_NAMESPACES, ROOT_NAMESPACE } from "./publicNamespaces";

export { languageNames };
export type Language = keyof typeof languageNames;
export type Preference = Language | "auto";
export const fallbackLanguage: Language = "en";

type WithEveryHeading<Words extends { headings: Record<ProtectedView, string> }> = Words;
/** The English root catalogue. The type check fails here when a protected view has no heading in it. */
export type EnglishWords = WithEveryHeading<typeof en>;

type Catalogue = () => Promise<ResourceKey>;

/**
 * Each language's catalogues are their own files, read when a page first needs that language (`showLanguage`), so a
 * reader downloads the one language they read and not all of them. The build packs them in two files per language: the
 * words the public Trust Center shows, and the rest (`PUBLIC_NAMESPACES` in `publicNamespaces.ts`).
 */
const roots = import.meta.glob<ResourceKey>("./*.json", { import: "default" });
const catalogues = import.meta.glob<ResourceKey>("./*/*.json", { import: "default" });

export function isLanguage(value: string): value is Language {
  return Object.hasOwn(languageNames, value) && Object.hasOwn(roots, `./${value}.json`);
}

export const languages = Object.keys(languageNames).filter(isLanguage);

/**
 * The languages a visitor of a public page (the Trust Center) can read it in: every language of the app, then the ones
 * only the public pages are translated into. A visitor-only language has catalogues for the public namespaces alone and
 * is never offered in Settings.
 */
export const visitorLanguageNames: Readonly<Record<string, string>> = { ...languageNames, ...visitorOnlyNames };
const visitorOnly = Object.keys(visitorOnlyNames).filter((code) => !Object.hasOwn(languageNames, code));
export const visitorLanguages: readonly string[] = [...languages, ...visitorOnly];

export function isVisitorLanguage(value: string): boolean {
  return visitorLanguages.includes(value);
}

const key = "open-compliance.language";
const visitorKey = "open-compliance.visitor-language";

/** Chinese written in Traditional characters (Taiwan, Hong Kong, Macau, or `Hant`), which no catalogue here is. */
function isTraditionalChinese(locale: string): boolean {
  const [base, ...rest] = locale.toLowerCase().split("-");
  return base === "zh" && rest.some((part) => ["hant", "tw", "hk", "mo"].includes(part));
}

function matchingBrowserCode(among: readonly string[]): string | undefined {
  if (typeof navigator === "undefined") return;
  for (const locale of navigator.languages?.length ? navigator.languages : [navigator.language]) {
    // A Traditional Chinese reader is not handed Simplified Chinese: their next language, or the page's own, is shown.
    if (isTraditionalChinese(locale)) continue;
    const base = locale.toLowerCase().split("-")[0];
    const match = among.find((code) => code.split("-")[0] === base);
    if (match) return match;
  }
}

export function matchingBrowserLanguage(): Language | undefined {
  const match = matchingBrowserCode(languages);
  return match && isLanguage(match) ? match : undefined;
}

export function resolveLanguage(preference: string, workspaceDefault: string): Language {
  if (preference !== "auto") return isLanguage(preference) ? preference : fallbackLanguage;
  return matchingBrowserLanguage() ?? (isLanguage(workspaceDefault) ? workspaceDefault : fallbackLanguage);
}

function firstPaintLanguage(): Language {
  try {
    const value = localStorage.getItem(key);
    if (value && isLanguage(value)) return value;
  } catch {
    // Storage may be disabled in a private window.
  }
  return matchingBrowserLanguage() ?? fallbackLanguage;
}

export const i18n = createInstance();
i18n.on("languageChanged", (locale) => { if (typeof document !== "undefined") document.documentElement.lang = locale; });
void i18n.init({
  resources: {},
  lng: firstPaintLanguage(),
  supportedLngs: visitorLanguages,
  fallbackLng: fallbackLanguage,
  returnEmptyString: false,
  interpolation: { escapeValue: false },
  parseMissingKeyHandler: (key, defaultValue) => {
    if (defaultValue !== undefined) return defaultValue;
    readAllEnglish();
    return key;
  },
});

/** Which words a page needs: every catalogue, or only those the public Trust Center shows. */
export type Words = "all" | "public";
let words: Words = "all";

/** Whether the first language is on screen: until then a message can be missing only because its words are on their way. */
let shown = false;

const loading = new Map<string, Promise<void>>();
const loaded = new Set<string>();

async function readCatalogues(language: string, scope: Words) {
  const files: [string, Catalogue][] = [];
  const root = roots[`./${language}.json`];
  if (root) files.push([ROOT_NAMESPACE, root]);
  for (const [path, read] of Object.entries(catalogues)) {
    const [, locale, namespace] = path.slice(0, -".json".length).split("/");
    if (locale === language && namespace && namespace !== ROOT_NAMESPACE) files.push([namespace, read]);
  }
  const wanted = scope === "all" ? files : files.filter(([namespace]) => PUBLIC_NAMESPACES.has(namespace));
  const read = await Promise.all(wanted.map(async ([namespace, file]) => [namespace, await file()] as const));
  for (const [namespace, catalogue] of read) i18n.addResourceBundle(language, namespace, catalogue);
}

function loadCatalogues(language: string): Promise<void> {
  const key = `${words}:${language}`;
  let read = loading.get(key);
  if (!read) {
    read = readCatalogues(language, words).then(() => { loaded.add(key); });
    // A failed read is tried again the next time the language is asked for.
    read.catch(() => loading.delete(key));
    loading.set(key, read);
  }
  return read;
}

/**
 * Reads the English the workspace compares the server's messages with (`ENGLISH_SOURCE`). It fills gaps only, so it never
 * takes the place of the whole English catalogue.
 */
let source: Promise<void> | undefined;
function loadEnglishSource(): Promise<void> {
  if (!source) {
    source = import("virtual:english-source").then(({ default: messages }) => {
      for (const [namespace, part] of Object.entries(messages)) i18n.addResourceBundle(fallbackLanguage, namespace, part, true, false);
      sourceLoaded = true;
    });
    source.catch(() => { source = undefined; });
  }
  return source;
}
let sourceLoaded = false;

/**
 * Reads all of English when the workspace asks for a message its language lacks, then draws the page again, so the gap
 * shows English and not the message's key. The build checks that every language of the app has every message, so this
 * is for what that check cannot see.
 */
function readAllEnglish() {
  const key = `all:${fallbackLanguage}`;
  if (!shown || words !== "all" || loaded.has(key) || loading.has(key)) return;
  loadCatalogues(fallbackLanguage).then(() => i18n.changeLanguage(i18n.language), () => undefined);
}

/** An English message by its path, for comparing with English the server sent; undefined when there is none. */
export function englishMessage<Message extends ResourceKey = string>(namespace: string, path: string): Message | undefined {
  const message = i18n.getResource(fallbackLanguage, namespace, path) as Message | undefined;
  if (message === undefined && !isEnglishSource(namespace, path)) readAllEnglish();
  return message;
}

/**
 * The languages `language` is shown from. The build checks that every language of the app has every message, so only
 * the visitor-only languages, which are partly translated, need English beside them.
 */
function catalogueLanguages(language: string): string[] {
  return language === fallbackLanguage || isLanguage(language) ? [language] : [language, fallbackLanguage];
}

/**
 * Reads the words of a language the page is not shown in. Await it before any `t(…, { lng })` that names a language
 * other than the one on screen: without its words i18next answers in another language or with the message's key.
 */
export function loadLanguage(language: string): Promise<void> {
  return loadCatalogues(language);
}

let asked = 0;

/** Shows the page in `language`, at once when its words are here and else as soon as they have arrived. */
async function showLanguage(language: string): Promise<void> {
  const turn = ++asked;
  const needed = catalogueLanguages(language);
  const needsSource = words === "all" && language !== fallbackLanguage && !sourceLoaded;
  if (needsSource || !hasComponentWords(language) || !needed.every((code) => loaded.has(`${words}:${code}`))) {
    await Promise.all([...needed.map(loadCatalogues), needsSource ? loadEnglishSource() : undefined, loadComponentWords(language)]);
    // Another language was asked for meanwhile: the last choice wins, not the last file to arrive.
    if (turn !== asked) return;
  } else if (i18n.language === language && i18n.resolvedLanguage === language) {
    // Every screen redraws and hands out new words on a change, so the language already on screen is not set again.
    return;
  }
  await i18n.changeLanguage(language);
  shown = true;
}

const failureListeners = new Set<(language: string) => void>();

/** Calls `listener` when the page could not change to a language; returns the function that stops it. */
export function onLanguageFailure(listener: (language: string) => void): () => void {
  failureListeners.add(listener);
  return () => { failureListeners.delete(listener); };
}

/**
 * A language whose words could not be read leaves the page in the language it is in, and says so, unless the reader
 * has picked another one since.
 */
function switchLanguage(language: string) {
  const shown = showLanguage(language);
  const turn = asked;
  shown.catch(() => {
    if (turn !== asked) return;
    for (const listener of failureListeners) listener(language);
  });
}

/** Reads the words of the page's first language. `main.tsx` waits for it before it renders. */
export function loadFirstLanguage(scope: Words): Promise<void> {
  words = scope;
  return showLanguage(scope === "public" ? visitorLanguage() : firstPaintLanguage());
}

let autoFallback: string | undefined = fallbackLanguage;

export function applyLanguage(preference: string, workspaceDefault: string) {
  autoFallback = preference === "auto" ? workspaceDefault : undefined;
  const language = resolveLanguage(preference, workspaceDefault);
  switchLanguage(language);
  try {
    localStorage.setItem(key, language);
  } catch {
    // The account is authoritative even if this browser cannot cache the first paint.
  }
}

/**
 * The language a public page opens in: the one its address asks for (`?lang=de`), else the one this visitor chose
 * here before, else the first of the browser's languages the public pages have, else the language already shown.
 */
export function visitorLanguage(): string {
  if (typeof window !== "undefined") {
    const asked = new URLSearchParams(window.location.search).get("lang");
    if (asked && isVisitorLanguage(asked)) return asked;
    try {
      const chosen = localStorage.getItem(visitorKey);
      if (chosen && isVisitorLanguage(chosen)) return chosen;
    } catch {
      // Storage may be disabled in a private window.
    }
  }
  return matchingBrowserCode(visitorLanguages) ?? i18n.language;
}

/** Shows a public page in `language`; `remember` keeps a visitor's own choice for their next visit in this browser. */
export function applyVisitorLanguage(language: string, remember = false) {
  if (!isVisitorLanguage(language)) return;
  autoFallback = undefined;
  switchLanguage(language);
  if (!remember) return;
  try {
    localStorage.setItem(visitorKey, language);
  } catch {
    // The choice still holds for this visit.
  }
}

if (typeof window !== "undefined") window.addEventListener("languagechange", () => {
  if (autoFallback) applyLanguage("auto", autoFallback);
});

export function formatDate(value: Date | number, options?: Intl.DateTimeFormatOptions) {
  return new Intl.DateTimeFormat(i18n.language, options).format(value);
}

// Counts recur across every row of a register. Reuse their formatter until the language changes.
let numbers: Intl.NumberFormat | undefined;
i18n.on("languageChanged", () => { numbers = undefined; });

export function formatNumber(value: number, options?: Intl.NumberFormatOptions) {
  if (options) return new Intl.NumberFormat(i18n.language, options).format(value);
  numbers ??= new Intl.NumberFormat(i18n.language);
  return numbers.format(value);
}
