import { createInstance, type Resource, type ResourceKey } from "i18next";
import type en from "./en.json";
import languageNames from "../languages.json";
import visitorOnlyNames from "../visitor-languages.json";
import type { ProtectedView } from "../workspace-session/types";

export { languageNames };
export type Language = keyof typeof languageNames;
export type Preference = Language | "auto";
export const fallbackLanguage: Language = "en";

const roots = import.meta.glob<ResourceKey>("./*.json", { eager: true, import: "default" });
// Keep the English fallback exhaustive as new protected routes are added.
export const english = roots["./en.json"] as typeof en satisfies { headings: Record<ProtectedView, string> };

export function isLanguage(value: string): value is Language {
  return Object.hasOwn(languageNames, value) && Object.hasOwn(roots, `./${value}.json`);
}

export const languages = Object.keys(languageNames).filter(isLanguage);
const resources: Resource = {};
for (const language of languages) {
  resources[language] = { translation: roots[`./${language}.json`]! };
}
const catalogues = import.meta.glob<ResourceKey>("./*/*.json", { eager: true, import: "default" });
for (const [path, catalogue] of Object.entries(catalogues)) {
  const [, locale, namespace] = path.slice(0, -".json".length).split("/");
  const bundles = locale && resources[locale];
  if (bundles && namespace && namespace !== "translation") bundles[namespace] = catalogue;
}

/**
 * The languages a visitor of a public page (the Trust Center) can read it in: every language of the app, then the ones
 * only the public pages are translated into. A visitor-only language has catalogues for the public namespaces alone and
 * is never offered in Settings.
 */
export const visitorLanguageNames: Readonly<Record<string, string>> = { ...languageNames, ...visitorOnlyNames };
const visitorOnly = Object.keys(visitorOnlyNames).filter((code) => !Object.hasOwn(languageNames, code));
for (const language of visitorOnly) {
  const bundles: Record<string, ResourceKey> = {};
  for (const [path, catalogue] of Object.entries(catalogues)) {
    const [, locale, namespace] = path.slice(0, -".json".length).split("/");
    if (locale === language && namespace) bundles[namespace] = catalogue;
  }
  resources[language] = bundles;
}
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
  resources,
  lng: firstPaintLanguage(),
  supportedLngs: visitorLanguages,
  fallbackLng: fallbackLanguage,
  returnEmptyString: false,
  interpolation: { escapeValue: false },
});

let autoFallback: string | undefined = fallbackLanguage;

export function applyLanguage(preference: string, workspaceDefault: string) {
  autoFallback = preference === "auto" ? workspaceDefault : undefined;
  const language = resolveLanguage(preference, workspaceDefault);
  void i18n.changeLanguage(language);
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
  void i18n.changeLanguage(language);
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
