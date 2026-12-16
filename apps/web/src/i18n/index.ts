import { createInstance, type Resource, type ResourceKey } from "i18next";
import type en from "./en.json";
import languageNames from "../languages.json";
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

const key = "open-compliance.language";

export function matchingBrowserLanguage(): Language | undefined {
  if (typeof navigator === "undefined") return;
  for (const locale of navigator.languages?.length ? navigator.languages : [navigator.language]) {
    const base = locale.toLowerCase().split("-")[0];
    const match = languages.find((code) => code.split("-")[0] === base);
    if (match) return match;
  }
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
  supportedLngs: languages,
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
