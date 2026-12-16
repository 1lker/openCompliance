import { createInstance, type Resource, type ResourceKey } from "i18next";
import en from "./en.json";
import tr from "./tr.json";
import type { ProtectedView } from "../workspace-session/types";

// Keep the English fallback exhaustive as new protected routes are added.
const english = en satisfies { headings: Record<ProtectedView, string> };

const resources: Resource = { en: { translation: english }, tr: { translation: tr } };
const catalogues = import.meta.glob<ResourceKey>("./*/*.json", { eager: true, import: "default" });
for (const [path, catalogue] of Object.entries(catalogues)) {
  const [, locale, namespace] = path.slice(0, -".json".length).split("/");
  if (locale && namespace && namespace !== "translation") {
    (resources[locale] ??= {})[namespace] = catalogue;
  }
}

const key = "open-compliance.language";
type Language = "en" | "tr";
export type Preference = Language | "auto";

export function browserLanguage(): Language {
  if (typeof navigator === "undefined") return "en";
  for (const locale of navigator.languages?.length ? navigator.languages : [navigator.language]) {
    const language = locale.toLowerCase().split("-")[0];
    if (language === "tr" || language === "en") return language;
  }
  return "en";
}

function readPreference(): Preference {
  try {
    const value = localStorage.getItem(key);
    if (value === "en" || value === "tr") return value;
  } catch {
    // Storage may be disabled in a private window.
  }
  return "auto";
}

export const i18n = createInstance();
let preference = readPreference();
const language = () => preference === "auto" ? browserLanguage() : preference;
i18n.on("languageChanged", (locale) => { if (typeof document !== "undefined") document.documentElement.lang = locale; });
void i18n.init({
  resources,
  lng: language(),
  fallbackLng: "en",
  interpolation: { escapeValue: false },
});

export function languagePreference() {
  return preference;
}

export function selectLanguage(value: Preference) {
  preference = value;
  void i18n.changeLanguage(language());
  try {
    if (value === "auto") localStorage.removeItem(key);
    else localStorage.setItem(key, value);
    return true;
  } catch {
    return false;
  }
}

if (typeof window !== "undefined") window.addEventListener("languagechange", () => {
  if (preference === "auto") void i18n.changeLanguage(browserLanguage());
});

export function formatDate(value: Date | number, options?: Intl.DateTimeFormatOptions) {
  return new Intl.DateTimeFormat(i18n.language, options).format(value);
}

export function formatNumber(value: number, options?: Intl.NumberFormatOptions) {
  return new Intl.NumberFormat(i18n.language, options).format(value);
}
