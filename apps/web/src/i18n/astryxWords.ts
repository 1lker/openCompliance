import type { InternationalizationProvider } from "@astryxdesign/core/i18n";
import type { ComponentProps } from "react";

type Messages = NonNullable<ComponentProps<typeof InternationalizationProvider>["messages"]>[string];

/**
 * Astryx's own words (a field's "Required", the file field's "Choose file", a calendar's months) in each of our
 * languages Astryx ships, with Astryx's name for it. Each is its own chunk, read only by someone who reads that
 * language. Astryx has no Indonesian, so the few words the public Trust Center shows are ours.
 */
const COMPONENT_WORDS: Readonly<Record<string, readonly [string, () => Promise<{ default: Messages }>]>> = {
  tr: ["tr-TR", () => import("@astryxdesign/core/locales/tr-TR.generated.js")],
  de: ["de-DE", () => import("@astryxdesign/core/locales/de-DE.generated.js")],
  fr: ["fr-FR", () => import("@astryxdesign/core/locales/fr-FR.generated.js")],
  es: ["es-ES", () => import("@astryxdesign/core/locales/es-ES.generated.js")],
  it: ["it-IT", () => import("@astryxdesign/core/locales/it-IT.generated.js")],
  "pt-BR": ["pt-BR", () => import("@astryxdesign/core/locales/pt-BR.generated.js")],
  nl: ["nl-NL", () => import("@astryxdesign/core/locales/nl-NL.generated.js")],
  ja: ["ja-JP", () => import("@astryxdesign/core/locales/ja-JP.generated.js")],
  id: ["id-ID", () => import("./astryxIndonesian")],
  "zh-CN": ["zh-CN", () => import("@astryxdesign/core/locales/zh-CN.generated.js")],
  ko: ["ko-KR", () => import("@astryxdesign/core/locales/ko-KR.generated.js")],
  pl: ["pl-PL", () => import("@astryxdesign/core/locales/pl-PL.generated.js")],
  uk: ["uk-UA", () => import("@astryxdesign/core/locales/uk-UA.generated.js")],
};

const ENGLISH = { locale: "en", messages: {} };
const read = new Map<string, { locale: string; messages: Record<string, Messages> }>();

/** Whether the components can already speak `language`, or never will. */
export function hasComponentWords(language: string): boolean {
  return !COMPONENT_WORDS[language] || read.has(language);
}

/** Reads the components' words of a language. A failed read leaves them in English; the page keeps its language. */
export async function loadComponentWords(language: string): Promise<void> {
  const words = COMPONENT_WORDS[language];
  if (!words || read.has(language)) return;
  const [locale, load] = words;
  try {
    read.set(language, { locale, messages: { [locale]: (await load()).default } });
  } catch {
    // Asked for again the next time this language is shown.
  }
}

/** What Astryx's provider takes for a language: its locale and words, or English while there are none. */
export function componentWords(language: string) {
  return read.get(language) ?? ENGLISH;
}
