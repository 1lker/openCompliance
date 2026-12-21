import { InternationalizationProvider } from "@astryxdesign/core/i18n";
import { type ComponentProps, type ReactNode, useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { PublicPortalFrame, PublicTrustCenterFrame } from "../../ui/layout";

type Messages = NonNullable<ComponentProps<typeof InternationalizationProvider>["messages"]>[string];

/**
 * Astryx's own words (a field's "Required", the file field's "Choose file") in each visitor language Astryx ships.
 * Each is its own chunk, read only by a visitor who reads that language; Indonesian has none and keeps English.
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
  "zh-CN": ["zh-CN", () => import("@astryxdesign/core/locales/zh-CN.generated.js")],
  ko: ["ko-KR", () => import("@astryxdesign/core/locales/ko-KR.generated.js")],
  pl: ["pl-PL", () => import("@astryxdesign/core/locales/pl-PL.generated.js")],
  uk: ["uk-UA", () => import("@astryxdesign/core/locales/uk-UA.generated.js")],
};

/** The design system's own words in the visitor's language, where Astryx ships them. */
function VisitorWords({ children }: { children: ReactNode }) {
  const { i18n } = useTranslation("trust-visitor");
  const [loaded, setLoaded] = useState<{ locale: string; messages: Messages }>();
  const words = COMPONENT_WORDS[i18n.language];
  useEffect(() => {
    if (!words) return;
    let current = true;
    const [locale, read] = words;
    // A failed read leaves the components in English; the page itself is already in the visitor's language.
    void read().then((module) => { if (current) setLoaded({ locale, messages: module.default }); }, () => undefined);
    return () => { current = false; };
  }, [words]);
  const ready = words && loaded?.locale === words[0] ? loaded : undefined;
  return (
    <InternationalizationProvider locale={ready?.locale ?? "en"} messages={ready ? { [ready.locale]: ready.messages } : {}}>
      {children}
    </InternationalizationProvider>
  );
}

/**
 * Standalone frame for a page beside the public Trust Center (a state without its content, an access grant, a policy
 * to acknowledge), with the design system's own words in the visitor's language.
 */
export function PublicTrustCenterShell(props: ComponentProps<typeof PublicTrustCenterFrame>) {
  return <VisitorWords><PublicTrustCenterFrame {...props} /></VisitorWords>;
}

/** The public Trust Center in the design its organisation chose, with the design system's own words in the visitor's language. */
export function PublicPortalShell(props: ComponentProps<typeof PublicPortalFrame>) {
  return <VisitorWords><PublicPortalFrame {...props} /></VisitorWords>;
}
