import { InternationalizationProvider } from "@astryxdesign/core/i18n";
import type { ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { componentWords } from "./astryxWords";

/** Astryx's own words in the page's language. One stands at the root of each app; a screen needs none of its own. */
export function ComponentWords({ children }: { children: ReactNode }) {
  const { i18n } = useTranslation();
  return <InternationalizationProvider {...componentWords(i18n.language)}>{children}</InternationalizationProvider>;
}
