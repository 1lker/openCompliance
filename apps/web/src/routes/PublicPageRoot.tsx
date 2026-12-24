import { LayerProvider } from "@astryxdesign/core/Layer";
import { Theme } from "@astryxdesign/core/theme";
import type { ReactNode } from "react";
import { AppearanceMenu, useAppearance } from "../appearance";
import { ComponentWords } from "../i18n/ComponentWords";
import { LanguageFailureNotice } from "./LanguageFailureNotice";
import { PublicAppearanceProvider } from "./publicAppearance";

/** The theme and toast layer a page outside the workspace shell and its session is drawn in. */
export function PublicPageRoot({ children }: { children: ReactNode }) {
  const { appearance, setAppearance, theme } = useAppearance();
  return (
    <Theme theme={theme} mode={appearance.mode}>
      <ComponentWords>
        <LayerProvider>
          <LanguageFailureNotice />
          <PublicAppearanceProvider menu={<AppearanceMenu appearance={appearance} onChange={setAppearance} />}>
            {children}
          </PublicAppearanceProvider>
        </LayerProvider>
      </ComponentWords>
    </Theme>
  );
}
