import { InternationalizationProvider } from "@astryxdesign/core/i18n";
import tr from "@astryxdesign/core/locales/tr-TR.generated.js";
import type { ReactElement } from "react";
import { useTranslation } from "react-i18next";

const messages = { "tr-TR": tr };

// Keep Astryx field hints, selection controls and calendar labels in the same locale as the register.
function RegisterLocale({ children }: { children: ReactElement }) {
  const { i18n } = useTranslation("incidents-actions-registers");
  return (
    <InternationalizationProvider locale={i18n.language === "tr" ? "tr-TR" : i18n.language} messages={messages}>
      {children}
    </InternationalizationProvider>
  );
}

export function withRegisterLocale(content: ReactElement) {
  return <RegisterLocale>{content}</RegisterLocale>;
}
