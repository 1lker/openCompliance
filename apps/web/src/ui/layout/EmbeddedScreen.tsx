import { AppShell } from "@astryxdesign/core/AppShell";
import { InternationalizationProvider } from "@astryxdesign/core/i18n";
import turkish from "@astryxdesign/core/locales/tr-TR.generated.js";
import { useEffect, type ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { ShellPageContext } from "./PageContext";
import { PageHostProvider } from "./PageHostContext";

/** The same page host, without rail, account menu, shortcuts or header actions. */
export function EmbeddedScreen({ parent, href, children, banners }: {
  parent: string;
  href: string;
  children: ReactNode;
  banners: ReactNode;
}) {
  const { i18n } = useTranslation();
  useEffect(() => {
    if (window.parent !== window) {
      const path = new URL(href, window.location.origin).pathname;
      window.parent.postMessage({ type: "embed-navigation", path }, parent);
    }
  }, [parent, href]);
  return (
    <InternationalizationProvider locale={i18n.language === "tr" ? "tr-TR" : "en"} messages={{ "tr-TR": turkish }}>
      <AppShell className="signed-workspace" height="fill" contentPadding={0}>
        <ShellPageContext.Provider value={{ embedded: true, banners }}>
          <PageHostProvider>{children}</PageHostProvider>
        </ShellPageContext.Provider>
      </AppShell>
    </InternationalizationProvider>
  );
}
