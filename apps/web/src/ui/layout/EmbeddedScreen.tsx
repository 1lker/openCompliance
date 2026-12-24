import { AppShell } from "@astryxdesign/core/AppShell";
import { useEffect, type ReactNode } from "react";
import { ShellPageContext } from "./PageContext";
import { PageHostProvider } from "./PageHostContext";

/** The same page host, without rail, account menu, shortcuts or header actions. */
export function EmbeddedScreen({ parent, href, children, banners }: {
  parent: string;
  href: string;
  children: ReactNode;
  banners: ReactNode;
}) {
  useEffect(() => {
    if (window.parent !== window) {
      const path = new URL(href, window.location.origin).pathname;
      window.parent.postMessage({ type: "embed-navigation", path }, parent);
    }
  }, [parent, href]);
  return (
    <AppShell className="signed-workspace" height="fill" contentPadding={0}>
      <ShellPageContext.Provider value={{ embedded: true, banners }}>
        <PageHostProvider>{children}</PageHostProvider>
      </ShellPageContext.Provider>
    </AppShell>
  );
}
