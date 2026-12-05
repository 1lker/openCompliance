import { useEffect } from "react";

/** The product name every browser tab title ends with, as the page's own `<title>` reads before a screen sets one. */
export const PRODUCT_NAME = "Open Compliance";

/** Names the browser tab after the screen it shows ("Controls · Open Compliance"), so tabs, bookmarks and history tell screens apart. */
export function useDocumentTitle(screen: string) {
  useEffect(() => {
    document.title = `${screen} · ${PRODUCT_NAME}`;
  }, [screen]);
}
