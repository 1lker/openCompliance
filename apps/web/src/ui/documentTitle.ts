import { useEffect, useSyncExternalStore } from "react";

/** The product name every browser tab title ends with, as the page's own `<title>` reads before a screen sets one. */
export const PRODUCT_NAME = "Open Compliance";

let openRecord: string | undefined;
const listeners = new Set<() => void>();

function publish(record: string | undefined) {
  openRecord = record;
  listeners.forEach((listener) => listener());
}

function subscribe(listener: () => void) {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}

/** Names the record a screen has open in the browser tab, before the screen: "Change approval · Tests · Open Compliance". */
export function useRecordTitle(record: string | undefined) {
  useEffect(() => {
    if (!record) return;
    publish(record);
    return () => {
      if (openRecord === record) publish(undefined);
    };
  }, [record]);
}

/**
 * Names the browser tab after the screen it shows ("Controls · Open Compliance") and the record open on it, so tabs,
 * bookmarks and history tell screens and records apart.
 */
export function useDocumentTitle(screen: string) {
  const record = useSyncExternalStore(subscribe, () => openRecord);
  useEffect(() => {
    document.title = [record, screen, PRODUCT_NAME].filter(Boolean).join(" · ");
  }, [record, screen]);
}
