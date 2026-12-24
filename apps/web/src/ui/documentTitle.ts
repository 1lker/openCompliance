import { createContext, useContext, useEffect, useSyncExternalStore } from "react";

/** The product name every browser tab title ends with, as the page's own `<title>` reads before a screen sets one. */
export const PRODUCT_NAME = "Open Compliance";

export const ProductNameContext = createContext<string | undefined>(undefined);

let openRecord: string | undefined;
let openScreen: string | undefined;
let concealed = false;
const listeners = new Set<() => void>();

function notify() {
  listeners.forEach((listener) => listener());
}

function publishRecord(record: string | undefined) {
  openRecord = record;
  notify();
}

function publishScreen(screen: string | undefined) {
  openScreen = screen;
  notify();
}

/** Leaves only the product name in the browser tab, for a page that is hidden while its reader is signed out. */
export function concealDocumentTitle(): () => void {
  concealed = true;
  notify();
  return () => {
    concealed = false;
    notify();
  };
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
    publishRecord(record);
    return () => {
      if (openRecord === record) publishRecord(undefined);
    };
  }, [record]);
}

/**
 * Refines the active screen title in the browser tab when one workspace route hosts multiple named sections
 * (for example Management reviews or Corrective actions under Audits).
 */
export function useScreenTitle(screen: string | undefined) {
  useEffect(() => {
    if (!screen) return;
    publishScreen(screen);
    return () => {
      if (openScreen === screen) publishScreen(undefined);
    };
  }, [screen]);
}

/**
 * Names the browser tab after the screen it shows ("Controls · Open Compliance") and the record open on it, so tabs,
 * bookmarks and history tell screens and records apart.
 */
export function useDocumentTitle(screen: string) {
  const product = useContext(ProductNameContext) ?? PRODUCT_NAME;
  const record = useSyncExternalStore(subscribe, () => openRecord);
  const screenOverride = useSyncExternalStore(subscribe, () => openScreen);
  const isConcealed = useSyncExternalStore(subscribe, () => concealed);
  const effectiveScreen = screenOverride ?? screen;
  useEffect(() => {
    document.title = (isConcealed ? [product] : [record, effectiveScreen, product]).filter(Boolean).join(" · ");
  }, [isConcealed, record, effectiveScreen, product]);
}
