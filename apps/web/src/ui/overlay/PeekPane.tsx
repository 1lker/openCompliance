import { createContext, useContext, useLayoutEffect, useMemo, useState, type ReactNode } from "react";

export type PeekPane = {
  /** The pane a peek opens inside. */
  readonly element: HTMLElement | null;
  /** What the peek's back row returns to ("Members"). */
  readonly backLabel: string;
  /** Told when a peek opens or closes in the pane, so the host can drop a back row of its own while one is open. */
  readonly onPeekOpenChange?: (isOpen: boolean) => void;
};

const PeekPaneContext = createContext<PeekPane | null>(null);

/**
 * Hosts the peeks opened inside it in place (the Settings dialog's pane, O1): a peek covers the pane, not the window,
 * and opens with a back row to the section instead of a close button.
 */
export function PeekPaneProvider({ element, backLabel, onPeekOpenChange, children }: PeekPane & { children: ReactNode }) {
  const value = useMemo(() => ({ element, backLabel, onPeekOpenChange }), [element, backLabel, onPeekOpenChange]);
  return <PeekPaneContext.Provider value={value}>{children}</PeekPaneContext.Provider>;
}

export function usePeekPane(): PeekPane | null {
  return useContext(PeekPaneContext);
}

export type PaneBox = { readonly top: number; readonly right: number; readonly width: number; readonly height: number };

/** The pane's box in the window, kept current while `isActive` as the pane or the window changes size, so a peek opens and closes in place. */
export function usePaneBox(element: HTMLElement | null, isActive: boolean): PaneBox | null {
  const [box, setBox] = useState<PaneBox | null>(null);
  useLayoutEffect(() => {
    if (!element || !isActive) return;
    const measure = () => {
      const rect = element.getBoundingClientRect();
      const next = {
        top: rect.top,
        right: document.documentElement.clientWidth - rect.right,
        width: rect.width,
        height: rect.height,
      };
      setBox((current) =>
        current
        && current.top === next.top
        && current.right === next.right
        && current.width === next.width
        && current.height === next.height
          ? current
          : next,
      );
    };
    measure();
    const observer = new ResizeObserver(measure);
    observer.observe(element);
    window.addEventListener("resize", measure);
    return () => {
      observer.disconnect();
      window.removeEventListener("resize", measure);
    };
  }, [element, isActive]);
  return element && isActive ? box : null;
}
