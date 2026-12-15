import { useLayoutEffect, type RefObject } from "react";

/**
 * While a side peek is open beside a page (not covering it: from 1024 px, outside the Settings pane), the page's
 * centred column moves left by the peek's width, as far as the column fits without narrowing, so the list it was opened
 * from stays readable beside it (DESIGN.md 1.3). The peek tells the page through two values on the root element:
 * `data-oc-peek-open` and `--oc-peek-overlap`, the peek's width. `page.css` turns them into the page frame's end padding;
 * the column never narrows, so a page that has no room to spare does not move.
 */
export function usePeekReservesPage(isActive: boolean, dialogRef: RefObject<HTMLElement | null>): void {
  useLayoutEffect(() => {
    if (!isActive || typeof document === "undefined") return;
    const root = document.documentElement;
    let frame = 0;
    let observer: ResizeObserver | undefined;
    // offsetWidth ignores the slide-in transform, so the page moves once, to where the peek will end.
    const measure = (dialog: HTMLElement) => {
      root.style.setProperty("--oc-peek-overlap", `${dialog.offsetWidth}px`);
      root.dataset.ocPeekOpen = "true";
    };
    const attach = () => {
      const dialog = dialogRef.current;
      if (!dialog) {
        frame = requestAnimationFrame(attach);
        return;
      }
      measure(dialog);
      observer = new ResizeObserver(() => measure(dialog));
      observer.observe(dialog);
    };
    attach();
    return () => {
      cancelAnimationFrame(frame);
      observer?.disconnect();
      delete root.dataset.ocPeekOpen;
      root.style.removeProperty("--oc-peek-overlap");
    };
  }, [isActive, dialogRef]);
}
