import { useLayoutEffect, useRef, type RefObject } from "react";

/**
 * PREVIEW (shadcn catalog 09). When the page changes (`pageKey`, the view), the shell's content area plays one short
 * enter: the new page fades in and rises a few pixels (`oc-page-enter` in `motion.css`, `--duration-fast` and
 * `--ease-entrance`). Only a change of page plays it, never the first load, a tab, a filter or a record opening in a
 * peek, and `prefers-reduced-motion: reduce` turns it off with the rest of the motion. Runs before paint, so the new page
 * is never drawn once at full strength before it fades in.
 */
export function usePageEnter(pageKey: string | undefined, anchor: RefObject<HTMLElement | null>) {
  const previous = useRef(pageKey);
  useLayoutEffect(() => {
    if (previous.current === pageKey) return;
    previous.current = pageKey;
    // On a narrow screen the rail lives in a drawer outside the shell, so fall back to the shell itself.
    const shell = anchor.current?.closest(".signed-workspace") ?? document.querySelector(".signed-workspace");
    const main = shell?.querySelector<HTMLElement>("[role='main']");
    if (!main) return;
    if (window.matchMedia("(prefers-reduced-motion: reduce)").matches) return;
    main.removeAttribute("data-oc-page-enter");
    // Restarts the animation when the reader moves on before the last one finished.
    void main.offsetWidth;
    main.setAttribute("data-oc-page-enter", "true");
    const done = (event: AnimationEvent) => {
      if (event.animationName !== "oc-page-enter") return;
      main.removeAttribute("data-oc-page-enter");
      main.removeEventListener("animationend", done);
    };
    main.addEventListener("animationend", done);
    return () => main.removeEventListener("animationend", done);
  }, [pageKey, anchor]);
}
