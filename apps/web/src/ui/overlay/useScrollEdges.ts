import { useCallback, useEffect, useState } from "react";

/**
 * Marks an overlay's scrolling body with where its content runs on (DESIGN.md 1.6, "Overlay chrome"):
 * `data-oc-scrolled` once it has scrolled from the top, and `data-oc-more` while content continues below.
 * `ui.css` (`.oc-overlay-body`) turns those into the hairlines under the header and above the footer, so a short
 * dialog or drawer draws no rules at all and a long one shows where its content passes under the pinned chrome.
 * Returns the ref callback for the body (the `LayoutContent`), composed with any other ref the caller passes.
 */
export function useScrollEdges(
  isActive: boolean,
  otherRef?: (el: HTMLDivElement | null) => void,
): (el: HTMLDivElement | null) => void {
  const [scrollEl, setScrollEl] = useState<HTMLDivElement | null>(null);

  // On touch, Astryx focuses the first field, which scrolls it into view, and then moves the focus to the title: the
  // overlay would open with its first label cut. It opens at its top unless a field below keeps the focus. An overlay
  // that opens at a certain part has to scroll there after this effect.
  useEffect(() => {
    if (scrollEl && isActive && !scrollEl.contains(document.activeElement)) scrollEl.scrollTop = 0;
  }, [scrollEl, isActive]);

  useEffect(() => {
    if (!scrollEl || !isActive) return;
    let frame = 0;
    const sync = () => {
      frame = 0;
      const scrolled = scrollEl.scrollTop > 0;
      const more = scrollEl.scrollTop + scrollEl.clientHeight < scrollEl.scrollHeight - 1;
      if ((scrollEl.dataset.ocScrolled === "true") !== scrolled) scrollEl.dataset.ocScrolled = String(scrolled);
      if ((scrollEl.dataset.ocMore === "true") !== more) scrollEl.dataset.ocMore = String(more);
    };
    const schedule = () => {
      if (frame === 0) frame = window.requestAnimationFrame(sync);
    };
    sync();
    scrollEl.addEventListener("scroll", schedule, { passive: true });
    const resizeObserver = typeof ResizeObserver !== "undefined" ? new ResizeObserver(schedule) : null;
    resizeObserver?.observe(scrollEl);
    for (const child of scrollEl.children) resizeObserver?.observe(child);
    // Content that mounts later (a loaded peek, a step of a stepped drawer) changes the height the observer watches.
    const mutationObserver = typeof MutationObserver !== "undefined"
      ? new MutationObserver(() => {
        for (const child of scrollEl.children) resizeObserver?.observe(child);
        schedule();
      })
      : null;
    mutationObserver?.observe(scrollEl, { childList: true });
    return () => {
      if (frame !== 0) window.cancelAnimationFrame(frame);
      scrollEl.removeEventListener("scroll", schedule);
      resizeObserver?.disconnect();
      mutationObserver?.disconnect();
    };
  }, [scrollEl, isActive]);

  return useCallback((el: HTMLDivElement | null) => {
    setScrollEl(el);
    otherRef?.(el);
  }, [otherRef]);
}
