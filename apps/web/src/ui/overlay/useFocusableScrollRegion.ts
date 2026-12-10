import { useEffect, useState } from "react";

const FOCUSABLE_SELECTOR = [
  "a[href]",
  "button:not([disabled])",
  "input:not([disabled]):not([type='hidden'])",
  "select:not([disabled])",
  "textarea:not([disabled])",
  "summary",
  "[contenteditable='true']",
  "[contenteditable='']",
  "[tabindex]:not([tabindex='-1'])",
].join(", ");

const SCROLLABLE_OVERFLOW = /^(auto|scroll)$/;

function isVisibleFocusable(element: HTMLElement): boolean {
  if (element.closest("[hidden], [aria-hidden='true'], [inert]")) return false;
  if (element.hasAttribute("tabindex") && element.tabIndex < 0) return false;
  const style = window.getComputedStyle(element);
  if (style.display === "none" || style.visibility === "hidden") return false;
  return element.getClientRects().length > 0;
}

function hasVisibleFocusableDescendant(container: HTMLElement): boolean {
  for (const candidate of container.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR)) {
    if (isVisibleFocusable(candidate)) return true;
  }
  return false;
}

function isScrollableElement(element: HTMLElement): boolean {
  const style = window.getComputedStyle(element);
  const canScrollY = SCROLLABLE_OVERFLOW.test(style.overflowY)
    && element.clientHeight > 0
    && element.scrollHeight > element.clientHeight + 1;
  const canScrollX = SCROLLABLE_OVERFLOW.test(style.overflowX)
    && element.clientWidth > 0
    && element.scrollWidth > element.clientWidth + 1;
  return canScrollY || canScrollX;
}

/**
 * Keeps an overlay's scrolling body reachable by keyboard (`tabindex="0"`) whenever its content
 * overflows without any visible focusable descendant (WCAG 2.1.1 / axe `scrollable-region-focusable`).
 */
export function useFocusableScrollRegion(isActive: boolean): {
  setScrollEl: (el: HTMLDivElement | null) => void;
  setBodyEl: (el: HTMLElement | null) => void;
} {
  const [scrollEl, setScrollEl] = useState<HTMLDivElement | null>(null);
  const [bodyEl, setBodyEl] = useState<HTMLElement | null>(null);

  useEffect(() => {
    if (!scrollEl || !isActive) {
      scrollEl?.removeAttribute("tabindex");
      return;
    }

    const syncFocusable = () => {
      const shouldBeFocusable = isScrollableElement(scrollEl) && !hasVisibleFocusableDescendant(scrollEl);
      if (shouldBeFocusable) {
        if (scrollEl.getAttribute("tabindex") !== "0") scrollEl.setAttribute("tabindex", "0");
      } else if (scrollEl.hasAttribute("tabindex")) {
        scrollEl.removeAttribute("tabindex");
      }
    };

    syncFocusable();
    const frame = window.requestAnimationFrame(syncFocusable);

    const mutationObserver = typeof MutationObserver !== "undefined"
      ? new MutationObserver((records) => {
        if (records.every((record) => record.type === "attributes" && record.target === scrollEl && record.attributeName === "tabindex")) {
          return;
        }
        syncFocusable();
      })
      : null;
    mutationObserver?.observe(scrollEl, {
      childList: true,
      subtree: true,
      attributes: true,
      attributeFilter: ["disabled", "tabindex", "href", "hidden", "aria-hidden", "inert", "contenteditable", "type"],
    });

    const resizeObserver = typeof ResizeObserver !== "undefined" ? new ResizeObserver(syncFocusable) : null;
    resizeObserver?.observe(scrollEl);
    if (bodyEl) resizeObserver?.observe(bodyEl);

    window.addEventListener("resize", syncFocusable);
    return () => {
      window.cancelAnimationFrame(frame);
      mutationObserver?.disconnect();
      resizeObserver?.disconnect();
      window.removeEventListener("resize", syncFocusable);
    };
  }, [bodyEl, isActive, scrollEl]);

  return { setScrollEl, setBodyEl };
}
