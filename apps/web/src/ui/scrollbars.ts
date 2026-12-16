const REVEAL_MS = 800;

let installed = false;

/**
 * Marks an element with `data-oc-scrolling` while it scrolls, and for a moment after, so its scrollbar shows without the
 * pointer being over it (a wheel turn over a nested pane, a keyboard scroll, a jump to a record). `ui/ui.css` holds the
 * rule. Scroll events do not bubble, so one capturing listener on the document hears every scroller.
 */
export function revealScrollbarsWhileScrolling() {
  if (installed || typeof document === "undefined") return;
  installed = true;
  const timers = new WeakMap<Element, number>();
  document.addEventListener(
    "scroll",
    (event) => {
      const scroller = event.target === document ? document.documentElement : event.target;
      if (!(scroller instanceof Element)) return;
      const pending = timers.get(scroller);
      if (pending === undefined) {
        scroller.setAttribute("data-oc-scrolling", "");
      } else {
        window.clearTimeout(pending);
      }
      timers.set(
        scroller,
        window.setTimeout(() => {
          timers.delete(scroller);
          scroller.removeAttribute("data-oc-scrolling");
        }, REVEAL_MS),
      );
    },
    { capture: true, passive: true },
  );
}
