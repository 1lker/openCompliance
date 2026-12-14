/**
 * Theme change motion (DESIGN.md Motion, "Theme change"): a change of mode or accent reveals the new theme in a circle
 * that grows from the point the reader last pressed, through the View Transitions API. The keyframes live in
 * `src/ui/motion.css` and read Astryx's duration and easing tokens.
 *
 * The change is instant where the browser has no `document.startViewTransition`, under
 * `prefers-reduced-motion: reduce`, and while the document is hidden. `commit` always runs exactly once.
 */

/** How long a press stays the reveal's origin. A keyboard change after that grows from the middle of the window. */
const POINTER_ORIGIN_MAX_AGE_MS = 1500;
const ORIGIN_X = "--oc-theme-reveal-x";
const ORIGIN_Y = "--oc-theme-reveal-y";
const RADIUS = "--oc-theme-reveal-radius";
/** Set on `<html>` while a theme reveal runs, so `motion.css` animates only this transition. */
export const THEME_TRANSITION_ATTRIBUTE = "data-oc-theme-transition";

type ViewTransitionLike = { finished: Promise<unknown> };
type StartViewTransition = (update: () => void) => ViewTransitionLike;

let lastPress: { x: number; y: number; at: number } | null = null;
let listening = false;
let running: ViewTransitionLike | null = null;

function rememberPress(event: PointerEvent) {
  if (!event.isPrimary) return;
  lastPress = { x: event.clientX, y: event.clientY, at: performance.now() };
}

/** Starts remembering where the reader presses; the theme menus call it once, so the first change already has an origin. */
export function watchThemeRevealOrigin() {
  if (listening || typeof window === "undefined") return;
  listening = true;
  window.addEventListener("pointerdown", rememberPress, { capture: true, passive: true });
}

function prefersReducedMotion(): boolean {
  return typeof window.matchMedia === "function" && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
}

function revealOrigin(): { x: number; y: number } {
  const width = window.innerWidth;
  const height = window.innerHeight;
  if (lastPress && performance.now() - lastPress.at <= POINTER_ORIGIN_MAX_AGE_MS) {
    return { x: Math.min(Math.max(lastPress.x, 0), width), y: Math.min(Math.max(lastPress.y, 0), height) };
  }
  return { x: width / 2, y: height / 2 };
}

/**
 * Runs `commit` (which writes the new theme to the document and renders it) inside a circular reveal.
 * `commit` receives `true` when it runs inside the transition's update callback, where React must render synchronously
 * (`flushSync`) so the new snapshot holds the new theme.
 */
export function startThemeTransition(commit: (inTransition: boolean) => void) {
  if (typeof document === "undefined") {
    commit(false);
    return;
  }
  const start = (document as Document & { startViewTransition?: StartViewTransition }).startViewTransition;
  if (typeof start !== "function" || prefersReducedMotion() || document.visibilityState === "hidden" || running) {
    commit(false);
    return;
  }

  const root = document.documentElement;
  const { x, y } = revealOrigin();
  // The circle must reach the farthest corner of the window from its origin.
  const radius = Math.hypot(Math.max(x, window.innerWidth - x), Math.max(y, window.innerHeight - y));
  root.style.setProperty(ORIGIN_X, `${x}px`);
  root.style.setProperty(ORIGIN_Y, `${y}px`);
  root.style.setProperty(RADIUS, `${Math.ceil(radius)}px`);
  root.setAttribute(THEME_TRANSITION_ATTRIBUTE, "true");

  let committed = false;
  const update = () => {
    committed = true;
    commit(true);
  };
  const clear = () => {
    running = null;
    root.removeAttribute(THEME_TRANSITION_ATTRIBUTE);
    root.style.removeProperty(ORIGIN_X);
    root.style.removeProperty(ORIGIN_Y);
    root.style.removeProperty(RADIUS);
  };

  let transition: ViewTransitionLike;
  try {
    transition = start.call(document, update);
  } catch {
    clear();
    if (!committed) commit(false);
    return;
  }
  running = transition;
  transition.finished.then(clear, () => {
    clear();
    // A transition the browser skipped before its update ran still has to apply the theme.
    if (!committed) commit(false);
  });
}
