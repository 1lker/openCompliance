import { createContext, useContext, useLayoutEffect, type ReactNode } from "react";
import { createPortal } from "react-dom";

/**
 * The place in the workspace shell's top row that holds the current page's breadcrumb trail, after the workspace's
 * name. `undefined` outside the workspace shell (a public or sign-in page), `null` until the row has mounted.
 */
export const TopBarTrailSlotContext = createContext<HTMLElement | null | undefined>(undefined);

/**
 * The place in the same row that holds the way back to where the user came from (`ArrivalBackLink`), before the
 * workspace's name. `undefined` outside the workspace shell, `null` until the row has mounted.
 */
export const TopBarBackSlotContext = createContext<HTMLElement | null | undefined>(undefined);

/** A register whose heading repeats the shell section keeps its link in the heading. */
export const TopBarSection = createContext<{ label?: string; href?: string }>({});

/** Where this page's header draws its trail: the shell's slot, or `undefined` for the line above the title. */
const TrailTargetContext = createContext<HTMLElement | null | undefined>(undefined);

/** Set by `Page` around its header: only the shell's own page hands its trail to the top row. */
export function TrailTargetProvider({ target, children }: { target: HTMLElement | null | undefined; children: ReactNode }) {
  return <TrailTargetContext.Provider value={target}>{children}</TrailTargetContext.Provider>;
}

/** True when the page's trail is drawn in the shell's top row and not above the title. */
export function useIsTrailInTopBar(): boolean {
  return useContext(TrailTargetContext) !== undefined;
}

/**
 * The page's breadcrumb trail. In the workspace shell it is drawn in the top row, after the workspace's name, the same
 * on every page; anywhere else (a page in a dialog or a pane, a page outside the shell) it stays above the title.
 */
export function TopBarTrail({ children }: { children: ReactNode }) {
  const target = useContext(TrailTargetContext);
  if (target === undefined) return <>{children}</>;
  return target ? createPortal(children, target) : null;
}

/**
 * The page's way back to where the user came from. In the workspace shell it is drawn in the top row with the trail,
 * never above the title; a page in a dialog or a pane, and a page outside the shell, keeps it above its title.
 */
export function TopBarBack({ children }: { children: ReactNode }) {
  const trailTarget = useContext(TrailTargetContext);
  const slot = useContext(TopBarBackSlotContext);
  if (trailTarget === undefined || slot === undefined) return <>{children}</>;
  return slot ? createPortal(children, slot) : null;
}

/** Fit the label in the actual language and font, including any trailing menu.
 * The shell's sidebar always offers the full path, even on the narrowest phone. */
export function useRegisterTrail(slot: HTMLElement | null) {
  useLayoutEffect(() => {
    const bar = slot?.closest<HTMLElement>(".oc-inset-header");
    if (!slot || !bar) return;
    const fit = () => {
      const heading = slot.querySelector<HTMLElement>(".oc-register-heading");
      if (!heading) {
        delete bar.dataset.registerTrail;
        return;
      }
      const hasParent = !heading.dataset.sameSection && bar.querySelector(".oc-inset-crumb");
      const modes = hasParent ? ["full", "home", "parent"] : ["full", "home"];
      const end = bar.getBoundingClientRect().right - parseFloat(getComputedStyle(bar).paddingRight);
      for (const mode of modes) {
        bar.dataset.registerTrail = mode;
        if (slot.getBoundingClientRect().right <= end) return;
      }
      bar.dataset.registerTrail = "title";
    };
    fit();
    const resize = new ResizeObserver(fit);
    resize.observe(bar);
    const changes = new MutationObserver(fit);
    changes.observe(bar, { subtree: true, childList: true, characterData: true });
    document.fonts.addEventListener("loadingdone", fit);
    return () => {
      resize.disconnect();
      changes.disconnect();
      document.fonts.removeEventListener("loadingdone", fit);
      delete bar.dataset.registerTrail;
    };
  }, [slot]);
}
