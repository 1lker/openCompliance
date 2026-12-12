import { createContext, useCallback, useContext, useLayoutEffect, useMemo, useState, type ReactNode } from "react";

type RailInnerSidebarController = {
  reportShown: () => () => void;
  reportHidden: () => () => void;
};

const RailInnerSidebarContext = createContext<RailInnerSidebarController | null>(null);

/** Tracks what mounted desktop screens report about inner-sidebar presence. */
export function useRailInnerSidebarState() {
  const [counts, setCounts] = useState({ shown: 0, hidden: 0 });
  const reportShown = useCallback(() => {
    setCounts((current) => ({ ...current, shown: current.shown + 1 }));
    return () => {
      setCounts((current) => ({ ...current, shown: Math.max(0, current.shown - 1) }));
    };
  }, []);
  const reportHidden = useCallback(() => {
    setCounts((current) => ({ ...current, hidden: current.hidden + 1 }));
    return () => {
      setCounts((current) => ({ ...current, hidden: Math.max(0, current.hidden - 1) }));
    };
  }, []);
  const controller = useMemo<RailInnerSidebarController>(
    () => ({ reportShown, reportHidden }),
    [reportShown, reportHidden],
  );
  return {
    reportedShown: counts.shown > 0,
    reportedHidden: counts.hidden > 0,
    controller,
  };
}

export function RailInnerSidebarProvider({
  controller,
  children,
}: {
  controller: RailInnerSidebarController;
  children: ReactNode;
}) {
  return (
    <RailInnerSidebarContext.Provider value={controller}>
      {children}
    </RailInnerSidebarContext.Provider>
  );
}

/**
 * Reports whether the mounted screen shows a desktop inner sidebar:
 * - `true`: an inner sidebar is on screen;
 * - `false`: this screen has settled with no inner sidebar (drops any route prediction);
 * - `undefined`: still pending or deferring to a nested child screen (keeps any route prediction).
 */
export function useReportInnerSidebar(state: boolean | undefined) {
  const controller = useContext(RailInnerSidebarContext);
  useLayoutEffect(() => {
    if (state === undefined || !controller) return;
    return state ? controller.reportShown() : controller.reportHidden();
  }, [state, controller]);
}

/** Marks a terminal fallback or not-found screen as rendering no inner sidebar. */
export function NoInnerSidebar() {
  useReportInnerSidebar(false);
  return null;
}
