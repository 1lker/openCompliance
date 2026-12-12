import { createContext, useCallback, useContext, useLayoutEffect, useMemo, useState, type ReactNode } from "react";

type RailInnerSidebarController = {
  register: () => () => void;
};

const RailInnerSidebarContext = createContext<RailInnerSidebarController | null>(null);

/** Tracks whether any mounted desktop `InnerNavLayout` currently shows an inner sidebar. */
export function useRailInnerSidebarState() {
  const [count, setCount] = useState(0);
  const register = useCallback(() => {
    setCount((current) => current + 1);
    return () => {
      setCount((current) => Math.max(0, current - 1));
    };
  }, []);
  const controller = useMemo<RailInnerSidebarController>(() => ({ register }), [register]);
  return { hasInnerSidebar: count > 0, controller };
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

/** Reports to the workspace shell that a desktop inner sidebar is currently shown. */
export function useReportInnerSidebar(active: boolean) {
  const controller = useContext(RailInnerSidebarContext);
  useLayoutEffect(() => {
    if (!active || !controller) return;
    return controller.register();
  }, [active, controller]);
}
