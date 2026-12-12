import { createContext, useContext, useLayoutEffect, useMemo, type ReactNode } from "react";
import { PublicThemeMenu, setPublicRouteActive, usePublicTheme } from "../appearance";

const PublicAppearanceContext = createContext<ReactNode>(null);

/**
 * Exposes a calm Light/Dark/System theme menu to standalone public routes mounted outside the
 * workspace shell and switches the active theme state to the public default (`system`, monochrome)
 * without altering the user's internal workspace appearance preference.
 */
export function PublicAppearanceProvider({ menu: _menu, children }: { menu: ReactNode; children: ReactNode }) {
  const { mode, setMode } = usePublicTheme();

  useLayoutEffect(() => {
    setPublicRouteActive(true);
    return () => {
      setPublicRouteActive(false);
    };
  }, []);

  const publicThemeMenu = useMemo(
    () => <PublicThemeMenu mode={mode} onChange={setMode} />,
    [mode, setMode],
  );

  return <PublicAppearanceContext.Provider value={publicThemeMenu}>{children}</PublicAppearanceContext.Provider>;
}

/** The calm Theme menu provided for standalone public routes such as the Trust Center. */
export function usePublicAppearanceMenu(): ReactNode {
  return useContext(PublicAppearanceContext);
}
