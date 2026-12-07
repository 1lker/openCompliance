import { createContext, useContext, type ReactNode } from "react";

const PublicAppearanceContext = createContext<ReactNode>(null);

/** Exposes the app's AppearanceMenu to standalone public routes mounted outside the workspace shell. */
export function PublicAppearanceProvider({ menu, children }: { menu: ReactNode; children: ReactNode }) {
  return <PublicAppearanceContext.Provider value={menu}>{children}</PublicAppearanceContext.Provider>;
}

/** The AppearanceMenu provided by `App.tsx` for standalone public routes such as the Trust Center. */
export function usePublicAppearanceMenu(): ReactNode {
  return useContext(PublicAppearanceContext);
}
