import { createContext } from "react";

/**
 * Where content sits inside a read-only side panel (`PeekPanel`, `InfoDrawer`). `"root"`: directly on the panel's
 * tinted body, where a record's facts and each titled `PeekBlock` draw their own card. `"card"`: already inside one of
 * those cards, where nothing draws a second frame. `null`: not in a side panel.
 */
export type PanelSurface = "root" | "card" | null;

export const PanelSurfaceContext = createContext<PanelSurface>(null);
