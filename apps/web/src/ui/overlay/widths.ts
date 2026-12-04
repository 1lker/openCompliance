/**
 * Astryx's own default Drawer width in px (the `width` default in its Drawer doc). Astryx exports no token for
 * it, so a `wide` form drawer mirrors it here to never be narrower than a default one. tests/form-drawer.spec.ts
 * measures both drawers, so a different Astryx default fails there.
 */
export const DEFAULT_DRAWER_WIDTH = 400;
