/**
 * The narrowest a `wide` form drawer gets where the screen is wider than the drawer's mobile breakpoint, in rem.
 * It is the width the stepped "Add starter controls" drawer had before the drawers were unified: half of a 768 px
 * screen (384 px) cuts the record picker's tabs short ("Che…"), and 40rem holds them. tests/form-drawer.spec.ts
 * measures it.
 */
export const WIDE_DRAWER_MIN_WIDTH_REM = 40;
