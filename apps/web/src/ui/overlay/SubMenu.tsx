import {
  DropdownMenuContext,
  DropdownMenuSubMenu,
  useDropdownMenuContext,
  type DropdownMenuSubMenuProps,
} from "@astryxdesign/core/DropdownMenu";
import { useMemo } from "react";

/**
 * Shared drill-in submenu wrapper around Astryx's `DropdownMenuSubMenu`.
 * Clears the parent menu's `menuLabel` on `DropdownMenuContext` so Astryx renders its
 * built-in short "Back" row on compact drill-in views instead of repeating a long parent
 * trigger label ("Back to …") that truncates on narrow viewports.
 */
export function SubMenu(props: DropdownMenuSubMenuProps) {
  const menuCtx = useDropdownMenuContext();
  const shortBackContext = useMemo(
    () => (menuCtx ? { ...menuCtx, menuLabel: undefined } : null),
    [menuCtx],
  );
  const subMenu = <DropdownMenuSubMenu {...props} />;
  if (!shortBackContext) return subMenu;
  return <DropdownMenuContext value={shortBackContext}>{subMenu}</DropdownMenuContext>;
}
