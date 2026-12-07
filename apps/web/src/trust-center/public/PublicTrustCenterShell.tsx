import type { ReactNode } from "react";
import { PublicTrustCenterFrame } from "../../ui/layout";

/**
 * Standalone frame for the anonymous public Trust Center page (centered 960 px column,
 * zero internal workspace chrome).
 */
export function PublicTrustCenterShell({
  appearanceMenu,
  children,
}: {
  appearanceMenu?: ReactNode;
  children: ReactNode;
}) {
  return (
    <PublicTrustCenterFrame appearanceMenu={appearanceMenu}>
      {children}
    </PublicTrustCenterFrame>
  );
}
