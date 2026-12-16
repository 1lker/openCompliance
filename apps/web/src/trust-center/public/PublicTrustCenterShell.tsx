import type { ReactNode } from "react";
import { PublicTrustCenterFrame } from "../../ui/layout";

/**
 * Standalone frame for the anonymous public Trust Center page (centered 960 px column,
 * zero internal workspace chrome).
 */
export function PublicTrustCenterShell({
  logo,
  appearanceMenu,
  pageHeader,
  notice,
  children,
}: {
  logo?: { src: string; name: string };
  appearanceMenu?: ReactNode;
  pageHeader?: ReactNode;
  notice?: ReactNode;
  children?: ReactNode;
}) {
  return (
    <PublicTrustCenterFrame
      logo={logo}
      appearanceMenu={appearanceMenu}
      pageHeader={pageHeader}
      notice={notice}
    >
      {children}
    </PublicTrustCenterFrame>
  );
}
