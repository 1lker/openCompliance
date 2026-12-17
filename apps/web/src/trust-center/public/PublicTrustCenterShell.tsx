import type { ComponentProps } from "react";
import { PublicTrustCenterFrame } from "../../ui/layout";

/**
 * Standalone frame for the anonymous public Trust Center page (centered 960 px column,
 * zero internal workspace chrome).
 */
export function PublicTrustCenterShell(props: ComponentProps<typeof PublicTrustCenterFrame>) {
  return <PublicTrustCenterFrame {...props} />;
}
