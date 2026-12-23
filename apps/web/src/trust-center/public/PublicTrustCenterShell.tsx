import type { ComponentProps } from "react";
import { ComponentWords } from "../../i18n/ComponentWords";
import { PublicPortalFrame, PublicTrustCenterFrame } from "../../ui/layout";

/**
 * Standalone frame for a page beside the public Trust Center (a state without its content, an access grant, a policy
 * to acknowledge), with the design system's own words in the visitor's language.
 */
export function PublicTrustCenterShell(props: ComponentProps<typeof PublicTrustCenterFrame>) {
  return <ComponentWords><PublicTrustCenterFrame {...props} /></ComponentWords>;
}

/** The public Trust Center in the design its organisation chose, with the design system's own words in the visitor's language. */
export function PublicPortalShell(props: ComponentProps<typeof PublicPortalFrame>) {
  return <ComponentWords><PublicPortalFrame {...props} /></ComponentWords>;
}
