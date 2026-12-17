import { useEffect } from "react";
import { setPublicAccent } from "../../appearance";
import { useTabIcon } from "../../ui/tabIcon";

/**
 * Applies a Trust Center's branding while its public page is open: the accent its organisation
 * chose, and its favicon (its own, else the icon made from its logo) in the browser tab. Both are
 * put back when the page closes.
 */
export function usePublicBranding(brandAccent: string | null, faviconUrl: string | null) {
  useEffect(() => {
    setPublicAccent(brandAccent);
    return () => setPublicAccent(null);
  }, [brandAccent]);

  useTabIcon(faviconUrl ?? undefined);
}
