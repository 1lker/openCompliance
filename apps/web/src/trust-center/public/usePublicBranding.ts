import { useEffect } from "react";
import { setPublicAccent } from "../../appearance";

/**
 * Applies a Trust Center's branding while its public page is open: the accent its organisation
 * chose, and its favicon in the browser tab. Both are put back when the page closes.
 */
export function usePublicBranding(brandAccent: string | null, faviconUrl: string | null) {
  useEffect(() => {
    setPublicAccent(brandAccent);
    return () => setPublicAccent(null);
  }, [brandAccent]);

  useEffect(() => {
    if (!faviconUrl) return;
    const link = document.createElement("link");
    link.rel = "icon";
    link.href = faviconUrl;
    link.dataset.trustCenterFavicon = "";
    // The server's page may already name the same favicon; the newest link is the one browsers use.
    document.head.querySelectorAll("link[data-trust-center-favicon]").forEach((old) => old.remove());
    document.head.append(link);
    return () => link.remove();
  }, [faviconUrl]);
}
