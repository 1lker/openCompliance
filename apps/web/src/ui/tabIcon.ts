import { useEffect } from "react";

/**
 * Shows `src` as the browser tab's icon while the calling screen is open: a workspace's logo icon in the app, an
 * organisation's favicon on its public Trust Center page. The product's own icons (index.html) step aside meanwhile,
 * because a browser picks among every icon the page names and not the newest one, and come back when the screen
 * closes, when `src` is withdrawn, and when the image cannot be read.
 */
export function useTabIcon(src: string | undefined) {
  useEffect(() => {
    if (!src) return;
    let restore: (() => void) | undefined;
    const probe = new Image();
    probe.onload = () => {
      const replaced = [...document.head.querySelectorAll<HTMLLinkElement>('link[rel="icon"]')];
      const link = document.createElement("link");
      link.rel = "icon";
      link.href = src;
      replaced.forEach((icon) => icon.remove());
      document.head.append(link);
      restore = () => {
        link.remove();
        document.head.append(...replaced);
      };
    };
    probe.src = src;
    return () => {
      probe.onload = null;
      restore?.();
    };
  }, [src]);
}
