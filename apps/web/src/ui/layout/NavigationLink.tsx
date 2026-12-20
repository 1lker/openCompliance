import { embeddedHref } from "../../routes/embedded";
import { useShellPageContext } from "./PageContext";
import { useAppShellMobile } from "@astryxdesign/core/AppShell";
import { LinkProvider } from "@astryxdesign/core/Link";
import { useSideNavRenderMode } from "@astryxdesign/core/SideNav";
import { useTopNavRenderMode } from "@astryxdesign/core/TopNav";
import {
  type AnchorHTMLAttributes,
  type MouseEvent,
  type ReactNode,
  type Ref,
} from "react";

type NavigationLinkProps = AnchorHTMLAttributes<HTMLAnchorElement> & {
  ref?: Ref<HTMLAnchorElement>;
  /** Supplied by Astryx's SafeLink wrapper alongside `href`; stripped before reaching DOM `<a>`. */
  to?: unknown;
};

/**
 * Runs `callback` once the click event finishes its bubble phase on `document` (after `App.tsx`'s
 * workspace document click listener has run) if and only if that listener — or another
 * bubble-phase handler — called `preventDefault()` on this exact native click event.
 * Attaching to `document` rather than `window` keeps `callback` strictly between `App.tsx`'s
 * `document` router and any `window` bubble observers.
 */
export function afterClickHandled(
  event: MouseEvent,
  callback: () => void,
): void {
  if (event.defaultPrevented || typeof document === "undefined" || typeof window === "undefined") return;
  const nativeEvent = event.nativeEvent;
  let active = true;
  const cleanup = () => {
    if (!active) return;
    active = false;
    document.removeEventListener("click", onDocumentClick);
    window.clearTimeout(timer);
  };
  const onDocumentClick = (docEvent: globalThis.MouseEvent) => {
    if (docEvent !== nativeEvent) return;
    cleanup();
    if (docEvent.defaultPrevented) callback();
  };
  const timer = window.setTimeout(cleanup, 0);
  document.addEventListener("click", onDocumentClick);
}

/**
 * Anchor component provided through Astryx's `LinkProvider`.
 * Does not route clicks itself — `App.tsx`'s document click listener is the single workspace
 * router for both page and portalled-layer links. Beyond rendering `<a>`, it closes Astryx's
 * `MobileNav` drawer when an unhandled unmodified in-app link inside `MobileNav` is routed by the
 * document listener, while leaving the drawer open on modified clicks or browser-handled links.
 */
function NavigationLink({ onClick, to: _to, ref, ...props }: NavigationLinkProps) {
  const { isMobileNavOpen, mobileNavId, closeMobileNav } = useAppShellMobile();
  const sideNavRenderMode = useSideNavRenderMode();
  const topNavRenderMode = useTopNavRenderMode();
  const isInMobileNavContext =
    topNavRenderMode === "drawer"
    || sideNavRenderMode === "drawer"
    || sideNavRenderMode === "drawer-content";

  const handleClick = (event: MouseEvent<HTMLAnchorElement>) => {
    const wasPrevented = event.defaultPrevented;
    onClick?.(event);
    if (
      wasPrevented
      || event.defaultPrevented
      || !isMobileNavOpen
      || !event.currentTarget.hasAttribute("href")
    ) {
      return;
    }
    const inMobileNav =
      isInMobileNavContext
      || (mobileNavId !== undefined && event.currentTarget.closest("dialog")?.id === mobileNavId);
    if (!inMobileNav) return;
    afterClickHandled(event, closeMobileNav);
  };
  const shell = useShellPageContext();
  if (shell?.embedded && props.href && !props.download && !props.href.startsWith("#")) {
    const href = embeddedHref(props.href);
    if (!href) return null;
    return <a {...props} href={href} target="_self" ref={ref} onClick={handleClick} />;
  }
  return <a {...props} ref={ref} onClick={handleClick} />;
}

/** Keep native download behaviour when an Astryx button renders a file link. */
export function DownloadAnchor(props: NavigationLinkProps) {
  return <NavigationLink {...props} download />;
}

/**
 * Provides `NavigationLink` through Astryx's `LinkProvider` for every Astryx link component in the
 * workspace subtree (`Link`, `Button`, `DropdownMenuItem`, `ListItem`, `SideNavItem`,
 * `SideNavHeading`, `BreadcrumbItem`, `Pagination`).
 */
export function NavigationLinkProvider({ children }: { children?: ReactNode }) {
  return <LinkProvider component={NavigationLink}>{children}</LinkProvider>;
}
