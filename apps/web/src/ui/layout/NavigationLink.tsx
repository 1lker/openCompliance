import { useAppShellMobile } from "@astryxdesign/core/AppShell";
import { LinkProvider } from "@astryxdesign/core/Link";
import { useSideNavRenderMode } from "@astryxdesign/core/SideNav";
import { useTopNavRenderMode } from "@astryxdesign/core/TopNav";
import {
  createContext,
  useCallback,
  useContext,
  useRef,
  type AnchorHTMLAttributes,
  type MouseEvent,
  type ReactNode,
  type Ref,
} from "react";

type NavigationClickHandler = (event: MouseEvent) => void;

const NavigationClickContext = createContext<NavigationClickHandler | undefined>(undefined);

type NavigationLinkProps = AnchorHTMLAttributes<HTMLAnchorElement> & {
  ref?: Ref<HTMLAnchorElement>;
  /** Supplied by Astryx's SafeLink wrapper alongside `href`; stripped before reaching DOM `<a>`. */
  to?: unknown;
};

/**
 * Router-aware anchor component provided through Astryx's `LinkProvider`.
 * Runs any component-level `onClick` first, then forwards unhandled clicks on live anchors to the
 * enclosing `NavigationRoot` handler so links inside portalled layers (peeks, drawers, dialogs,
 * menus, and the mobile navigation drawer) route inside the app without a document reload.
 * Closes the Astryx mobile navigation drawer when an unmodified in-app click inside it is handled
 * here, while leaving the drawer open on modified clicks or browser-handled links.
 */
function NavigationLink({ onClick, to: _to, ref, ...props }: NavigationLinkProps) {
  const onNavigate = useContext(NavigationClickContext);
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
    if (!event.defaultPrevented && event.currentTarget.hasAttribute("href")) {
      onNavigate?.(event);
      if (!wasPrevented && event.defaultPrevented && isMobileNavOpen) {
        const inMobileNav =
          isInMobileNavContext
          || (mobileNavId !== undefined && event.currentTarget.closest("dialog")?.id === mobileNavId);
        if (inMobileNav) closeMobileNav();
      }
    }
  };
  return <a {...props} ref={ref} onClick={handleClick} />;
}

/** Active in-app link click handler from the nearest `NavigationRoot` (used by `useActionToast`). */
export function useNavigationClick(): NavigationClickHandler | undefined {
  return useContext(NavigationClickContext);
}

/**
 * Provides `NavigationLink` through Astryx's `LinkProvider` for every Astryx link component in the
 * subtree (`Link`, `Button`, `DropdownMenuItem`, `ListItem`, `SideNavItem`, `SideNavHeading`,
 * `BreadcrumbItem`, `Pagination`), composing cleanly when `NavigationRoot` instances are nested.
 */
export function NavigationLinkProvider({
  onNavigate,
  children,
}: {
  onNavigate?: NavigationClickHandler;
  children?: ReactNode;
}) {
  const parentNavigate = useContext(NavigationClickContext);
  const ownRef = useRef(onNavigate);
  ownRef.current = onNavigate;
  const parentRef = useRef(parentNavigate);
  parentRef.current = parentNavigate;

  const handleNavigate = useCallback((event: MouseEvent) => {
    ownRef.current?.(event);
    if (!event.defaultPrevented) {
      parentRef.current?.(event);
    }
  }, []);

  return (
    <NavigationClickContext.Provider value={handleNavigate}>
      <LinkProvider component={NavigationLink}>
        {children}
      </LinkProvider>
    </NavigationClickContext.Provider>
  );
}
