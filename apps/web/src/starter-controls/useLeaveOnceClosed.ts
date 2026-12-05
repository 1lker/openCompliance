import { useEffect, useState, type MouseEvent } from "react";
import { resolveInternalNavigationTarget } from "../workspace-session/selectors";

/**
 * Takes a link out of the starter flow in two steps: the flow closes first, then the page changes. A page change
 * in the same click removes the screen while the drawer is still open, and the toast that the closing flow raises
 * goes with it. Returns the link's click handler; a click that opens a new tab or leaves the site is left alone.
 */
export function useLeaveOnceClosed({ isOpen, close, onNavigateSearch }: {
  isOpen: boolean;
  close: () => void;
  onNavigateSearch: (nextSearch: string) => void;
}) {
  const [destination, setDestination] = useState<string>();

  useEffect(() => {
    if (isOpen || destination === undefined) return;
    setDestination(undefined);
    onNavigateSearch(destination);
  }, [isOpen, destination, onNavigateSearch]);

  return (event: MouseEvent) => {
    const target = resolveInternalNavigationTarget(event, window.location.origin);
    if (!target) return;
    event.preventDefault();
    setDestination(target.search);
    close();
  };
}
