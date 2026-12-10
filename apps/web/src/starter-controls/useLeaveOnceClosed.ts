import { useEffect, useRef, useState, type MouseEvent } from "react";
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
  const pending = useRef<string | undefined>(undefined);
  const navigate = useRef(onNavigateSearch);
  navigate.current = onNavigateSearch;

  useEffect(() => {
    if (isOpen || destination === undefined) return;
    pending.current = undefined;
    setDestination(undefined);
    navigate.current(destination);
  }, [isOpen, destination]);

  // Callers that unmount the drawer as soon as it closes never re-render with `isOpen = false`;
  // follow the chosen link once the unmounting drawer has returned the toast layer to the root.
  useEffect(() => () => {
    const next = pending.current;
    if (next === undefined) return;
    pending.current = undefined;
    window.setTimeout(() => navigate.current(next), 0);
  }, []);

  return (event: MouseEvent) => {
    const target = resolveInternalNavigationTarget(event, window.location.origin);
    if (!target) return;
    event.preventDefault();
    pending.current = target.search;
    setDestination(target.search);
    close();
  };
}
