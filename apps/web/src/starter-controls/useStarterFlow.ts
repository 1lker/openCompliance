import { useEffect, useRef, useState } from "react";
import { parseStarterStep, starterSearch, type StarterStep } from "./starterRoute";

const FIRST_STEP: StarterStep = "frameworks";

/**
 * Whether the starter controls flow is open, and the step it opened on. The flow is local state, so opening and
 * closing it change no address and never rebuild the screen behind it. A `starter` parameter in the address is
 * only an arrival link: it opens the flow once the session is verified and is then removed.
 */
export function useStarterFlow({ isEnabled, search, isVerifying, request = 0, onNavigateSearch }: {
  /** False where the person cannot use the flow, so a link to it opens nothing. */
  isEnabled: boolean;
  search: string;
  /** True while the screen waits for the session to be verified; an arrival link waits with it. */
  isVerifying: boolean;
  /** Counts presses of a page-header button; each new value opens the flow. */
  request?: number;
  onNavigateSearch: (nextSearch: string, options?: { replace?: boolean; settled?: boolean }) => void;
}) {
  const [openOn, setOpenOn] = useState<StarterStep>();
  const seenRequest = useRef(request);
  const arrival = parseStarterStep(search);

  useEffect(() => {
    if (!isEnabled || isVerifying || arrival === undefined) return;
    setOpenOn(arrival);
    onNavigateSearch(starterSearch(search), { replace: true, settled: true });
  }, [isEnabled, isVerifying, arrival, search, onNavigateSearch]);

  useEffect(() => {
    if (request === seenRequest.current) return;
    seenRequest.current = request;
    if (isEnabled) setOpenOn(FIRST_STEP);
  }, [isEnabled, request]);

  return {
    openOn,
    open: () => setOpenOn(FIRST_STEP),
    close: () => setOpenOn(undefined),
  };
}
