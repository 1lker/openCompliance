import { useCallback, useEffect, useState } from "react";
import { parseStarterStep, STARTER_STEPS, starterSearch, type StarterOpenTarget, type StarterStep } from "./starterRoute";

const FIRST_STEP: StarterStep = "frameworks";

function resolveOpenTarget(target: StarterOpenTarget | undefined): StarterOpenTarget {
  if (target === "import" || target === "mappings") return target;
  if (target && STARTER_STEPS.includes(target)) return target;
  return FIRST_STEP;
}

/**
 * Whether the starter controls flow is open, and the step or mode it opened on. The flow is local state,
 * so opening and closing it change no address and never rebuild the screen behind it. A `starter` parameter
 * in the address is only an arrival link: it opens the flow once the session is verified and is then removed.
 */
export function useStarterFlow({
  isEnabled,
  search,
  isVerifying,
  requested = false,
  onRequestHandled,
  onNavigateSearch,
}: {
  /** False where the person cannot use the flow, so a link to it opens nothing. */
  isEnabled: boolean;
  search: string;
  /** True while the screen waits for the session to be verified; an arrival link waits with it. */
  isVerifying: boolean;
  /** A page-header button press the screen has not handled yet; waits for mount and clears once handled. */
  requested?: boolean;
  /** Called as soon as the screen consumes a pending header press. */
  onRequestHandled?: () => void;
  onNavigateSearch: (nextSearch: string, options?: { replace?: boolean; settled?: boolean }) => void;
}) {
  const [openOn, setOpenOn] = useState<StarterOpenTarget>();
  const arrival = parseStarterStep(search);

  useEffect(() => {
    if (!isEnabled || isVerifying || arrival === undefined) return;
    setOpenOn(arrival);
    onNavigateSearch(starterSearch(search), { replace: true, settled: true });
  }, [isEnabled, isVerifying, arrival, search, onNavigateSearch]);

  useEffect(() => {
    if (!requested || isVerifying) return;
    onRequestHandled?.();
    if (isEnabled) setOpenOn(FIRST_STEP);
  }, [isEnabled, isVerifying, requested, onRequestHandled]);

  const open = useCallback((target?: StarterOpenTarget) => setOpenOn(resolveOpenTarget(target)), []);
  const close = useCallback(() => setOpenOn(undefined), []);

  return {
    openOn,
    open,
    close,
  };
}
