import { useCallback, useEffect, useRef, useState } from "react";

const REDUCED_MOTION_QUERY = "(prefers-reduced-motion: reduce)";
const SAVED_ROW_FALLBACK_MS = 2_500;
const UNSET_SCOPE = Symbol("unset-scope");

type SavedRowState = {
  id: string | number;
  seq: number;
  armedScope: string | number | null | undefined | typeof UNSET_SCOPE;
  expectedScope?: string | number | null;
};

function prefersReducedMotion(): boolean {
  return (
    typeof window !== "undefined"
    && typeof window.matchMedia === "function"
    && window.matchMedia(REDUCED_MOTION_QUERY).matches
  );
}

/**
 * Tracks a register row ID that was just saved or added so `RegisterTable` can play one brief
 * highlight (`data-oc-recently-saved="true"`, timed by Astryx's `--duration-slow` and
 * `--ease-standard` tokens in `src/ui/motion.css`). Automatically clears when the list scope
 * (`scopeKey`, e.g. filters/search/page) changes after saving (unless `expectedScopeKey` names an
 * expected post-save filter switch), when `prefers-reduced-motion: reduce` is enabled dynamically,
 * or after `SAVED_ROW_FALLBACK_MS` if the saved row never mounts in view.
 */
export function useRecentlySavedRow(scopeKey?: string | number | null): {
  recentlySavedRowId: string | number | null;
  markSaved: (id: string | number | null | undefined, expectedScopeKey?: string | number | null) => void;
  clearSaved: () => void;
} {
  const [state, setState] = useState<SavedRowState | null>(null);
  const seqRef = useRef(0);

  let activeState = state;
  if (activeState !== null) {
    if (activeState.armedScope === UNSET_SCOPE) {
      const bound: SavedRowState = {
        ...activeState,
        armedScope: scopeKey,
        expectedScope:
          activeState.expectedScope !== undefined && Object.is(scopeKey, activeState.expectedScope)
            ? undefined
            : activeState.expectedScope,
      };
      activeState = bound;
      setState(bound);
    } else if (!Object.is(activeState.armedScope, scopeKey)) {
      if (activeState.expectedScope !== undefined && Object.is(scopeKey, activeState.expectedScope)) {
        const nextState: SavedRowState = {
          ...activeState,
          armedScope: scopeKey,
          expectedScope: undefined,
        };
        activeState = nextState;
        setState(nextState);
      } else {
        activeState = null;
        setState(null);
      }
    }
  }

  const markSaved = useCallback(
    (id: string | number | null | undefined, expectedScopeKey?: string | number | null) => {
      if (id === null || id === undefined) return;
      if (prefersReducedMotion()) {
        setState(null);
        return;
      }
      seqRef.current += 1;
      setState({
        id,
        seq: seqRef.current,
        armedScope: UNSET_SCOPE,
        expectedScope: expectedScopeKey,
      });
    },
    [],
  );

  const clearSaved = useCallback(() => {
    setState(null);
  }, []);

  const activeSeq = activeState?.seq ?? 0;

  useEffect(() => {
    if (activeSeq === 0 || typeof window === "undefined") return;
    if (prefersReducedMotion()) {
      setState((current) => (current?.seq === activeSeq ? null : current));
      return;
    }

    const timeout = window.setTimeout(() => {
      setState((current) => (current?.seq === activeSeq ? null : current));
    }, SAVED_ROW_FALLBACK_MS);

    const mediaQuery =
      typeof window.matchMedia === "function" ? window.matchMedia(REDUCED_MOTION_QUERY) : null;
    const handleMotionChange = (event: MediaQueryListEvent) => {
      if (event.matches) {
        setState((current) => (current?.seq === activeSeq ? null : current));
      }
    };
    if (mediaQuery) {
      if (mediaQuery.matches) {
        setState((current) => (current?.seq === activeSeq ? null : current));
      }
      if (typeof mediaQuery.addEventListener === "function") {
        mediaQuery.addEventListener("change", handleMotionChange);
      }
    }

    return () => {
      window.clearTimeout(timeout);
      if (mediaQuery && typeof mediaQuery.removeEventListener === "function") {
        mediaQuery.removeEventListener("change", handleMotionChange);
      }
    };
  }, [activeSeq]);

  return {
    recentlySavedRowId: activeState?.id ?? null,
    markSaved,
    clearSaved,
  };
}
