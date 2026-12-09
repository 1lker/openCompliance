import { useCallback, useState } from "react";

/**
 * Tracks a register row ID that was just saved or added so `RegisterTable` can play one brief
 * highlight (`data-oc-recently-saved="true"`, timed by Astryx's `--duration-slow` and
 * `--ease-standard` tokens in `src/ui/motion.css`). Under `prefers-reduced-motion: reduce`,
 * `markSaved` clears immediately so nothing animates or lingers.
 */
export function useRecentlySavedRow() {
  const [recentlySavedRowId, setRecentlySavedRowId] = useState<string | number | null>(null);

  const markSaved = useCallback((id: string | number | null | undefined) => {
    if (id === null || id === undefined) return;
    if (
      typeof window !== "undefined"
      && typeof window.matchMedia === "function"
      && window.matchMedia("(prefers-reduced-motion: reduce)").matches
    ) {
      setRecentlySavedRowId(null);
      return;
    }
    setRecentlySavedRowId(id);
  }, []);

  const clearSaved = useCallback(() => {
    setRecentlySavedRowId(null);
  }, []);

  return { recentlySavedRowId, markSaved, clearSaved };
}
