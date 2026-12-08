import { useCallback, useRef } from "react";
import { createRequestId } from "../shared/requestId";

/** Keeps a `valid_id` `requestId` stable across identical retries and rotates it on payload changes. */
export function useStableRequestId(normalizedKey: string) {
  const ref = useRef<{ key: string; requestId: string } | undefined>(undefined);

  const getRequestId = useCallback(
    (prefix: string) => {
      if (ref.current && ref.current.key === normalizedKey) {
        return ref.current.requestId;
      }
      const next = createRequestId(prefix);
      ref.current = { key: normalizedKey, requestId: next };
      return next;
    },
    [normalizedKey],
  );

  const rotateRequestId = useCallback(() => {
    ref.current = undefined;
  }, []);

  return { getRequestId, rotateRequestId };
}
