import { useCallback, useEffect, useRef, useState } from "react";
import { ApiError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { loadEarlierExceptions, type CheckException } from "./transport";

/** Loads the exceptions older than the page the check came with, one page at a time. */
export function useEarlierExceptions(
  checkId: string,
  firstCursor: string | null,
  onAccessError: (failure: ApiError) => void,
) {
  const [older, setOlder] = useState<CheckException[]>([]);
  const [cursor, setCursor] = useState(firstCursor);
  const [loading, setLoading] = useState(false);
  const [failed, setFailed] = useState(false);
  const reading = useRef<AbortController | null>(null);
  useEffect(() => () => reading.current?.abort(), []);
  const load = useCallback(() => {
    if (!cursor || reading.current) return;
    const controller = new AbortController();
    reading.current = controller;
    setLoading(true);
    setFailed(false);
    loadEarlierExceptions(checkId, cursor, withRequestTimeout(controller.signal)).then((page) => {
      if (controller.signal.aborted) return;
      setOlder((current) => [...current, ...page.earlier]);
      setCursor(page.nextBefore);
    }, (failure: unknown) => {
      if (controller.signal.aborted) return;
      if (failure instanceof ApiError && [401, 403, 404].includes(failure.status)) onAccessError(failure);
      else setFailed(true);
    }).finally(() => {
      if (reading.current === controller) reading.current = null;
      setLoading(false);
    });
  }, [checkId, cursor, onAccessError]);
  return { older, hasMore: cursor !== null, loading, failed, load };
}
