import { useCallback, useEffect, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { createRequestId } from "../audit-engagements/helpers";
import { ControlApiError, ControlScopeError } from "../controls/transport";
import { withRequestTimeout } from "../requestTimeout";
import { loadSigningKeys, rotateSigningKey, type SigningKeys } from "./transport";

export type KeysStatus = "loading" | "ready" | "error" | "unavailable";

const refusals: Record<string, string> = {
  handoff_signing_not_configured: "Signing is not set up on this server, so no key can be created.",
};
const GENERIC = "The key was not rotated. Try again.";

/** The workspace's handoff signing keys for operators, and the rotation. */
export function useSigningKeys(access: WorkspaceAccess, onAccessChange: (error?: ApiError) => void) {
  const [keys, setKeys] = useState<SigningKeys>();
  const [status, setStatus] = useState<KeysStatus>("loading");
  const [busy, setBusy] = useState(false);
  const lifetime = useRef<AbortController | null>(null);
  const request = useRef<string | undefined>(undefined);

  const rejectScope = useCallback((failure: unknown) => {
    if (!(failure instanceof ControlScopeError)
      && !(failure instanceof ApiError && [401, 403].includes(failure.status))) return false;
    lifetime.current?.abort();
    setKeys(undefined);
    setStatus("unavailable");
    if (failure instanceof ApiError) onAccessChange(failure);
    return true;
  }, [onAccessChange]);

  const load = useCallback(async () => {
    const signal = lifetime.current?.signal;
    if (!signal || signal.aborted) return;
    setStatus("loading");
    try {
      const loaded = await loadSigningKeys(access, withRequestTimeout(signal));
      if (signal.aborted) return;
      setKeys(loaded);
      setStatus("ready");
    } catch (failure) {
      if (signal.aborted || rejectScope(failure)) return;
      setStatus("error");
    }
  }, [access, rejectScope]);

  useEffect(() => {
    const controller = new AbortController();
    lifetime.current = controller;
    void load();
    return () => controller.abort();
  }, [load]);

  /** Rotates the key; a retry after a lost answer reuses the request ID, so it never rotates twice. Returns an error message, or nothing on success. */
  const rotate = useCallback(async (): Promise<string | undefined> => {
    request.current ??= createRequestId("rotate-key");
    setBusy(true);
    try {
      setKeys(await rotateSigningKey(access, request.current));
      request.current = undefined;
      return undefined;
    } catch (failure) {
      if (rejectScope(failure)) return "";
      const code = failure instanceof ControlApiError ? failure.code : undefined;
      return (code && refusals[code]) || GENERIC;
    } finally {
      setBusy(false);
    }
  }, [access, rejectScope]);

  const forgetRequest = useCallback(() => { request.current = undefined; }, []);

  const [loadingMore, setLoadingMore] = useState(false);
  const loadMore = useCallback(async () => {
    const signal = lifetime.current?.signal;
    const after = keys?.nextAfter;
    if (!signal || signal.aborted || !after) return;
    setLoadingMore(true);
    try {
      const page = await loadSigningKeys(access, withRequestTimeout(signal), after);
      if (signal.aborted) return;
      setKeys((current) => current && { ...page, keys: [...current.keys, ...page.keys] });
    } catch (failure) {
      if (signal.aborted || rejectScope(failure)) return;
      setStatus("error");
    } finally {
      if (!signal.aborted) setLoadingMore(false);
    }
  }, [access, keys?.nextAfter, rejectScope]);

  return { keys, status, busy, loadingMore, retry: load, loadMore, rotate, forgetRequest };
}
