import { useCallback, useEffect, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { ControlApiError, ControlScopeError } from "../controls/transport";
import { bounded } from "../program-scope/useScopeRecords";
import {
  addEmailDomain, loadEmailDomains, removeEmailDomain, runEmailDomains, setEmailDomainSchedule,
  type EmailDomains,
} from "./transport";

export type EmailDomainsStatus = "loading" | "ready" | "error" | "unavailable";
export type Failure = { failed: true; message: string };

/** How often a run in progress is looked at until it ends. */
const RUN_POLL_MS = 3_000;

const refusals: Record<string, string> = {
  invalid_domain: "Enter a domain such as example.com, and selectors as plain names such as google. A parked domain has no selectors.",
  domain_already_listed: "This domain is already listed.",
  invalid_schedule_interval: "Enter a whole number of hours from 1 to 168.",
  no_domain_listed: "Add a domain first.",
  run_in_progress: "A run is already in progress.",
  not_found: "This domain is no longer listed.",
};
const GENERIC = "The change was not saved. Try again.";

export function isFailure<T>(result: T | Failure): result is Failure {
  return typeof result === "object" && result !== null && "failed" in result;
}

export function useEmailDomains(access: WorkspaceAccess, onAccessChange: (error?: ApiError) => void) {
  const [state, setState] = useState<EmailDomains>();
  const [status, setStatus] = useState<EmailDomainsStatus>("loading");
  const [busy, setBusy] = useState(false);
  const lifetime = useRef<AbortController | null>(null);

  const rejectScope = useCallback((failure: unknown) => {
    if (!(failure instanceof ControlScopeError)
      && !(failure instanceof ApiError && [401, 403].includes(failure.status))) return false;
    lifetime.current?.abort();
    setState(undefined);
    setStatus("unavailable");
    if (failure instanceof ApiError) onAccessChange(failure);
    return true;
  }, [onAccessChange]);

  const load = useCallback(async () => {
    const signal = lifetime.current?.signal;
    if (!signal || signal.aborted) return;
    try {
      const next = await loadEmailDomains(access, bounded(signal));
      if (signal.aborted) return;
      setState(next);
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

  const running = state?.schedule?.running === true;
  useEffect(() => {
    if (!running) return undefined;
    const timer = window.setInterval(() => void load(), RUN_POLL_MS);
    return () => window.clearInterval(timer);
  }, [running, load]);

  async function act(action: () => Promise<EmailDomains>): Promise<EmailDomains | Failure> {
    setBusy(true);
    try {
      const next = await action();
      setState(next);
      setStatus("ready");
      return next;
    } catch (failure) {
      if (rejectScope(failure)) return { failed: true, message: "" };
      const code = failure instanceof ControlApiError ? failure.code : undefined;
      return { failed: true, message: (code && refusals[code]) || GENERIC };
    } finally {
      setBusy(false);
    }
  }

  return {
    state,
    status,
    busy,
    reload: () => { setStatus("loading"); return load(); },
    add: (domain: { name: string; sendsMail: boolean; selectors: string[] }) => act(() => addEmailDomain(access, domain)),
    remove: (name: string) => act(() => removeEmailDomain(access, name)),
    setInterval: (hours: number) => act(() => setEmailDomainSchedule(access, hours)),
    run: () => act(() => runEmailDomains(access)),
  };
}
