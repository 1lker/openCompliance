import { useCallback, useLayoutEffect, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { ControlApiError, ControlScopeError } from "../controls/transport";
import type { ScopePage } from "../program-scope/transport";
import { bounded } from "../program-scope/useScopeRecords";
import { acknowledgePolicy, listAssignedPolicies, readAssignedPolicy, type AssignedPolicy, type Assignment } from "./transport";

type Page = ScopePage<Assignment>;
type Target = { assignment: Assignment; digest?: string };
type Screen = { kind: "loading" | "error" | "unavailable" }
  | { kind: "list"; page: Page; notice?: string }
  | { kind: "opening" | "reading-error"; page: Page; target: Target }
  | { kind: "detail"; page: Page; detail: AssignedPolicy };

export function useAssignedPolicies(access: WorkspaceAccess, onAccessChange: (error?: ApiError) => void) {
  const [screen, setScreen] = useState<Screen>({ kind: "loading" });
  const [paging, setPaging] = useState<"loading" | "error">();
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");
  const [announcement, setAnnouncement] = useState("");
  const target = useRef<Target | undefined>(undefined);
  const operation = useRef<AbortController | null>(null);
  const background = useRef<AbortController | null>(null);
  const screenRef = useRef(screen);
  screenRef.current = screen;
  const request = useRef<{ id: string; digest: string; nonce: string } | undefined>(undefined);

  const stop = useCallback(() => {
    operation.current?.abort();
    operation.current = null;
    background.current?.abort();
    background.current = null;
  }, []);

  const run = useCallback((task: (signal: AbortSignal) => Promise<void>, onFailure: (failure: unknown) => void) => {
    stop();
    const controller = new AbortController();
    operation.current = controller;
    const signal = controller.signal;
    void task(signal).catch((failure: unknown) => {
      if (!signal.aborted) onFailure(failure);
    }).finally(() => {
      if (operation.current === controller) operation.current = null;
    });
  }, [stop]);

  const rejectScope = useCallback((failure: unknown) => {
    if (!(failure instanceof ControlScopeError) && !(failure instanceof ApiError && [401, 403].includes(failure.status))) return false;
    stop();
    target.current = undefined;
    request.current = undefined;
    setScreen({ kind: "unavailable" });
    setSaving(false);
    setAnnouncement("");
    onAccessChange(failure instanceof ApiError ? failure : undefined);
    return true;
  }, [stop, onAccessChange]);

  const read = useCallback(async (chosen: Target, signal: AbortSignal) => {
    const detail = await readAssignedPolicy(access, chosen.assignment, bounded(signal));
    if (chosen.digest && detail.policy.revisionDigest !== chosen.digest) throw new ControlScopeError();
    return detail;
  }, [access]);

  const show = useCallback((page: Page, detail: AssignedPolicy) => {
    target.current = { assignment: detail.assignment, digest: detail.policy.revisionDigest };
    setScreen({ kind: "detail", detail, page });
  }, []);

  const refresh = useCallback((notice?: string) => {
    const chosen = target.current;
    setScreen({ kind: "loading" });
    setPaging(undefined);
    setSaving(false);
    setError("");
    setAnnouncement("");
    run(async (signal) => {
      const page = await listAssignedPolicies(access, null, bounded(signal));
      if (signal.aborted) return;
      if (!chosen) {
        setScreen({ kind: "list", page, notice });
        return;
      }
      try {
        const detail = await read(chosen, signal);
        if (!signal.aborted) show(page, detail);
      } catch (failure) {
        if (signal.aborted || rejectScope(failure)) return;
        if (failure instanceof ApiError && failure.status === 404) {
          target.current = undefined;
          request.current = undefined;
          setScreen({ kind: "list", page: { ...page, items: page.items.filter(({ id }) => id !== chosen.assignment.id) },
            notice: "This assignment is unavailable." });
        } else setScreen({ kind: "reading-error", page, target: chosen });
      }
    }, (failure) => {
      if (!rejectScope(failure)) setScreen({ kind: failure instanceof ApiError && failure.status === 404 ? "unavailable" : "error" });
    });
  }, [access, read, rejectScope, run, show]);

  const revalidate = useCallback(() => {
    if (document.hidden || operation.current) return;
    const current = screenRef.current;
    const chosen = target.current;
    if (current.kind !== "list" && current.kind !== "detail") return;
    background.current?.abort();
    const controller = new AbortController();
    background.current = controller;
    const signal = controller.signal;

    async function checkLiveGrants() {
      if (current.kind === "detail" && chosen) {
        const detail = await read(chosen, signal);
        if (!signal.aborted) show(current.page, detail);
      } else {
        const page = await listAssignedPolicies(access, null, bounded(signal));
        if (!signal.aborted) setScreen({ kind: "list", page });
      }
    }

    void checkLiveGrants().catch((failure: unknown) => {
      if (signal.aborted || rejectScope(failure)) return;
      if (failure instanceof ApiError && failure.status === 404) {
        target.current = undefined;
        request.current = undefined;
        if (current.kind === "detail") refresh("This assignment is unavailable.");
        else setScreen({ kind: "unavailable" });
      }
    }).finally(() => {
      if (background.current === controller) background.current = null;
    });
  }, [access, read, refresh, rejectScope, show]);

  useLayoutEffect(() => {
    refresh();
    const interval = window.setInterval(revalidate, 15_000);
    window.addEventListener("focus", revalidate);
    document.addEventListener("visibilitychange", revalidate);
    return () => {
      stop();
      window.clearInterval(interval);
      window.removeEventListener("focus", revalidate);
      document.removeEventListener("visibilitychange", revalidate);
    };
  }, [refresh, revalidate, stop]);

  function unavailable() {
    target.current = undefined;
    request.current = undefined;
    refresh("This assignment is unavailable.");
  }

  function open(page: Page, chosen: Target) {
    target.current = chosen;
    setError("");
    setAnnouncement("");
    setScreen({ kind: "opening", page, target: chosen });
    run(async (signal) => {
      const detail = await read(chosen, signal);
      if (!signal.aborted) show(page, detail);
    }, (failure) => {
      if (rejectScope(failure)) return;
      if (failure instanceof ApiError && failure.status === 404) unavailable();
      else setScreen({ kind: "reading-error", page, target: chosen });
    });
  }

  function loadOlder() {
    if (screen.kind !== "list" || screen.page.nextBefore === null || operation.current) return;
    const previous = screen.page;
    setPaging("loading");
    run(async (signal) => {
      const older = await listAssignedPolicies(access, previous.nextBefore, bounded(signal));
      if (signal.aborted) return;
      setPaging(undefined);
      setScreen({ kind: "list", page: { ...older, items: [...previous.items, ...older.items] } });
    }, (failure) => {
      if (rejectScope(failure)) return;
      if (failure instanceof ApiError && failure.status === 404) setScreen({ kind: "unavailable" });
      else setPaging("error");
    });
  }

  function acknowledge() {
    if (screen.kind !== "detail" || screen.detail.assignment.acknowledgedAt !== null || operation.current) return;
    const { detail, page } = screen;
    const id = detail.assignment.id;
    const digest = detail.policy.revisionDigest;
    if (request.current?.id !== id || request.current.digest !== digest) request.current = { id, digest, nonce: crypto.randomUUID() };
    const { nonce } = request.current;
    setSaving(true);
    setError("");
    run(async (signal) => {
      const assignment = await acknowledgePolicy(access, detail, nonce, bounded(signal));
      if (signal.aborted) return;
      request.current = undefined;
      setSaving(false);
      show({ ...page, items: page.items.map((item) => item.id === id ? assignment : item) }, { ...detail, assignment });
      setAnnouncement("Policy revision acknowledged.");
    }, (failure) => {
      setSaving(false);
      if (rejectScope(failure)) return;
      if (failure instanceof ApiError && failure.status === 404) unavailable();
      else if (failure instanceof ControlApiError && failure.status === 409) refresh();
      else setError("Could not acknowledge the revision. Try again.");
    });
  }

  return {
    screen, paging, saving, error, announcement, loadOlder, acknowledge,
    select: (assignment: Assignment) => {
      if (screen.kind === "list" && !operation.current) open(screen.page, { assignment });
    },
    retry: () => refresh(),
    retryDetail: () => { if (screen.kind === "reading-error") open(screen.page, screen.target); },
    back: () => {
      target.current = undefined;
      refresh();
    },
  };
}
