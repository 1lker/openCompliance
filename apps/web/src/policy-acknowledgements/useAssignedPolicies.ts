import { useCallback, useLayoutEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import type { ScopePage } from "../program-scope/transport";
import { ApiError, isAuthError, isNotFoundError } from "../shared/apiError";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { acknowledgePolicy, listAssignedPolicies, readAssignedPolicy, type AssignedPolicy, type Assignment } from "./transport";
import { useActionToast } from "../ui/feedback";

type Page = ScopePage<Assignment>;
type Target = { assignment: Assignment; digest?: string };
type Operation = { controller: AbortController; kind: "foreground" | "paging" | "background" };
type Screen = { kind: "loading" | "error" | "unavailable" }
  | { kind: "list"; page: Page }
  | { kind: "opening" | "reading-error"; page: Page; target: Target }
  | { kind: "detail"; page: Page; detail: AssignedPolicy };

export function useAssignedPolicies(access: WorkspaceAccess, onAccessChange: (error?: ApiError) => void) {
  const [screen, setScreen] = useState<Screen>({ kind: "loading" });
  const [paging, setPaging] = useState<"loading" | "error">();
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");
  const toast = useActionToast();
  const target = useRef<Target | undefined>(undefined);
  const operation = useRef<Operation | null>(null);
  const depth = useRef(1);
  const oldest = useRef<string | undefined>(undefined);
  const screenRef = useRef(screen);
  screenRef.current = screen;
  const request = useRef<{ id: string; digest: string; nonce: string } | undefined>(undefined);

  const stop = useCallback(() => {
    operation.current?.controller.abort();
    operation.current = null;
  }, []);

  const run = useCallback((task: (signal: AbortSignal) => Promise<void>, onFailure: (failure: unknown) => void,
    kind: Operation["kind"] = "foreground") => {
    stop();
    const controller = new AbortController();
    operation.current = { controller, kind };
    const signal = controller.signal;
    void task(signal).catch((failure: unknown) => {
      if (!signal.aborted) onFailure(failure);
    }).finally(() => {
      if (operation.current?.controller === controller) operation.current = null;
    });
  }, [stop]);

  const rejectScope = useCallback((failure: unknown) => {
    if (!(failure instanceof ControlScopeError) && !isAuthError(failure)) return false;
    stop();
    target.current = undefined;
    request.current = undefined;
    depth.current = 1;
    oldest.current = undefined;
    setScreen({ kind: "unavailable" });
    setSaving(false);
    onAccessChange(failure instanceof ApiError ? failure : undefined);
    return true;
  }, [stop, onAccessChange]);

  const read = useCallback(async (chosen: Target, signal: AbortSignal) => {
    const detail = await readAssignedPolicy(access, chosen.assignment, withRequestTimeout(signal));
    if (chosen.digest && detail.policy.revisionDigest !== chosen.digest) throw new ControlScopeError();
    return detail;
  }, [access]);

  const show = useCallback((page: Page, detail: AssignedPolicy) => {
    target.current = { assignment: detail.assignment, digest: detail.policy.revisionDigest };
    setScreen({ kind: "detail", detail, page });
  }, []);

  const readPages = useCallback(async (signal: AbortSignal): Promise<Page> => {
    const pageSignal = withRequestTimeout(signal);
    const minimum = depth.current;
    const boundary = oldest.current;
    const items: Assignment[] = [];
    let pages = 0;
    let nextBefore: string | null = null;
    do {
      const page = await listAssignedPolicies(access, nextBefore, pageSignal);
      pageSignal.throwIfAborted();
      items.push(...page.items);
      nextBefore = page.nextBefore;
      pages += 1;
    } while (nextBefore !== null && (pages < minimum || (boundary !== undefined && BigInt(nextBefore) > BigInt(boundary))));
    depth.current = Math.max(depth.current, pages);
    oldest.current = items.at(-1)?.id;
    return { items, nextBefore };
  }, [access]);

  const refresh = useCallback((notice?: string) => {
    const chosen = target.current;
    setScreen({ kind: "loading" });
    setPaging(undefined);
    setSaving(false);
    setError("");
    run(async (signal) => {
      const page = await readPages(signal);
      if (signal.aborted) return;
      if (!chosen) {
        setScreen({ kind: "list", page });
        if (notice) toast.failed(notice);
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
          setScreen({ kind: "list", page: { ...page, items: page.items.filter(({ id }) => id !== chosen.assignment.id) } });
          toast.failed("This assignment is unavailable.");
        } else setScreen({ kind: "reading-error", page, target: chosen });
      }
    }, (failure) => {
      if (!rejectScope(failure)) setScreen({ kind: failure instanceof ApiError && failure.status === 404 ? "unavailable" : "error" });
    });
  }, [read, readPages, rejectScope, run, show, toast]);

  const revalidate = useCallback(() => {
    if (document.hidden || operation.current?.kind === "foreground") return;
    const current = screenRef.current;
    const chosen = target.current;
    if (current.kind !== "list" && current.kind !== "detail") return;
    const extending = operation.current?.kind === "paging";
    run(async (signal) => {
      if (current.kind === "detail" && chosen) {
        const detail = await read(chosen, signal);
        if (!signal.aborted) show(current.page, detail);
      } else {
        const page = await readPages(signal);
        if (!signal.aborted) {
          setPaging(undefined);
          setScreen({ kind: "list", page });
        }
      }
    }, (failure) => {
      if (rejectScope(failure)) return;
      if (failure instanceof ApiError && failure.status === 404) {
        target.current = undefined;
        request.current = undefined;
        if (current.kind === "detail") refresh("This assignment is unavailable.");
        else setScreen({ kind: "unavailable" });
      } else if (extending) setPaging("error");
    }, extending ? "paging" : "background");
  }, [read, readPages, refresh, rejectScope, run, show]);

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
    if (screen.kind !== "list" || screen.page.nextBefore === null
      || (operation.current && operation.current.kind !== "background")) return;
    if (paging !== "error") depth.current += 1;
    setPaging("loading");
    run(async (signal) => {
      const page = await readPages(signal);
      if (signal.aborted) return;
      setPaging(undefined);
      setScreen({ kind: "list", page });
    }, (failure) => {
      if (rejectScope(failure)) return;
      if (failure instanceof ApiError && failure.status === 404) setScreen({ kind: "unavailable" });
      else setPaging("error");
    }, "paging");
  }

  function acknowledge() {
    if (screen.kind !== "detail" || screen.detail.assignment.acknowledgedAt !== null
      || (operation.current && operation.current.kind !== "background")) return;
    const { detail, page } = screen;
    const id = detail.assignment.id;
    const digest = detail.policy.revisionDigest;
    if (request.current?.id !== id || request.current.digest !== digest) request.current = { id, digest, nonce: createRequestId() };
    const { nonce } = request.current;
    setSaving(true);
    setError("");
    run(async (signal) => {
      const assignment = await acknowledgePolicy(access, detail, nonce, withRequestTimeout(signal));
      if (signal.aborted) return;
      request.current = undefined;
      setSaving(false);
      show({ ...page, items: page.items.map((item) => item.id === id ? assignment : item) }, { ...detail, assignment });
      toast.done("Policy revision acknowledged.");
    }, (failure) => {
      setSaving(false);
      if (rejectScope(failure)) return;
      if (isNotFoundError(failure)) unavailable();
      else if (failure instanceof ApiError && failure.status === 409) refresh();
      else setError("Could not acknowledge the revision. Try again.");
    });
  }

  return {
    screen, paging, saving, error, loadOlder, acknowledge,
    select: (assignment: Assignment) => {
      if (screen.kind === "list" && operation.current?.kind !== "foreground") open(screen.page, { assignment });
    },
    retry: () => refresh(),
    retryDetail: () => { if (screen.kind === "reading-error") open(screen.page, screen.target); },
    back: () => {
      target.current = undefined;
      refresh();
    },
  };
}
