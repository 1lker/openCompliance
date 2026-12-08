import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { ControlApiError, ControlScopeError } from "../controls/transport";
import type { ScopePage } from "../program-scope/transport";
import { bounded } from "../program-scope/useScopeRecords";
import { useActionToast } from "../ui/feedback";
import { acknowledgePolicy, listAssignedPolicies, readAssignedPolicy, type AssignedPolicy, type Assignment } from "./transport";

type Page = ScopePage<Assignment>;
type Target = { assignment: Assignment; digest?: string };
type Operation = { controller: AbortController; kind: "foreground" | "paging" | "background" };
type Screen =
  | { kind: "loading" | "error" | "unavailable" }
  | { kind: "list"; page: Page }
  | { kind: "opening" | "reading-error"; page: Page; target: Target }
  | { kind: "detail"; page: Page; detail: AssignedPolicy };

export function useAssignedPolicies(
  access: WorkspaceAccess,
  onAccessChange: (error?: ApiError) => void,
  initialAssignmentId?: string | null,
  onAssignmentChange?: (assignmentId: string | null, options?: { replace?: boolean }) => void,
) {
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
  const deepLinkRef = useRef<string | null>(initialAssignmentId ?? null);
  const prevInitialAssignmentIdRef = useRef<string | null>(initialAssignmentId ?? null);
  const onAssignmentChangeRef = useRef(onAssignmentChange);
  onAssignmentChangeRef.current = onAssignmentChange;

  const stop = useCallback(() => {
    operation.current?.controller.abort();
    operation.current = null;
  }, []);

  const run = useCallback(
    (
      task: (signal: AbortSignal) => Promise<void>,
      onFailure: (failure: unknown) => void,
      kind: Operation["kind"] = "foreground",
    ) => {
      stop();
      const controller = new AbortController();
      operation.current = { controller, kind };
      const signal = controller.signal;
      void task(signal)
        .catch((failure: unknown) => {
          if (!signal.aborted) onFailure(failure);
        })
        .finally(() => {
          if (operation.current?.controller === controller) operation.current = null;
        });
    },
    [stop],
  );

  const rejectScope = useCallback(
    (failure: unknown) => {
      if (!(failure instanceof ControlScopeError) && !(failure instanceof ApiError && [401, 403].includes(failure.status))) {
        return false;
      }
      stop();
      target.current = undefined;
      request.current = undefined;
      depth.current = 1;
      oldest.current = undefined;
      setScreen({ kind: "unavailable" });
      setSaving(false);
      onAccessChange(failure instanceof ApiError ? failure : undefined);
      return true;
    },
    [stop, onAccessChange],
  );

  const read = useCallback(
    async (chosen: Target, signal: AbortSignal) => {
      const detail = await readAssignedPolicy(access, chosen.assignment, bounded(signal));
      if (chosen.digest && detail.policy.revisionDigest !== chosen.digest) throw new ControlScopeError();
      return detail;
    },
    [access],
  );

  const show = useCallback((page: Page, detail: AssignedPolicy) => {
    target.current = { assignment: detail.assignment, digest: detail.policy.revisionDigest };
    setScreen({ kind: "detail", detail, page });
  }, []);

  const readPages = useCallback(
    async (signal: AbortSignal, findAssignmentId?: string | null): Promise<Page> => {
      const pageSignal = bounded(signal);
      const minimum = depth.current;
      const boundary = oldest.current;
      const items: Assignment[] = [];
      let pages = 0;
      let nextBefore: string | null = null;
      let firstPageItems: Assignment[] | null = null;
      let firstPageNextBefore: string | null = null;
      do {
        const page = await listAssignedPolicies(access, nextBefore, pageSignal);
        pageSignal.throwIfAborted();
        if (pages === 0) {
          firstPageItems = page.items;
          firstPageNextBefore = page.nextBefore;
        }
        items.push(...page.items);
        nextBefore = page.nextBefore;
        pages += 1;
        const foundTarget = findAssignmentId ? items.some((item) => item.id === findAssignmentId) : true;
        if (nextBefore === null) break;
        const needsMoreForDepth = pages < minimum || (boundary !== undefined && BigInt(nextBefore) > BigInt(boundary));
        const needsMoreForTarget = Boolean(findAssignmentId) && !foundTarget && pages < 20;
        if (!needsMoreForDepth && !needsMoreForTarget) break;
      } while (nextBefore !== null);
      const foundTarget = findAssignmentId ? items.some((item) => item.id === findAssignmentId) : true;
      if (findAssignmentId && !foundTarget && pages > minimum) {
        // Do not permanently inflate revalidation depth when a deep-link ID is missing or unauthorized.
        if (minimum === 1 && boundary === undefined && firstPageItems !== null) {
          oldest.current = firstPageItems.at(-1)?.id;
          return { items: firstPageItems, nextBefore: firstPageNextBefore };
        }
        return { items, nextBefore };
      }
      depth.current = Math.max(depth.current, pages);
      oldest.current = items.at(-1)?.id;
      return { items, nextBefore };
    },
    [access],
  );

  const refresh = useCallback(
    (notice?: string) => {
      const chosen = target.current;
      const pendingDeepLink = !chosen ? deepLinkRef.current : null;
      setScreen({ kind: "loading" });
      setPaging(undefined);
      setSaving(false);
      setError("");
      run(
        async (signal) => {
          const page = await readPages(signal, pendingDeepLink);
          if (signal.aborted) return;

          let openTarget = chosen;
          if (!openTarget && pendingDeepLink) {
            deepLinkRef.current = null;
            const matched = page.items.find((item) => item.id === pendingDeepLink);
            if (matched) {
              openTarget = { assignment: matched };
            } else {
              onAssignmentChangeRef.current?.(null, { replace: true });
              setScreen({ kind: "list", page });
              toast.failed("This assignment is unavailable.");
              return;
            }
          }

          if (!openTarget) {
            setScreen({ kind: "list", page });
            if (notice) toast.failed(notice);
            return;
          }
          try {
            const detail = await read(openTarget, signal);
            if (!signal.aborted) {
              show(page, detail);
              if (notice) toast.failed(notice);
            }
          } catch (failure) {
            if (signal.aborted || rejectScope(failure)) return;
            if (failure instanceof ApiError && failure.status === 404) {
              target.current = undefined;
              request.current = undefined;
              onAssignmentChangeRef.current?.(null, { replace: true });
              setScreen({
                kind: "list",
                page: { ...page, items: page.items.filter(({ id }) => id !== openTarget.assignment.id) },
              });
              toast.failed("This assignment is unavailable.");
            } else {
              setScreen({ kind: "reading-error", page, target: openTarget });
            }
          }
        },
        (failure) => {
          if (!rejectScope(failure)) {
            setScreen({ kind: failure instanceof ApiError && failure.status === 404 ? "unavailable" : "error" });
          }
        },
      );
    },
    [read, readPages, rejectScope, run, show, toast],
  );

  const revalidate = useCallback(() => {
    if (document.hidden || operation.current?.kind === "foreground") return;
    const current = screenRef.current;
    const chosen = target.current;
    if (current.kind !== "list" && current.kind !== "detail") return;
    const extending = operation.current?.kind === "paging";
    run(
      async (signal) => {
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
      },
      (failure) => {
        if (rejectScope(failure)) return;
        if (failure instanceof ApiError && failure.status === 404) {
          target.current = undefined;
          request.current = undefined;
          onAssignmentChangeRef.current?.(null);
          if (current.kind === "detail") refresh("This assignment is unavailable.");
          else setScreen({ kind: "unavailable" });
        } else if (extending) setPaging("error");
      },
      extending ? "paging" : "background",
    );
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
    onAssignmentChangeRef.current?.(null, { replace: true });
    refresh("This assignment is unavailable.");
  }

  const open = useCallback(
    (page: Page, chosen: Target, updateUrl = true) => {
      target.current = chosen;
      setError("");
      setScreen({ kind: "opening", page, target: chosen });
      if (updateUrl) onAssignmentChangeRef.current?.(chosen.assignment.id, { replace: false });
      run(
        async (signal) => {
          const detail = await read(chosen, signal);
          if (!signal.aborted) show(page, detail);
        },
        (failure) => {
          if (rejectScope(failure)) return;
          if (failure instanceof ApiError && failure.status === 404) {
            target.current = undefined;
            request.current = undefined;
            onAssignmentChangeRef.current?.(null, { replace: true });
            refresh("This assignment is unavailable.");
          } else {
            setScreen({ kind: "reading-error", page, target: chosen });
          }
        },
      );
    },
    [read, refresh, rejectScope, run, show],
  );

  // Sync post-mount URL changes (Browser Back or in-app navigation to `/assigned-policies?assignment=<id>`).
  useEffect(() => {
    const nextId = initialAssignmentId ?? null;
    if (nextId === prevInitialAssignmentIdRef.current) return;
    prevInitialAssignmentIdRef.current = nextId;
    if (nextId === null) {
      if (target.current === undefined) return;
      target.current = undefined;
      deepLinkRef.current = null;
      stop();
      setError("");
      const current = screenRef.current;
      if (current.kind === "detail" || current.kind === "opening" || current.kind === "reading-error") {
        setScreen({ kind: "list", page: current.page });
      } else {
        refresh();
      }
      return;
    }
    if (target.current?.assignment.id === nextId) return;
    const current = screenRef.current;
    if (current.kind === "list" || current.kind === "detail" || current.kind === "opening" || current.kind === "reading-error") {
      const matched = current.page.items.find((item) => item.id === nextId);
      if (matched) {
        open(current.page, { assignment: matched }, false);
        return;
      }
    }
    target.current = undefined;
    deepLinkRef.current = nextId;
    refresh();
  }, [initialAssignmentId, open, refresh, stop]);

  function loadOlder() {
    if (
      screen.kind !== "list" ||
      screen.page.nextBefore === null ||
      (operation.current && operation.current.kind !== "background")
    ) {
      return;
    }
    if (paging !== "error") depth.current += 1;
    setPaging("loading");
    run(
      async (signal) => {
        const page = await readPages(signal);
        if (signal.aborted) return;
        setPaging(undefined);
        setScreen({ kind: "list", page });
      },
      (failure) => {
        if (rejectScope(failure)) return;
        if (failure instanceof ApiError && failure.status === 404) setScreen({ kind: "unavailable" });
        else setPaging("error");
      },
      "paging",
    );
  }

  function acknowledge() {
    if (
      screen.kind !== "detail" ||
      screen.detail.assignment.acknowledgedAt !== null ||
      (operation.current && operation.current.kind !== "background")
    ) {
      return;
    }
    const { detail, page } = screen;
    const id = detail.assignment.id;
    const digest = detail.policy.revisionDigest;
    if (request.current?.id !== id || request.current.digest !== digest) {
      request.current = { id, digest, nonce: crypto.randomUUID() };
    }
    const { nonce } = request.current;
    setSaving(true);
    setError("");
    run(
      async (signal) => {
        const assignment = await acknowledgePolicy(access, detail, nonce, bounded(signal));
        if (signal.aborted) return;
        request.current = undefined;
        setSaving(false);
        show(
          { ...page, items: page.items.map((item) => (item.id === id ? assignment : item)) },
          { ...detail, assignment },
        );
        toast.done("Policy revision acknowledged.");
      },
      (failure) => {
        setSaving(false);
        if (rejectScope(failure)) return;
        if (failure instanceof ApiError && failure.status === 404) unavailable();
        else if (failure instanceof ControlApiError && failure.status === 409) {
          refresh("This policy revision changed or was already acknowledged. Showing the current record.");
        } else setError("Could not acknowledge the revision. Try again.");
      },
    );
  }

  return {
    screen,
    paging,
    saving,
    error,
    loadOlder,
    acknowledge,
    select: (assignment: Assignment) => {
      if (screen.kind === "list" && operation.current?.kind !== "foreground") open(screen.page, { assignment });
    },
    retry: () => refresh(),
    retryDetail: () => {
      if (screen.kind === "reading-error") open(screen.page, screen.target);
    },
    back: () => {
      target.current = undefined;
      deepLinkRef.current = null;
      onAssignmentChangeRef.current?.(null, { replace: true });
      refresh();
    },
  };
}
