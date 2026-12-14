import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import type { ScopePage } from "../program-scope/transport";
import { ApiError, isAuthError, isNotFoundError } from "../shared/apiError";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { useActionToast } from "../ui/feedback";
import { acknowledgePolicy, listAssignedPolicies, readAssignedPolicy, type AssignedPolicy, type Assignment } from "./transport";

/** One numbered page of assignments; `number` is its place in the list, from 1. */
type Page = ScopePage<Assignment> & { number: number };
type Target = { assignment: Assignment; digest?: string };
type Operation = { controller: AbortController; kind: "foreground" | "paging" | "background" };
type Screen =
  | { kind: "loading" | "error" | "unavailable" }
  | { kind: "list"; page: Page }
  | { kind: "opening" | "reading-error"; page: Page; target: Target }
  | { kind: "detail"; page: Page; detail: AssignedPolicy };

/**
 * The member's assigned policies, one numbered page at a time, and the assignment opened from them. `paging.page` is the
 * page the URL names: the pages before it are read first, by cursor, so a reload or Back shows the same page, and the
 * list moves the URL with `paging.onPageChange` when it holds fewer pages, or when a link opened an assignment that sits
 * on another page.
 */
export function useAssignedPolicies(
  access: WorkspaceAccess,
  onAccessChange: (error?: ApiError) => void,
  initialAssignmentId?: string | null,
  onAssignmentChange?: (assignmentId: string | null, options?: { replace?: boolean }) => void,
  paging?: { page: number; onPageChange: (page: number, options: { replace: boolean }) => void },
) {
  const [screen, setScreen] = useState<Screen>({ kind: "loading" });
  const [pageRead, setPageRead] = useState<"loading" | "error">();
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");
  const toast = useActionToast();
  const target = useRef<Target | undefined>(undefined);
  const operation = useRef<Operation | null>(null);
  const askedPage = paging?.page ?? 1;
  // The page the list reads: the page the URL names, or the page an opened assignment sits on.
  const depth = useRef(askedPage);
  const pagingRef = useRef(paging);
  pagingRef.current = paging;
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

  const rejectScope = useCallback((failure: unknown) => {
    if (!(failure instanceof ControlScopeError) && !isAuthError(failure)) return false;
    stop();
    target.current = undefined;
    request.current = undefined;
    depth.current = pagingRef.current?.page ?? 1;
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

  /**
   * Reads the pages up to the one the list shows, one cursor after another, and returns that page, or the last page
   * there is when the list holds fewer. With `findAssignmentId` it reads on, up to 20 pages, to the page that holds that
   * assignment, so a link to it opens it over the page it sits on. The URL follows the page returned.
   */
  const readPages = useCallback(
    async (signal: AbortSignal, findAssignmentId?: string | null): Promise<Page> => {
      const pageSignal = withRequestTimeout(signal);
      const wanted = depth.current;
      let shown: Page | undefined;
      let holder: Page | undefined;
      let before: string | null = null;
      let number = 0;
      do {
        const page = await listAssignedPolicies(access, before, pageSignal);
        pageSignal.throwIfAborted();
        number += 1;
        const read: Page = { ...page, number };
        if (number <= wanted) shown = read;
        if (findAssignmentId && page.items.some((item) => item.id === findAssignmentId)) holder = read;
        before = page.nextBefore;
      } while (before !== null && (number < wanted || (Boolean(findAssignmentId) && !holder && number < 20)));
      const result = holder ?? shown!;
      depth.current = result.number;
      const asked = pagingRef.current?.page ?? 1;
      if (result.number !== asked) pagingRef.current?.onPageChange(result.number, { replace: true });
      return result;
    },
    [access],
  );

  const refresh = useCallback(
    (notice?: string) => {
      const chosen = target.current;
      const pendingDeepLink = !chosen ? deepLinkRef.current : null;
      setScreen({ kind: "loading" });
      setPageRead(undefined);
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
            if (isNotFoundError(failure)) {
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
            setScreen({ kind: isNotFoundError(failure) ? "unavailable" : "error" });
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
            setPageRead(undefined);
            setScreen({ kind: "list", page });
          }
        }
      },
      (failure) => {
        if (rejectScope(failure)) return;
        if (isNotFoundError(failure)) {
          target.current = undefined;
          request.current = undefined;
          onAssignmentChangeRef.current?.(null);
          if (current.kind === "detail") refresh("This assignment is unavailable.");
          else setScreen({ kind: "unavailable" });
        } else if (extending) setPageRead("error");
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
          if (isNotFoundError(failure)) {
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

  /** Shows another page of the list; the page read last stays on screen until it is in, and after it failed. */
  const readPage = useCallback((page: number) => {
    const current = screenRef.current;
    depth.current = page;
    if (current.kind !== "list" || (operation.current && operation.current.kind !== "background")) return;
    setPageRead("loading");
    run(
      async (signal) => {
        const read = await readPages(signal);
        if (signal.aborted) return;
        setPageRead(undefined);
        setScreen({ kind: "list", page: read });
      },
      (failure) => {
        if (rejectScope(failure)) return;
        if (isNotFoundError(failure)) setScreen({ kind: "unavailable" });
        else setPageRead("error");
      },
      "paging",
    );
  }, [readPages, rejectScope, run]);

  // Previous and Next are links: the page the URL names now is read.
  useEffect(() => {
    if (askedPage === depth.current) return;
    readPage(askedPage);
  }, [askedPage, readPage]);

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
      request.current = { id, digest, nonce: createRequestId() };
    }
    const { nonce } = request.current;
    setSaving(true);
    setError("");
    run(
      async (signal) => {
        const assignment = await acknowledgePolicy(access, detail, nonce, withRequestTimeout(signal));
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
        if (isNotFoundError(failure)) unavailable();
        else if (failure instanceof ApiError && failure.status === 409) {
          refresh("This policy revision changed or was already acknowledged. Showing the current record.");
        } else setError("Could not acknowledge the revision. Try again.");
      },
    );
  }

  return {
    screen,
    /** A page asked for is being read, or could not be read; the page read last stays on screen. */
    pageRead,
    saving,
    error,
    retryPage: () => readPage(depth.current),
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
