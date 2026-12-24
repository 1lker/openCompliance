import { useTranslation } from "react-i18next";
import { translate } from "../i18n/policiesRisksChecks";
import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import type { ScopePage } from "../program-scope/transport";
import { ApiError, isAuthError, isNotFoundError } from "../shared/apiError";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { useActionToast } from "../ui/feedback";
import { acknowledgePolicy, listAssignedPolicies, readAssignedPolicy, type AssignedPolicy, type Assignment } from "./transport";
import { REVALIDATE_INTERVAL_MS } from "../shared/queryTiming";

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
 * list moves the URL with `paging.onPageChange` when it holds fewer pages, when a page past the first holds no rows, or
 * when a link opened an assignment that sits on another page. Previous and Next show a page read before again without
 * reading, and read only the page after the last one read; a refresh or a revalidation reads the list again from its
 * first page.
 */
export function useAssignedPolicies(
  access: WorkspaceAccess,
  onAccessChange: (error?: ApiError) => void,
  initialAssignmentId?: string | null,
  onAssignmentChange?: (assignmentId: string | null, options?: { replace?: boolean }) => void,
  paging?: { page: number; onPageChange: (page: number) => void },
) {
  const { t } = useTranslation("policies-risks-checks");
  const [screen, setScreen] = useState<Screen>({ kind: "loading" });
  const [pageRead, setPageRead] = useState<"loading" | "error">();
  const [saving, setSaving] = useState(false);
  const [errorKey, setErrorKey] = useState("");
  const error = errorKey && t(errorKey);
  const toast = useActionToast();
  // Resolving the session language replaces the toast callbacks. Refreshing the list
  // for that change would unmount the confirmation dialog and abort its pending write.
  const toastRef = useRef(toast);
  useLayoutEffect(() => {
    toastRef.current = toast;
  }, [toast]);
  const target = useRef<Target | undefined>(undefined);
  const operation = useRef<Operation | null>(null);
  const askedPage = paging?.page ?? 1;
  // The page the list reads: the page the URL names, or the page an opened assignment sits on.
  const depth = useRef(askedPage);
  // The pages read since the list was last read from its first page, in order.
  const pagesRead = useRef<Page[]>([]);
  const pagingRef = useRef(paging);
  pagingRef.current = paging;
  const screenRef = useRef(screen);
  screenRef.current = screen;
  const request = useRef<{ id: string; digest: string; readLanguage?: string; nonce: string } | undefined>(undefined);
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
    pagesRead.current = [];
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

  /** Writes a page the screen changed in place into the pages read, so Previous and Next show it as it is now. */
  const keepPage = useCallback((page: Page) => {
    pagesRead.current = pagesRead.current.map((read) => (read.number === page.number ? page : read));
    return page;
  }, []);

  const show = useCallback((page: Page, detail: AssignedPolicy) => {
    target.current = { assignment: detail.assignment, digest: detail.policy.revisionDigest };
    setScreen({ kind: "detail", detail, page });
  }, []);

  /**
   * Reads the pages up to the one the list shows, one cursor after another, and returns that page, or the last page
   * there is when the list holds fewer, or the nearest page before it with rows when it holds none. With `findAssignmentId`
   * it reads on, up to 20 pages, to the page that holds that assignment, so a link to it opens it over the page it sits
   * on. With `keep` it starts from the pages read before and reads only those after them. The URL follows the page
   * returned.
   */
  const readPages = useCallback(
    async (signal: AbortSignal, findAssignmentId?: string | null, keep = false): Promise<Page> => {
      const pageSignal = withRequestTimeout(signal);
      const wanted = depth.current;
      const pages = keep ? [...pagesRead.current] : [];
      let holder: Page | undefined;
      let before = pages.at(-1)?.nextBefore ?? null;
      while ((pages.length === 0 || before !== null)
        && (pages.length < wanted || (Boolean(findAssignmentId) && !holder && pages.length < 20))) {
        const page = await listAssignedPolicies(access, before, pageSignal);
        pageSignal.throwIfAborted();
        const read: Page = { ...page, number: pages.length + 1 };
        pages.push(read);
        if (findAssignmentId && page.items.some((item) => item.id === findAssignmentId)) holder = read;
        before = page.nextBefore;
      }
      pagesRead.current = pages;
      let shown = pages[Math.min(wanted, pages.length) - 1]!;
      while (shown.number > 1 && shown.items.length === 0) shown = pages[shown.number - 2]!;
      const result = holder ?? shown;
      depth.current = result.number;
      const asked = pagingRef.current?.page ?? 1;
      if (result.number !== asked) pagingRef.current?.onPageChange(result.number);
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
      setErrorKey("");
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
              toastRef.current.failed(translate("ack.assignmentUnavailable"));
              return;
            }
          }

          if (!openTarget) {
            setScreen({ kind: "list", page });
            if (notice) toastRef.current.failed(notice);
            return;
          }
          try {
            const detail = await read(openTarget, signal);
            if (!signal.aborted) {
              show(page, detail);
              if (notice) toastRef.current.failed(notice);
            }
          } catch (failure) {
            if (signal.aborted || rejectScope(failure)) return;
            if (isNotFoundError(failure)) {
              target.current = undefined;
              request.current = undefined;
              onAssignmentChangeRef.current?.(null, { replace: true });
              setScreen({
                kind: "list",
                page: keepPage({ ...page, items: page.items.filter(({ id }) => id !== openTarget.assignment.id) }),
              });
              toastRef.current.failed(translate("ack.assignmentUnavailable"));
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
    [keepPage, read, readPages, rejectScope, run, show],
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
          if (current.kind === "detail") refresh(translate("ack.assignmentUnavailable"));
          else setScreen({ kind: "unavailable" });
        } else if (extending) setPageRead("error");
      },
      extending ? "paging" : "background",
    );
  }, [read, readPages, refresh, rejectScope, run, show]);

  useLayoutEffect(() => {
    refresh();
    const interval = window.setInterval(revalidate, REVALIDATE_INTERVAL_MS);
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
    refresh(translate("ack.assignmentUnavailable"));
  }

  const open = useCallback(
    (page: Page, chosen: Target, updateUrl = true) => {
      target.current = chosen;
      setErrorKey("");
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
            refresh(translate("ack.assignmentUnavailable"));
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
      setErrorKey("");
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
        const read = await readPages(signal, null, true);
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

  // Previous and Next move the URL, and so does Back: the page the URL names now is read.
  useEffect(() => {
    if (askedPage === depth.current) return;
    readPage(askedPage);
  }, [askedPage, readPage]);

  /** `readLanguage` is the language the text was open in; a policy in one language has none. */
  function acknowledge(readLanguage?: string) {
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
    if (request.current?.id !== id || request.current.digest !== digest
      || request.current.readLanguage !== readLanguage) {
      request.current = { id, digest, readLanguage, nonce: createRequestId() };
    }
    const { nonce } = request.current;
    setSaving(true);
    setErrorKey("");
    run(
      async (signal) => {
        const assignment = await acknowledgePolicy(access, detail, readLanguage, nonce, withRequestTimeout(signal));
        if (signal.aborted) return;
        request.current = undefined;
        setSaving(false);
        show(
          keepPage({ ...page, items: page.items.map((item) => (item.id === id ? assignment : item)) }),
          { ...detail, assignment },
        );
        toast.done(translate("ack.revisionAcknowledged"));
      },
      (failure) => {
        setSaving(false);
        if (rejectScope(failure)) return;
        if (isNotFoundError(failure)) unavailable();
        else if (failure instanceof ApiError && failure.status === 409) {
          refresh(translate("ack.revisionChanged"));
        } else setErrorKey("ack.acknowledgeFailed");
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
