import { useCallback, useLayoutEffect, useRef, useState, type MouseEvent } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { bounded } from "../program-scope/useScopeRecords";
import { clearExceptionReturn, readExceptionReturn, recordExceptionReturn } from "./navigationState";
import { appendExceptionPage, exceptionKey, listExceptionReadiness, type ExceptionPage, type ExceptionRow, type ExceptionScope } from "./transport";

type Loaded = ExceptionPage & { depth: number };
type Intent = { depth: number; previous?: Loaded };

async function readPages(access: WorkspaceAccess, scope: ExceptionScope, { depth, previous }: Intent, signal: AbortSignal): Promise<Loaded> {
  const read = (after: ExceptionPage["nextAfter"]) => listExceptionReadiness(access, scope, after, signal);
  if (previous?.nextAfter) {
    const next = appendExceptionPage(previous, await read(previous.nextAfter));
    return next ? { ...next, depth: previous.depth + 1 } : { ...await read(null), depth: 1 };
  }
  let page = await read(null);
  let loaded = 1;
  while (page.nextAfter && loaded < depth) {
    const next = appendExceptionPage(page, await read(page.nextAfter));
    if (!next) return { ...await read(null), depth: 1 };
    page = next;
    loaded += 1;
  }
  return { ...page, depth: loaded };
}

export function useExceptionReadiness(access: WorkspaceAccess, onAccessChange: (error?: ApiError) => void) {
  const [entry] = useState(() => readExceptionReturn(access));
  const restoring = useRef(entry);
  const [scope, setScope] = useState<ExceptionScope>(entry?.scope ?? "open");
  const [page, setPage] = useState<Loaded>();
  const [status, setStatus] = useState<"loading" | "ready" | "error" | "unavailable">("loading");
  const [retrying, setRetrying] = useState(false);
  const pending = useRef<AbortController | null>(null);
  const lastFailed = useRef<Intent | undefined>(undefined);
  const heading = useRef<HTMLHeadingElement>(null);
  const pager = useRef<HTMLButtonElement>(null);
  const links = useRef(new Map<string, HTMLAnchorElement | HTMLButtonElement>());
  const handoff = useRef<{ trigger: HTMLButtonElement; key?: string } | undefined>(undefined);
  const shown = page?.scope === scope && page.access.workspaceId === access.workspaceId && page.access.memberId === access.memberId
    && access.role === "operator" ? page : undefined;

  const load = useCallback((intent: Intent, trigger?: HTMLButtonElement | null, retry = false) => {
    pending.current?.abort();
    const controller = new AbortController();
    pending.current = controller;
    const signal = controller.signal;
    handoff.current = undefined;
    setStatus("loading");
    setRetrying(retry);
    if (!intent.previous) setPage(undefined);

    void readPages(access, scope, intent, bounded(signal)).then((result) => {
      if (signal.aborted) return;
      if (trigger && document.activeElement === trigger && !result.nextAfter) {
        const known = new Set(intent.previous?.exceptions.map(exceptionKey));
        const fresh = result.exceptions.find((row) => !known.has(exceptionKey(row)));
        handoff.current = { trigger, key: fresh && exceptionKey(fresh) };
      }
      lastFailed.current = undefined;
      setPage(result);
      setStatus("ready");
    }, (failure: unknown) => {
      if (signal.aborted) return;
      if (failure instanceof ControlScopeError || (failure instanceof ApiError && [401, 403, 404].includes(failure.status))) {
        restoring.current = undefined;
        clearExceptionReturn();
        setPage(undefined);
        setStatus("unavailable");
        if (failure instanceof ApiError && [401, 403].includes(failure.status)) onAccessChange(failure);
      } else {
        lastFailed.current = intent;
        setStatus("error");
      }
    }).finally(() => {
      if (pending.current === controller) {
        pending.current = null;
        setRetrying(false);
      }
    });
  }, [access, onAccessChange, scope]);

  useLayoutEffect(() => {
    load({ depth: restoring.current?.scope === scope ? restoring.current.depth : 1 });
    return () => pending.current?.abort();
  }, [load, scope]);

  useLayoutEffect(() => {
    if (!shown || status !== "ready") return;
    const saved = restoring.current;
    if (saved) {
      restoring.current = undefined;
      clearExceptionReturn();
      if (saved.scope === shown.scope && document.activeElement === document.body) {
        (links.current.get(exceptionKey(saved)) ?? heading.current)?.focus();
      }
    }
    const move = handoff.current;
    handoff.current = undefined;
    if (!move || (document.activeElement !== move.trigger && document.activeElement !== document.body)) return;
    (move.key ? links.current.get(move.key) ?? heading.current : heading.current)?.focus();
  }, [shown, status]);

  return {
    scope, shown, status, retrying, heading, pager, links,
    choose: (next: ExceptionScope) => {
      if (scope === next) return;
      pending.current?.abort();
      restoring.current = undefined;
      clearExceptionReturn();
      setScope(next);
    },
    more: () => { if (shown?.nextAfter) load({ depth: shown.depth + 1, previous: shown }, pager.current); },
    retry: () => { if (lastFailed.current) load(lastFailed.current, pager.current, true); },
    record: (event: MouseEvent, row: ExceptionRow) => {
      if (shown) recordExceptionReturn(event, access, { ...row, scope, depth: shown.depth });
    },
  };
}
