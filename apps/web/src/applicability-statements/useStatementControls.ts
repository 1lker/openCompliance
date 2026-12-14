import { useCallback, useRef } from "react";
import { ControlScopeError } from "../controls/transport";
import { usePagedScopeRecords } from "../program-scope/useScopeRecords";
import type { ScopePage } from "../program-scope/transport";
import type { StatementEntry } from "./transport";

export function useStatementControls(
  read: (before: string | null, acceptedBefore: number, signal: AbortSignal) => Promise<ScopePage<StatementEntry & { id: string }>>,
  onAccessError: (failure: unknown) => void,
) {
  const countsByCursor = useRef(new Map<string, number>());
  const startsByPage = useRef(new WeakMap<object, number>());
  const readPage = useCallback(async (before: string | null, signal: AbortSignal) => {
    const acceptedBefore = before === null ? 0 : countsByCursor.current.get(before);
    if (acceptedBefore === undefined) throw new ControlScopeError();
    const page = await read(before, acceptedBefore, signal);
    startsByPage.current.set(page, acceptedBefore);
    if (!signal.aborted && page.nextBefore !== null) {
      countsByCursor.current.set(page.nextBefore, acceptedBefore + page.items.length);
    }
    return page;
  }, [read]);
  const paged = usePagedScopeRecords(readPage, onAccessError);
  /** How many controls come before the page on screen, so its count can name the range it shows. */
  const pageStart = paged.page ? startsByPage.current.get(paged.page) ?? 0 : 0;
  return { ...paged, pageStart };
}
