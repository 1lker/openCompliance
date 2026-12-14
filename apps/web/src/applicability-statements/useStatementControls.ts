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
  const readPage = useCallback(async (before: string | null, signal: AbortSignal) => {
    const acceptedBefore = before === null ? 0 : countsByCursor.current.get(before);
    if (acceptedBefore === undefined) throw new ControlScopeError();
    const page = await read(before, acceptedBefore, signal);
    if (!signal.aborted && page.nextBefore !== null) {
      countsByCursor.current.set(page.nextBefore, acceptedBefore + page.items.length);
    }
    return page;
  }, [read]);
  return usePagedScopeRecords(readPage, onAccessError);
}
