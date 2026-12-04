import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import type { NeedsAttentionSnapshot } from "../overview-workflow/workflowState";
import { bounded } from "../program-scope/useScopeRecords";
import { attentionRowHref, attentionTotal, loadNeedsAttention, type NeedsAttention } from "./transport";

export type NeedsAttentionStatus = "loading" | "ready" | "error" | "unavailable";

/** Loads the program-wide needs-attention model and keeps the last authorized result through refresh failures. */
export function useNeedsAttention({
  access,
  onAccessChange,
  onSnapshot,
}: {
  access: WorkspaceAccess;
  onAccessChange: (error?: ApiError) => void;
  onSnapshot?: (snapshot: NeedsAttentionSnapshot) => void;
}) {
  const [data, setData] = useState<NeedsAttention>();
  const [status, setStatus] = useState<NeedsAttentionStatus>("loading");
  const pending = useRef<AbortController | null>(null);

  const load = useCallback(() => {
    pending.current?.abort();
    const controller = new AbortController();
    pending.current = controller;
    const signal = controller.signal;
    setStatus("loading");
    void loadNeedsAttention(access, bounded(signal))
      .then(
        (next) => {
          if (signal.aborted) return;
          setData(next);
          setStatus("ready");
        },
        (failure: unknown) => {
          if (signal.aborted) return;
          if (
            failure instanceof ControlScopeError
            || (failure instanceof ApiError && [401, 403, 404].includes(failure.status))
          ) {
            setData(undefined);
            setStatus("unavailable");
            if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
              onAccessChange(failure);
            }
          } else {
            setStatus("error");
          }
        },
      )
      .finally(() => {
        if (pending.current === controller) pending.current = null;
      });
  }, [access, onAccessChange]);

  useLayoutEffect(() => {
    load();
    return () => pending.current?.abort();
  }, [load]);

  useEffect(() => {
    if (!onSnapshot) return;
    if (status === "unavailable") {
      onSnapshot({ phase: "unavailable" });
    } else if (data) {
      const firstGap = data.groups.scopeEvidenceGaps.rows[0];
      onSnapshot({
        phase: "ready",
        total: attentionTotal(data.groups),
        scopeEvidenceGaps: data.groups.scopeEvidenceGaps.total,
        expiredExceptions: data.groups.expiredExceptions.total,
        overdueRemediations: data.groups.overdueRemediations.total,
        firstScopeGapHref: firstGap && attentionRowHref(firstGap),
      });
    } else {
      onSnapshot({ phase: status === "error" ? "error" : "loading" });
    }
  }, [data, onSnapshot, status]);

  return { data, status, retry: load };
}
