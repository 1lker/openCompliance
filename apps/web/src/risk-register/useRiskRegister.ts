import { useMutation, useQueryClient, type InfiniteData } from "@tanstack/react-query";
import { useCallback, useMemo, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { usePagedRecordsQuery } from "../data/usePagedRecordsQuery";
import { myWorkKeys } from "../my-work/queries";
import type { ScopePage } from "../program-scope/transport";
import { ApiError, isAuthError } from "../shared/apiError";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { useActionToast } from "../ui/feedback";
import { invalidateIso27001Readiness, riskRegisterKeys } from "./queries";
import { riskRecordHref } from "./route";
import { createRisk, listRisks, readRisk, reviseRisk, sameRiskOrigin, type Risk, type RiskDefinition } from "./transport";

type Receipt = { risk: Risk; confirmation: string; href?: string; state: "loading" | "error" };

function riskPin(risk: Risk) {
  return `${risk.id}:${risk.revision}`;
}

/** A revision read can omit the check exceptions the list loaded; they name the risk, not one revision. */
function keepListedExceptions(latest: Risk, listed?: Risk): Risk {
  return latest.exceptions.length > 0 || !listed ? latest : { ...latest, exceptions: listed.exceptions };
}

export function useRiskRegister(
  access: WorkspaceAccess,
  onAccessChange: (error?: ApiError) => void,
  onSaved?: (riskId: string) => void,
  query = "",
) {
  const onSavedRef = useRef(onSaved);
  onSavedRef.current = onSaved;
  const trimmedQuery = query.trim();
  const read = useCallback(
    (before: string | null, signal: AbortSignal) => listRisks(access, before, signal, trimmedQuery),
    [access, trimmedQuery],
  );
  const paged = usePagedRecordsQuery(riskRegisterKeys.risks(access, trimmedQuery), read);
  const { rejectScope: withdrawScope } = paged;
  const rejectScope = useCallback((failure: unknown) => {
    if (!withdrawScope(failure)) return false;
    if (isAuthError(failure)) onAccessChange(failure);
    return true;
  }, [onAccessChange, withdrawScope]);
  const records = useMemo(() => ({ ...paged, withdrawScope, rejectScope }), [paged, withdrawScope, rejectScope]);
  const queryClient = useQueryClient();
  const saveRisk = useMutation({
    mutationFn: ({ reference, input, requestId, signal }: {
      reference: Risk | undefined; input: RiskDefinition; requestId: string; signal: AbortSignal;
    }) => reference
      ? reviseRisk(access, reference, input, requestId, signal)
      : createRisk(access, input, requestId, signal),
    onSuccess: ({ risk }) => {
      void queryClient.invalidateQueries({ queryKey: riskRegisterKeys.revisions(access, risk.id), exact: true });
      void queryClient.invalidateQueries({ queryKey: myWorkKeys.all(access) });
      void invalidateIso27001Readiness(queryClient, access);
    },
  });
  const [form, setForm] = useState<"new" | Risk>();
  const [busy, setBusy] = useState(false);
  const toast = useActionToast();
  const [error, setError] = useState("");
  const [receipt, setReceipt] = useState<Receipt>();
  const pending = useRef(false);
  const requests = useRef(new Map<string, string>());
  const stale = useRef(new Set<string>());
  const initial = form === "new" ? undefined : form;
  const conflict = initial ? stale.current.has(riskPin(initial)) : false;

  function remember(risk: Risk) {
    const kept = keepListedExceptions(risk, records.page?.items.find(({ id }) => id === risk.id));
    records.remember(kept);
    if (queryClient.getQueryData(riskRegisterKeys.detail(access, kept.id)) !== undefined) {
      queryClient.setQueryData(riskRegisterKeys.detail(access, kept.id), kept);
    }
  }

  function forget(id: string) {
    queryClient.setQueriesData<InfiniteData<ScopePage<Risk>, string | null>>(
      { queryKey: riskRegisterKeys.riskLists(access) },
      (current) => current && {
        ...current,
        pages: current.pages.map((entry) => ({
          ...entry,
          items: entry.items.filter((item) => item.id !== id),
        })),
      },
    );
    queryClient.removeQueries({ queryKey: riskRegisterKeys.detail(access, id), exact: true });
    void queryClient.invalidateQueries({ queryKey: riskRegisterKeys.riskLists(access) });
    void queryClient.invalidateQueries({ queryKey: myWorkKeys.all(access) });
  }

  function refreshAfterBulk(riskIds: readonly string[]) {
    void queryClient.invalidateQueries({ queryKey: riskRegisterKeys.riskLists(access) });
    for (const riskId of riskIds) {
      void queryClient.invalidateQueries({ queryKey: riskRegisterKeys.detail(access, riskId), exact: true });
      void queryClient.invalidateQueries({ queryKey: riskRegisterKeys.revisions(access, riskId), exact: true });
    }
    void queryClient.invalidateQueries({ queryKey: myWorkKeys.all(access) });
    void invalidateIso27001Readiness(queryClient, access);
  }

  async function act(
    run: (signal: AbortSignal) => Promise<unknown>,
    onFailure: (failure: unknown) => void,
    handleScope: (failure: unknown) => boolean = records.rejectScope,
  ) {
    const signal = records.mutationSignal();
    if (!signal || signal.aborted || pending.current) return;
    pending.current = true;
    setBusy(true);
    setError("");
    try {
      await run(signal);
    } catch (failure) {
      if (!signal.aborted && !handleScope(failure)) onFailure(failure);
    } finally {
      if (!signal.aborted) {
        pending.current = false;
        setBusy(false);
      }
    }
  }

  async function readLatest(reference: Risk, minimum: number, signal: AbortSignal) {
    const latest = await readRisk(access, reference.id, withRequestTimeout(signal));
    if (!sameRiskOrigin(reference, latest) || latest.revision < minimum) {
      throw new Error("Current risk revision unavailable");
    }
    return latest;
  }

  /** Reads the risk again, at `minimum` or a later revision: by default the one after `reference`. */
  async function reloadRisk(reference: Risk, signal: AbortSignal, minimum = reference.revision + 1) {
    const latest = await readLatest(reference, minimum, signal);
    if (!signal.aborted) remember(latest);
  }

  async function confirmReceipt(saved: Receipt, signal: AbortSignal) {
    setReceipt({ ...saved, state: "loading" });
    try {
      const current = records.page?.items.find(({ id }) => id === saved.risk.id);
      const minimum = Math.max(saved.risk.revision, current?.revision ?? 0);
      const latest = await readLatest(saved.risk, minimum, signal);
      if (signal.aborted) return;
      remember(latest);
      onSavedRef.current?.(latest.id);
      toast.done(saved.confirmation, saved.href ? { href: saved.href } : undefined);
      setReceipt(undefined);
    } catch (failure) {
      if (!signal.aborted && !records.rejectScope(failure)) setReceipt({ ...saved, state: "error" });
    }
  }

  function save(input: RiskDefinition) {
    if (!form || conflict || receipt) return;
    const key = JSON.stringify([initial ? riskPin(initial) : null, input]);
    return act(async (signal) => {
      let requestId = requests.current.get(key);
      if (!requestId) {
        requestId = createRequestId();
        requests.current.set(key, requestId);
      }
      const result = await saveRisk.mutateAsync({ reference: initial, input, requestId, signal: withRequestTimeout(signal) });
      if (signal.aborted) return;
      requests.current.delete(key);
      const message = initial ? "Risk reassessment saved." : "Risk saved.";
      const href = initial ? undefined : riskRecordHref(result.risk.id);
      setForm(undefined);
      if (result.status === 200) {
        await confirmReceipt({ risk: result.risk, confirmation: message, href, state: "loading" }, signal);
      } else {
        remember(result.risk);
        onSavedRef.current?.(result.risk.id);
        toast.done(message, href ? { href } : undefined);
      }
    }, (failure) => {
      if (failure instanceof ApiError && failure.code === "request_id_reused") {
        requests.current.delete(key);
        setError("This request conflicts with an existing risk. Try saving again.");
      } else if (initial && failure instanceof ApiError && failure.status === 409 && failure.code === "revision_changed") {
        stale.current.add(riskPin(initial));
        setError("Load the latest revision to replace this draft before reassessing the risk.");
      } else {
        setError("Could not save the risk. Try again.");
      }
    }, records.withdrawScope);
  }

  function reload() {
    if (!conflict || !initial) return;
    return act(async (signal) => {
      const latest = await readLatest(initial, initial.revision + 1, signal);
      if (signal.aborted) return;
      remember(latest);
      stale.current.delete(riskPin(initial));
      setForm(latest);
    }, () => setError("Could not load the latest risk revision. Try again."));
  }

  return {
    records, form, initial, busy, error, conflict, receipt, save, reload, reloadRisk, remember, forget, refreshAfterBulk,
    retryReceipt: () => { if (receipt) void act((signal) => confirmReceipt(receipt, signal), () => undefined); },
    openForm: (risk: "new" | Risk) => {
      setError("");
      setForm(risk);
    },
    closeForm: () => setForm(undefined),
  };
}
