import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import {
  listProwlerEvidence,
  mergeProwlerEvidence,
  type ProwlerEvidencePage,
} from "../controls/prowlerEvidenceTransport";
import { ControlScopeError, listControls, type Control, type ControlPage } from "../controls/transport";
import { isAuthError } from "./helpers";

const bounded = (signal: AbortSignal) => AbortSignal.any([signal, AbortSignal.timeout(10_000)]);

export type ProwlerControlsState =
  | { kind: "demo_workspace" }
  | { kind: "loading" }
  | { kind: "error"; message: string }
  | { kind: "ready"; page: ControlPage; pagingStatus: "idle" | "loading" | "error" };

export type ProwlerRecordsState =
  | { kind: "idle" }
  | { kind: "loading"; control: Control }
  | { kind: "error"; control: Control; message: string; unavailable?: boolean }
  | { kind: "ready"; control: Control; page: ProwlerEvidencePage; pagingStatus: "idle" | "loading" | "error" };

/** Operator-only hook loading controls and retained Prowler scanner results for engagement creation. */
export function useProwlerEvidenceCandidates(
  access: WorkspaceAccess,
  onAuthFailure: (error?: ApiError) => void,
) {
  const { workspaceId, memberId, role } = access;
  const stableAccess = useMemo<WorkspaceAccess>(
    () => ({ workspaceId, memberId, role }),
    [workspaceId, memberId, role],
  );

  const [controlsState, setControlsState] = useState<ProwlerControlsState>(() =>
    stableAccess.workspaceId === "demo" ? { kind: "demo_workspace" } : { kind: "loading" },
  );
  const [recordsState, setRecordsState] = useState<ProwlerRecordsState>({ kind: "idle" });

  const controlsRead = useRef<AbortController | null>(null);
  const recordsRead = useRef<AbortController | null>(null);
  const controlsSeq = useRef(0);
  const recordsSeq = useRef(0);
  const onAuthFailureRef = useRef(onAuthFailure);

  useLayoutEffect(() => {
    onAuthFailureRef.current = onAuthFailure;
  });

  const abortAll = useCallback(() => {
    controlsRead.current?.abort();
    controlsRead.current = null;
    recordsRead.current?.abort();
    recordsRead.current = null;
  }, []);

  const handleFatalFailure = useCallback(
    (failure: unknown, treatNotFoundAsScopeLoss: boolean) => {
      if (isAuthError(failure)) {
        abortAll();
        onAuthFailureRef.current(failure);
        return true;
      }
      if (
        failure instanceof ControlScopeError
        || (treatNotFoundAsScopeLoss && failure instanceof ApiError && failure.status === 404)
      ) {
        abortAll();
        onAuthFailureRef.current();
        return true;
      }
      return false;
    },
    [abortAll],
  );

  const loadControls = useCallback(
    async (before: string | null = null) => {
      if (stableAccess.role !== "operator") return;
      if (stableAccess.workspaceId === "demo") {
        abortAll();
        setControlsState({ kind: "demo_workspace" });
        setRecordsState({ kind: "idle" });
        return;
      }
      controlsRead.current?.abort();
      const controller = new AbortController();
      controlsRead.current = controller;
      const seq = ++controlsSeq.current;
      const { signal } = controller;

      if (before === null) {
        setControlsState({ kind: "loading" });
      } else {
        setControlsState((current) =>
          current.kind === "ready" ? { ...current, pagingStatus: "loading" } : current,
        );
      }

      try {
        const page = await listControls(stableAccess, before, bounded(signal));
        if (signal.aborted || controlsSeq.current !== seq) return;
        setControlsState((current) => {
          if (before !== null && current.kind === "ready") {
            const existingIds = new Set(current.page.controls.map(({ id }) => id));
            const merged = [
              ...current.page.controls,
              ...page.controls.filter(({ id }) => !existingIds.has(id)),
            ];
            return {
              kind: "ready",
              page: { ...page, controls: merged },
              pagingStatus: "idle",
            };
          }
          return { kind: "ready", page, pagingStatus: "idle" };
        });
        if (before === null) {
          setRecordsState((current) => {
            if (current.kind === "idle") return current;
            const refreshed = page.controls.find(({ id }) => id === current.control.id);
            return refreshed ? { ...current, control: refreshed } : current;
          });
        }
      } catch (failure) {
        if (signal.aborted || controlsSeq.current !== seq) return;
        if (handleFatalFailure(failure, true)) return;
        if (before !== null) {
          setControlsState((current) =>
            current.kind === "ready" ? { ...current, pagingStatus: "error" } : current,
          );
        } else {
          setControlsState({ kind: "error", message: "Could not load controls." });
        }
      }
    },
    [abortAll, handleFatalFailure, stableAccess],
  );

  const loadRecords = useCallback(
    async (control: Control, before: string | null = null) => {
      if (stableAccess.role !== "operator" || stableAccess.workspaceId === "demo") return;
      recordsRead.current?.abort();
      const controller = new AbortController();
      recordsRead.current = controller;
      const seq = ++recordsSeq.current;
      const { signal } = controller;

      if (before === null) {
        setRecordsState({ kind: "loading", control });
      } else {
        setRecordsState((current) =>
          current.kind === "ready" && current.control.id === control.id
            ? { ...current, control, pagingStatus: "loading" }
            : { kind: "loading", control },
        );
      }

      try {
        const page = await listProwlerEvidence(stableAccess, control.id, before, bounded(signal));
        if (signal.aborted || recordsSeq.current !== seq) return;
        setRecordsState((current) => {
          if (before !== null && current.kind === "ready" && current.control.id === control.id) {
            return {
              kind: "ready",
              control,
              page: {
                ...page,
                evidence: mergeProwlerEvidence(current.page.evidence, page.evidence),
              },
              pagingStatus: "idle",
            };
          }
          return { kind: "ready", control, page, pagingStatus: "idle" };
        });
      } catch (failure) {
        if (signal.aborted || recordsSeq.current !== seq) return;
        if (handleFatalFailure(failure, false)) return;
        if (before !== null) {
          setRecordsState((current) =>
            current.kind === "ready" && current.control.id === control.id
              ? { ...current, pagingStatus: "error" }
              : {
                  kind: "error",
                  control,
                  message: "Could not load older Prowler scanner results.",
                },
          );
        } else if (failure instanceof ApiError && failure.status === 404) {
          setRecordsState({
            kind: "error",
            control,
            unavailable: true,
            message: "Prowler scanner results for this control are unavailable in this workspace.",
          });
        } else {
          setRecordsState({
            kind: "error",
            control,
            message: "Could not load Prowler scanner results.",
          });
        }
      }
    },
    [handleFatalFailure, stableAccess],
  );

  useEffect(() => {
    setRecordsState({ kind: "idle" });
    void loadControls(null);
    return () => {
      controlsSeq.current += 1;
      recordsSeq.current += 1;
      abortAll();
    };
  }, [abortAll, loadControls]);

  return {
    controlsState,
    recordsState,
    loadControls,
    loadRecords,
  };
}
