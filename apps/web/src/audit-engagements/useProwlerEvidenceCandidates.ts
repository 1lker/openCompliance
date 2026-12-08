import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import {
  listControlProwlerFindings,
  listProwlerEvidence,
  listProwlerScanFindings,
  listProwlerScanImports,
  mergeProwlerEvidence,
  mergeProwlerFindings,
  readProwlerFindingVerification,
  type FindingVerificationReceipt,
  type ProwlerControlFindingsResponse,
  type ProwlerEvidencePage,
  type ProwlerFindingsPage,
  type ProwlerFindingView,
  type ProwlerScanImportPage,
  type ProwlerScanImportSummary,
} from "../controls/prowlerEvidenceTransport";
import { ControlScopeError, listControls, type Control, type ControlPage } from "../controls/transport";
import { lacksViewCapability } from "../workspace-session/capabilities";
import { isAuthError } from "./helpers";
import { loadOperatorCheckReview } from "./transport";
import type { AuditSelection } from "./types";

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

export type ProwlerControlFindingsState =
  | { kind: "idle" }
  | { kind: "loading"; control: Control }
  | { kind: "error"; control: Control; message: string; unavailable?: boolean }
  | { kind: "ready"; control: Control; data: ProwlerControlFindingsResponse; pagingStatus: "idle" | "loading" | "error" };

export type ProwlerScansState =
  | { kind: "idle" }
  | { kind: "demo_workspace" }
  | { kind: "unauthorized" }
  | { kind: "loading" }
  | { kind: "error"; message: string }
  | { kind: "ready"; page: ProwlerScanImportPage; pagingStatus: "idle" | "loading" | "error" };

export type ProwlerScanFindingsState =
  | { kind: "idle" }
  | { kind: "loading"; scan: ProwlerScanImportSummary }
  | { kind: "error"; scan: ProwlerScanImportSummary; message: string; unavailable?: boolean }
  | { kind: "ready"; scan: ProwlerScanImportSummary; page: ProwlerFindingsPage; pagingStatus: "idle" | "loading" | "error" };

export type FindingReceiptState =
  | { kind: "idle" }
  | { kind: "loading"; findingId: string }
  | { kind: "error"; findingId: string; message: string }
  | { kind: "ready"; findingId: string; receipt: FindingVerificationReceipt };

export type ResolveFindingResult =
  | { ok: true; selection: AuditSelection; label: string }
  | { ok: false; message: string };

/**
 * Operator-only hook loading controls, full-scan Prowler findings (by control or by imported scan),
 * legacy single-check Prowler scanner results, offline verification receipts, and current check
 * revision digests for engagement creation.
 */
export function useProwlerEvidenceCandidates(
  access: WorkspaceAccess,
  onAuthFailure: (error?: ApiError) => void,
) {
  const { workspaceId, memberId, role } = access;
  const stableAccess = useMemo<WorkspaceAccess>(
    () => ({ workspaceId, memberId, role }),
    [workspaceId, memberId, role],
  );
  const canReadScans =
    access.role === "operator"
    && access.workspaceId !== "demo"
    && !lacksViewCapability(access, "prowler-scans");

  const [controlsState, setControlsState] = useState<ProwlerControlsState>(() =>
    stableAccess.workspaceId === "demo" ? { kind: "demo_workspace" } : { kind: "loading" },
  );
  const [recordsState, setRecordsState] = useState<ProwlerRecordsState>({ kind: "idle" });
  const [controlFindingsState, setControlFindingsState] = useState<ProwlerControlFindingsState>({ kind: "idle" });
  const [scansState, setScansState] = useState<ProwlerScansState>(() =>
    stableAccess.workspaceId === "demo" ? { kind: "demo_workspace" } : { kind: "idle" },
  );
  const [scanFindingsState, setScanFindingsState] = useState<ProwlerScanFindingsState>({ kind: "idle" });
  const [receiptState, setReceiptState] = useState<FindingReceiptState>({ kind: "idle" });
  const [resolvingFindingId, setResolvingFindingId] = useState<string | null>(null);

  const controlsRead = useRef<AbortController | null>(null);
  const recordsRead = useRef<AbortController | null>(null);
  const controlFindingsRead = useRef<AbortController | null>(null);
  const scansRead = useRef<AbortController | null>(null);
  const scanFindingsRead = useRef<AbortController | null>(null);
  const receiptRead = useRef<AbortController | null>(null);
  const resolveRead = useRef<AbortController | null>(null);

  const controlsSeq = useRef(0);
  const recordsSeq = useRef(0);
  const controlFindingsSeq = useRef(0);
  const scansSeq = useRef(0);
  const scanFindingsSeq = useRef(0);
  const receiptSeq = useRef(0);
  const resolveSeq = useRef(0);
  const onAuthFailureRef = useRef(onAuthFailure);

  useLayoutEffect(() => {
    onAuthFailureRef.current = onAuthFailure;
  });

  const abortAll = useCallback(() => {
    controlsRead.current?.abort();
    controlsRead.current = null;
    recordsRead.current?.abort();
    recordsRead.current = null;
    controlFindingsRead.current?.abort();
    controlFindingsRead.current = null;
    scansRead.current?.abort();
    scansRead.current = null;
    scanFindingsRead.current?.abort();
    scanFindingsRead.current = null;
    receiptRead.current?.abort();
    receiptRead.current = null;
    resolveRead.current?.abort();
    resolveRead.current = null;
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
        setControlFindingsState({ kind: "idle" });
        setScansState({ kind: "demo_workspace" });
        setScanFindingsState({ kind: "idle" });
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
          setControlFindingsState((current) => {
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
        } else if (failure instanceof ApiError && failure.status === 409) {
          setRecordsState({
            kind: "error",
            control,
            message: "Prowler scanner results for this control could not be loaded due to a conflict.",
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

  const loadControlFindings = useCallback(
    async (control: Control, after: string | null = null) => {
      if (stableAccess.role !== "operator" || stableAccess.workspaceId === "demo") return;
      controlFindingsRead.current?.abort();
      const controller = new AbortController();
      controlFindingsRead.current = controller;
      const seq = ++controlFindingsSeq.current;
      const { signal } = controller;

      if (after === null) {
        setControlFindingsState({ kind: "loading", control });
      } else {
        setControlFindingsState((current) =>
          current.kind === "ready" && current.control.id === control.id
            ? { ...current, control, pagingStatus: "loading" }
            : { kind: "loading", control },
        );
      }

      try {
        const data = await listControlProwlerFindings(
          stableAccess,
          control.id,
          { after },
          bounded(signal),
        );
        if (signal.aborted || controlFindingsSeq.current !== seq) return;
        setControlFindingsState((current) => {
          if (after !== null && current.kind === "ready" && current.control.id === control.id) {
            return {
              kind: "ready",
              control,
              data: {
                ...data,
                findings: mergeProwlerFindings(current.data.findings, data.findings),
              },
              pagingStatus: "idle",
            };
          }
          return { kind: "ready", control, data, pagingStatus: "idle" };
        });
      } catch (failure) {
        if (signal.aborted || controlFindingsSeq.current !== seq) return;
        if (handleFatalFailure(failure, false)) return;
        if (after !== null) {
          setControlFindingsState((current) =>
            current.kind === "ready" && current.control.id === control.id
              ? { ...current, pagingStatus: "error" }
              : {
                  kind: "error",
                  control,
                  message: "Could not load more Prowler scan findings.",
                },
          );
        } else if (failure instanceof ApiError && failure.status === 404) {
          setControlFindingsState({
            kind: "error",
            control,
            unavailable: true,
            message: "Prowler scan findings for this control are unavailable in this workspace.",
          });
        } else if (failure instanceof ApiError && failure.status === 409) {
          setControlFindingsState({
            kind: "error",
            control,
            message: "Prowler scan findings for this control could not be loaded due to a conflict.",
          });
        } else {
          setControlFindingsState({
            kind: "error",
            control,
            message: "Could not load Prowler scan findings.",
          });
        }
      }
    },
    [handleFatalFailure, stableAccess],
  );

  const browseControl = useCallback(
    (control: Control) => {
      void loadControlFindings(control, null);
      void loadRecords(control, null);
    },
    [loadControlFindings, loadRecords],
  );

  const loadScans = useCallback(
    async (after: string | null = null) => {
      if (stableAccess.workspaceId === "demo") {
        setScansState({ kind: "demo_workspace" });
        setScanFindingsState({ kind: "idle" });
        return;
      }
      if (!canReadScans) {
        setScansState({ kind: "unauthorized" });
        setScanFindingsState({ kind: "idle" });
        return;
      }
      scansRead.current?.abort();
      const controller = new AbortController();
      scansRead.current = controller;
      const seq = ++scansSeq.current;
      const { signal } = controller;

      if (after === null) {
        setScansState({ kind: "loading" });
      } else {
        setScansState((current) =>
          current.kind === "ready" ? { ...current, pagingStatus: "loading" } : current,
        );
      }

      try {
        const page = await listProwlerScanImports(stableAccess, after, bounded(signal));
        if (signal.aborted || scansSeq.current !== seq) return;
        setScansState((current) => {
          if (after !== null && current.kind === "ready") {
            const existingIds = new Set(current.page.imports.map(({ id }) => id));
            const merged = [
              ...current.page.imports,
              ...page.imports.filter(({ id }) => !existingIds.has(id)),
            ];
            return {
              kind: "ready",
              page: { ...page, imports: merged },
              pagingStatus: "idle",
            };
          }
          return { kind: "ready", page, pagingStatus: "idle" };
        });
      } catch (failure) {
        if (signal.aborted || scansSeq.current !== seq) return;
        if (handleFatalFailure(failure, false)) return;
        if (after !== null) {
          setScansState((current) =>
            current.kind === "ready" ? { ...current, pagingStatus: "error" } : current,
          );
        } else if (failure instanceof ApiError && failure.status === 404) {
          setScansState({ kind: "error", message: "Imported Prowler scans are unavailable in this workspace." });
        } else if (failure instanceof ApiError && failure.status === 409) {
          setScansState({ kind: "error", message: "Imported Prowler scans could not be loaded due to a conflict." });
        } else {
          setScansState({ kind: "error", message: "Could not load imported Prowler scans." });
        }
      }
    },
    [canReadScans, handleFatalFailure, stableAccess],
  );

  const loadScanFindings = useCallback(
    async (scan: ProwlerScanImportSummary, after: string | null = null) => {
      if (!canReadScans) return;
      scanFindingsRead.current?.abort();
      const controller = new AbortController();
      scanFindingsRead.current = controller;
      const seq = ++scanFindingsSeq.current;
      const { signal } = controller;

      if (after === null) {
        setScanFindingsState({ kind: "loading", scan });
      } else {
        setScanFindingsState((current) =>
          current.kind === "ready" && current.scan.id === scan.id
            ? { ...current, scan, pagingStatus: "loading" }
            : { kind: "loading", scan },
        );
      }

      try {
        const page = await listProwlerScanFindings(stableAccess, scan.id, { after }, bounded(signal));
        if (signal.aborted || scanFindingsSeq.current !== seq) return;
        setScanFindingsState((current) => {
          if (after !== null && current.kind === "ready" && current.scan.id === scan.id) {
            return {
              kind: "ready",
              scan,
              page: {
                ...page,
                findings: mergeProwlerFindings(current.page.findings, page.findings),
              },
              pagingStatus: "idle",
            };
          }
          return { kind: "ready", scan, page, pagingStatus: "idle" };
        });
      } catch (failure) {
        if (signal.aborted || scanFindingsSeq.current !== seq) return;
        if (handleFatalFailure(failure, false)) return;
        if (after !== null) {
          setScanFindingsState((current) =>
            current.kind === "ready" && current.scan.id === scan.id
              ? { ...current, pagingStatus: "error" }
              : { kind: "error", scan, message: "Could not load more findings for this Prowler scan." },
          );
        } else if (failure instanceof ApiError && failure.status === 404) {
          setScanFindingsState({
            kind: "error",
            scan,
            unavailable: true,
            message: "Findings for this Prowler scan are unavailable in this workspace.",
          });
        } else if (failure instanceof ApiError && failure.status === 409) {
          setScanFindingsState({
            kind: "error",
            scan,
            message: "Findings for this Prowler scan could not be loaded due to a conflict.",
          });
        } else {
          setScanFindingsState({
            kind: "error",
            scan,
            message: "Could not load findings for this Prowler scan.",
          });
        }
      }
    },
    [canReadScans, handleFatalFailure, stableAccess],
  );

  const clearFindingReceipt = useCallback(() => {
    receiptRead.current?.abort();
    receiptRead.current = null;
    receiptSeq.current += 1;
    setReceiptState({ kind: "idle" });
  }, []);

  const loadFindingReceipt = useCallback(
    async (finding: ProwlerFindingView) => {
      if (!canReadScans) return;
      receiptRead.current?.abort();
      const controller = new AbortController();
      receiptRead.current = controller;
      const seq = ++receiptSeq.current;
      const { signal } = controller;

      setReceiptState({ kind: "loading", findingId: finding.id });

      try {
        const receipt = await readProwlerFindingVerification(
          stableAccess,
          finding.scanId,
          finding.id,
          bounded(signal),
        );
        if (signal.aborted || receiptSeq.current !== seq) return;
        setReceiptState({ kind: "ready", findingId: finding.id, receipt });
      } catch (failure) {
        if (signal.aborted || receiptSeq.current !== seq) return;
        if (handleFatalFailure(failure, false)) return;
        const message =
          failure instanceof ApiError && failure.status === 404
            ? "Verification receipt is unavailable for this finding."
            : failure instanceof ApiError && failure.status === 409
              ? "Verification receipt could not be loaded due to a conflict."
              : "Could not load verification receipt.";
        setReceiptState({ kind: "error", findingId: finding.id, message });
      }
    },
    [canReadScans, handleFatalFailure, stableAccess],
  );

  const resolveFindingForPin = useCallback(
    async (finding: ProwlerFindingView): Promise<ResolveFindingResult> => {
      if (stableAccess.role !== "operator" || stableAccess.workspaceId === "demo") {
        return { ok: false, message: "Operator workspace access is required to pin Prowler findings." };
      }
      resolveRead.current?.abort();
      const controller = new AbortController();
      resolveRead.current = controller;
      const seq = ++resolveSeq.current;
      const { signal } = controller;

      setResolvingFindingId(finding.id);

      try {
        const review = await loadOperatorCheckReview(finding.checkId, bounded(signal));
        if (signal.aborted || resolveSeq.current !== seq) {
          return { ok: false, message: "" };
        }
        if (
          review.workspaceId !== stableAccess.workspaceId
          || review.memberId !== stableAccess.memberId
          || review.role !== stableAccess.role
        ) {
          handleFatalFailure(new ControlScopeError(), false);
          return { ok: false, message: "" };
        }
        return {
          ok: true,
          selection: {
            kind: "check",
            checkId: finding.checkId,
            evidenceRevisionDigest: review.evidenceRevisionDigest,
          },
          label: `${finding.checkTitle} · ${finding.prowlerCheckId}`,
        };
      } catch (failure) {
        if (signal.aborted || resolveSeq.current !== seq) {
          return { ok: false, message: "" };
        }
        if (handleFatalFailure(failure, false)) {
          return { ok: false, message: "" };
        }
        if (failure instanceof ApiError && failure.status === 404) {
          return {
            ok: false,
            message: "This Prowler finding check is no longer available in this workspace.",
          };
        }
        if (failure instanceof ApiError && failure.status === 409) {
          return {
            ok: false,
            message: "This Prowler finding check could not be pinned due to a conflict.",
          };
        }
        return {
          ok: false,
          message: "Could not resolve the current evidence revision for this Prowler finding. Try again.",
        };
      } finally {
        if (resolveSeq.current === seq) {
          setResolvingFindingId(null);
        }
      }
    },
    [handleFatalFailure, stableAccess],
  );

  useEffect(() => {
    setRecordsState({ kind: "idle" });
    setControlFindingsState({ kind: "idle" });
    setScansState(stableAccess.workspaceId === "demo" ? { kind: "demo_workspace" } : { kind: "idle" });
    setScanFindingsState({ kind: "idle" });
    setReceiptState({ kind: "idle" });
    setResolvingFindingId(null);
    void loadControls(null);
    return () => {
      controlsSeq.current += 1;
      recordsSeq.current += 1;
      controlFindingsSeq.current += 1;
      scansSeq.current += 1;
      scanFindingsSeq.current += 1;
      receiptSeq.current += 1;
      resolveSeq.current += 1;
      abortAll();
    };
  }, [abortAll, loadControls, stableAccess.workspaceId]);

  return {
    canReadScans,
    controlsState,
    recordsState,
    controlFindingsState,
    scansState,
    scanFindingsState,
    receiptState,
    resolvingFindingId,
    loadControls,
    loadRecords,
    loadControlFindings,
    browseControl,
    loadScans,
    loadScanFindings,
    loadFindingReceipt,
    clearFindingReceipt,
    resolveFindingForPin,
  };
}
