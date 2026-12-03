import { useCallback, useEffect, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { listManualEvidence } from "../controls/manualEvidenceTransport";
import { ControlScopeError, listControls, type Control, type ControlPage } from "../controls/transport";
import { isAuthError } from "./helpers";

const bounded = (signal: AbortSignal) => AbortSignal.any([signal, AbortSignal.timeout(10_000)]);

export function useManualEvidenceCandidates(access: WorkspaceAccess, onAuthFailure: (error?: ApiError) => void) {
  const [controls, setControls] = useState<ControlPage>();
  const [records, setRecords] = useState<Awaited<ReturnType<typeof listManualEvidence>>>();
  const [selectedControl, setSelectedControl] = useState<Control>();
  const [loadingControls, setLoadingControls] = useState(true);
  const [loadingRecords, setLoadingRecords] = useState(false);
  const [controlsError, setControlsError] = useState("");
  const [recordsError, setRecordsError] = useState("");
  const controlsRead = useRef<AbortController | null>(null);
  const recordsRead = useRef<AbortController | null>(null);

  const handleFailure = useCallback((failure: unknown) => {
    if (isAuthError(failure)) {
      onAuthFailure(failure);
      return true;
    }
    if (failure instanceof ControlScopeError || (failure instanceof ApiError && failure.status === 404)) {
      onAuthFailure();
      return true;
    }
    return false;
  }, [onAuthFailure]);

  const loadControls = useCallback(async (before: string | null = null) => {
    if (access.role !== "operator") return;
    controlsRead.current?.abort();
    const controller = new AbortController();
    controlsRead.current = controller;
    const { signal } = controller;
    setLoadingControls(true);
    setControlsError("");
    try {
      const page = await listControls(access, before, bounded(signal));
      if (!signal.aborted) setControls((current) => before && current ? {
        ...page, controls: [...current.controls, ...page.controls.filter((item) => !current.controls.some(({ id }) => id === item.id))],
      } : page);
    } catch (failure) {
      if (!signal.aborted && !handleFailure(failure)) setControlsError("Could not load controls.");
    } finally {
      if (!signal.aborted) setLoadingControls(false);
    }
  }, [access, handleFailure]);

  useEffect(() => {
    void loadControls();
    return () => {
      controlsRead.current?.abort();
      recordsRead.current?.abort();
    };
  }, [loadControls]);

  async function loadRecords(control: Control, before: string | null = null) {
    if (access.role !== "operator") return;
    recordsRead.current?.abort();
    const controller = new AbortController();
    recordsRead.current = controller;
    const { signal } = controller;
    setSelectedControl(control);
    if (!before) setRecords(undefined);
    setLoadingRecords(true);
    setRecordsError("");
    try {
      const page = await listManualEvidence(access, control.id, before, bounded(signal));
      if (!signal.aborted) setRecords((current) => before && current ? {
        ...page, evidence: [...current.evidence, ...page.evidence.filter((item) => !current.evidence.some(({ id }) => id === item.id))],
      } : page);
    } catch (failure) {
      if (!signal.aborted && !handleFailure(failure)) setRecordsError("Could not load manual evidence.");
    } finally {
      if (!signal.aborted) setLoadingRecords(false);
    }
  }

  return { controls, records, selectedControl, loadingControls, loadingRecords, controlsError, recordsError, loadControls, loadRecords };
}
