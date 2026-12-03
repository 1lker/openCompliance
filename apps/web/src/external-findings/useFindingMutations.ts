import { useCallback, useRef, useState, type Dispatch, type MutableRefObject, type SetStateAction } from "react";
import { ApiError } from "../api";
import {
  buildFindingsSearch,
  createErrorMessage,
  mergeUniqueFindings,
  mergeUniqueReports,
  reportErrorMessage,
  resolveRequestId,
  validateCreateFinding,
  validateRecordReport,
  type DetailState,
  type ListState,
  type RequestCache,
} from "./helpers";
import {
  createExternalFinding,
  ExternalFindingApiError,
  recordExternalFindingReport,
  type CreateFinding,
  type RecordReport,
  type Report,
  type ReportOutcome,
  type RetestOutcome,
} from "./transport";

export interface UseFindingMutationsOptions {
  workspaceId: string;
  memberId: string;
  isOperator: boolean;
  isTester: boolean;
  detailState: DetailState;
  scopeEpochRef: MutableRefObject<number>;
  revalidateSession: (
    failure: ApiError,
    signal: AbortSignal,
    options?: { allowNotFound?: boolean },
  ) => Promise<"scope_changed" | "confirmed_same">;
  onAccessChange: (error?: ApiError) => void;
  onNavigateSearch: (nextSearch: string, options?: { replace?: boolean }) => void;
  setListState: Dispatch<SetStateAction<ListState>>;
  setDetailState: Dispatch<SetStateAction<DetailState>>;
  refreshList: () => void;
  refreshDetail: () => void;
  setStatusAnnouncement: (message: string) => void;
}

/** Own CreateFinding and RecordReport form state, stable requestId retries, and immediate retirement. */
export function useFindingMutations({
  workspaceId,
  memberId,
  isOperator,
  isTester,
  detailState,
  scopeEpochRef,
  revalidateSession,
  onAccessChange,
  onNavigateSearch,
  setListState,
  setDetailState,
  refreshList,
  refreshDetail,
  setStatusAnnouncement,
}: UseFindingMutationsOptions) {
  const [createOpen, setCreateOpen] = useState(false);
  const [createTitle, setCreateTitle] = useState("");
  const [createScope, setCreateScope] = useState("");
  const [createTesterId, setCreateTesterId] = useState("");
  const [createOwnerId, setCreateOwnerId] = useState("");
  const [returnedTesterIds, setReturnedTesterIds] = useState<ReadonlySet<string>>(() => new Set());
  const [returnedOwnerIds, setReturnedOwnerIds] = useState<ReadonlySet<string>>(() => new Set());
  const [createSubmitted, setCreateSubmitted] = useState(false);
  const [creating, setCreating] = useState(false);
  const [createError, setCreateError] = useState("");

  const [assessedOn, setAssessedOn] = useState("");
  const [documentReference, setDocumentReference] = useState("");
  const [documentDigest, setDocumentDigest] = useState("");
  const [reportSummary, setReportSummary] = useState("");
  const [retestOutcome, setRetestOutcome] = useState<RetestOutcome>("resolved");
  const [reportSubmitted, setReportSubmitted] = useState(false);
  const [submittingReport, setSubmittingReport] = useState(false);
  const [reportError, setReportError] = useState("");

  const createRequestRef = useRef<RequestCache | null>(null);
  const reportRequestRef = useRef<RequestCache | null>(null);
  const createPendingRef = useRef(false);
  const reportPendingRef = useRef(false);

  const resetCreateForm = useCallback((closePanel: boolean) => {
    createRequestRef.current = null;
    setCreateTitle("");
    setCreateScope("");
    setCreateTesterId("");
    setCreateOwnerId("");
    setReturnedTesterIds(new Set());
    setReturnedOwnerIds(new Set());
    setCreateSubmitted(false);
    setCreating(false);
    setCreateError("");
    createPendingRef.current = false;
    if (closePanel) setCreateOpen(false);
  }, []);

  const resetReportForm = useCallback(() => {
    reportRequestRef.current = null;
    setAssessedOn("");
    setDocumentReference("");
    setDocumentDigest("");
    setReportSummary("");
    setRetestOutcome("resolved");
    setReportSubmitted(false);
    setSubmittingReport(false);
    setReportError("");
    reportPendingRef.current = false;
  }, []);

  const createValidation = validateCreateFinding(
    createTitle,
    createScope,
    createTesterId,
    createOwnerId,
    returnedTesterIds,
    returnedOwnerIds,
  );

  async function submitCreateFinding() {
    if (!isOperator || createPendingRef.current) return;
    setCreateSubmitted(true);
    setCreateError("");
    setStatusAnnouncement("");
    if (
      !createValidation.isValid
      || !returnedTesterIds.has(createValidation.normalizedTesterId)
      || !returnedOwnerIds.has(createValidation.normalizedOwnerId)
    ) {
      return;
    }

    const payloadBase = {
      workspaceId,
      memberId,
      title: createValidation.normalizedTitle,
      scope: createValidation.normalizedScope,
      testerMemberId: createValidation.normalizedTesterId,
      remediationOwnerMemberId: createValidation.normalizedOwnerId,
    };
    const requestId = resolveRequestId(createRequestRef, JSON.stringify(payloadBase));
    const body: CreateFinding = { ...payloadBase, requestId };

    createPendingRef.current = true;
    setCreating(true);
    const epoch = scopeEpochRef.current;
    const controller = new AbortController();
    try {
      const created = await createExternalFinding(
        body,
        AbortSignal.any([controller.signal, AbortSignal.timeout(10_000)]),
      );
      if (epoch !== scopeEpochRef.current) return;
      if (created.workspaceId !== workspaceId) {
        onAccessChange();
        return;
      }
      resetCreateForm(true);
      setStatusAnnouncement(`Finding "${created.title}" assigned to ${created.testerMemberId}.`);
      setListState((current) => current.kind !== "ready"
        ? { kind: "ready", findings: [created], nextAfter: null, loadedAt: new Date().toISOString() }
        : { ...current, findings: mergeUniqueFindings([created], current.findings), loadedAt: new Date().toISOString() });
      onNavigateSearch(buildFindingsSearch(created.id), { replace: false });
      refreshList();
    } catch (failure: unknown) {
      if (epoch !== scopeEpochRef.current) return;
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
        await revalidateSession(failure, controller.signal);
        return;
      }
      if (failure instanceof ExternalFindingApiError && failure.status === 409 && failure.reason === "request_id_reused") {
        createRequestRef.current = null;
      }
      setCreateError(createErrorMessage(failure));
    } finally {
      if (epoch === scopeEpochRef.current) {
        createPendingRef.current = false;
        setCreating(false);
      }
    }
  }

  const currentReports = detailState.kind === "ready" ? detailState.details.reports : [];
  const latestReport: Report | undefined = currentReports[0];
  const isRetest = currentReports.length > 0;
  const effectiveOutcome: ReportOutcome = isRetest ? retestOutcome : "finding_confirmed";
  const reportValidation = validateRecordReport(
    assessedOn,
    documentReference,
    documentDigest,
    reportSummary,
    isRetest,
    latestReport?.assessedOn,
  );

  async function submitReport() {
    if (!isTester || detailState.kind !== "ready" || reportPendingRef.current) return;
    const findingId = detailState.details.id;
    setReportSubmitted(true);
    setReportError("");
    setStatusAnnouncement("");
    if (!reportValidation.isValid) return;

    const payloadBase = {
      workspaceId,
      memberId,
      assessedOn: reportValidation.normalizedAssessedOn,
      documentReference: reportValidation.normalizedDocRef,
      documentDigest: reportValidation.normalizedDocDigest,
      summary: reportValidation.normalizedSummary,
      outcome: effectiveOutcome,
    };
    const requestId = resolveRequestId(reportRequestRef, JSON.stringify({ findingId, ...payloadBase }));
    const body: RecordReport = { ...payloadBase, requestId };

    reportPendingRef.current = true;
    setSubmittingReport(true);
    const epoch = scopeEpochRef.current;
    const controller = new AbortController();
    try {
      const savedReport = await recordExternalFindingReport(
        findingId,
        body,
        AbortSignal.any([controller.signal, AbortSignal.timeout(10_000)]),
      );
      if (epoch !== scopeEpochRef.current) return;

      resetReportForm();
      setStatusAnnouncement(
        savedReport.revisionNumber === 1
          ? "Original report recorded (revision 1)."
          : `Retest recorded (revision ${savedReport.revisionNumber}).`,
      );
      setDetailState((current) => (current.kind !== "ready" || current.details.id !== findingId) ? current : {
        ...current,
        details: { ...current.details, reports: mergeUniqueReports(current.details.reports, [savedReport]) },
        loadedAt: new Date().toISOString(),
      });
      refreshDetail();
    } catch (failure: unknown) {
      if (epoch !== scopeEpochRef.current) return;
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
        await revalidateSession(failure, controller.signal);
        return;
      }
      if (failure instanceof ApiError && failure.status === 404) {
        const result = await revalidateSession(failure, controller.signal, { allowNotFound: true });
        if (result === "confirmed_same" && epoch === scopeEpochRef.current) {
          resetReportForm();
          setDetailState({ kind: "unavailable", findingId });
          refreshList();
        }
        return;
      }
      if (failure instanceof ExternalFindingApiError && failure.status === 409) {
        if (failure.reason === "request_id_reused") reportRequestRef.current = null;
        setReportError(reportErrorMessage(failure));
        if (
          failure.reason === "original_report_required"
          || failure.reason === "original_report_already_recorded"
          || failure.reason === "retest_precedes_prior_assessment"
        ) {
          refreshDetail();
        }
        return;
      }
      setReportError(reportErrorMessage(failure));
    } finally {
      if (epoch === scopeEpochRef.current) {
        reportPendingRef.current = false;
        setSubmittingReport(false);
      }
    }
  }

  return {
    resetCreateForm,
    resetReportForm,
    createForm: {
      isOpen: createOpen,
      open: () => setCreateOpen(true),
      close: () => resetCreateForm(true),
      title: createTitle,
      setTitle: setCreateTitle,
      scope: createScope,
      setScope: setCreateScope,
      testerId: createTesterId,
      setTesterId: setCreateTesterId,
      ownerId: createOwnerId,
      setOwnerId: setCreateOwnerId,
      setReturnedTesterIds,
      setReturnedOwnerIds,
      submitted: createSubmitted,
      busy: creating,
      error: createError,
      validation: createValidation,
      submit: submitCreateFinding,
    },
    reportForm: {
      isRetest,
      latestReport,
      assessedOn,
      setAssessedOn,
      documentReference,
      setDocumentReference,
      documentDigest,
      setDocumentDigest,
      summary: reportSummary,
      setSummary: setReportSummary,
      retestOutcome,
      setRetestOutcome,
      submitted: reportSubmitted,
      busy: submittingReport,
      error: reportError,
      validation: reportValidation,
      submit: submitReport,
    },
  };
}
