import { formatCount } from "../i18n/incidents-actions-registers";
import { useTranslation } from "react-i18next";
import { useCallback, useRef, useState, type Dispatch, type MutableRefObject, type SetStateAction } from "react";
import { uploadFailureMessages } from "../evidence-documents/DocumentUploadDrawer";
import { personInSentence } from "../program-scope/ScopeRecords";
import { ApiError, isAuthError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { useActionToast } from "../ui/feedback";
import {
  buildFindingsRouteSearch,
  createErrorMessage,
  filterFindings,
  mergeUniqueFindings,
  mergeUniqueReports,
  reportErrorMessage,
  resolveRequestId,
  UNFILTERED_FINDINGS_KEY,
  validateCreateFinding,
  validateRecordReport,
  type DetailState,
  type FindingsRoute,
  type ListState,
  type ReportDocumentMode,
  type RequestCache,
} from "./helpers";
import {
  createExternalFinding,
  recordExternalFindingReport,
  uploadReportFile,
  type CreateFinding,
  type RecordReport,
  type Report,
  type ReportFile,
  type ReportOutcome,
  type RetestOutcome,
} from "./transport";

export interface UseFindingMutationsOptions {
  workspaceId: string;
  memberId: string;
  isOperator: boolean;
  isTester: boolean;
  route: FindingsRoute;
  detailState: DetailState;
  isFirstReportPage: boolean;
  scopeEpochRef: MutableRefObject<number>;
  revalidateSession: (
    failure: ApiError,
    signal: AbortSignal,
    options?: { allowNotFound?: boolean },
  ) => Promise<"scope_changed" | "confirmed_same">;
  onAccessChange: (error?: ApiError) => void;
  onNavigateSearch: (nextSearch: string, options?: { replace?: boolean; settled?: boolean }) => void;
  setListState: Dispatch<SetStateAction<ListState>>;
  setDetailState: Dispatch<SetStateAction<DetailState>>;
  refreshList: () => void;
  refreshDetail: () => void;
  resetDetailToFirstPage: (findingId: string) => void;
}

/** Own CreateFinding and RecordReport form state, stable requestId retries, and immediate retirement. */
export function useFindingMutations({
  workspaceId,
  memberId,
  isOperator,
  isTester,
  route,
  detailState,
  isFirstReportPage,
  scopeEpochRef,
  revalidateSession,
  onAccessChange,
  onNavigateSearch,
  setListState,
  setDetailState,
  refreshList,
  refreshDetail,
  resetDetailToFirstPage,
}: UseFindingMutationsOptions) {
  const { t: auditT } = useTranslation("audit-review");
  const { t } = useTranslation("incidents-actions-registers");
  const toast = useActionToast();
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
  const [documentMode, setDocumentMode] = useState<ReportDocumentMode>("file");
  const [reportFile, setReportFile] = useState<File | null>(null);
  const [documentReference, setDocumentReference] = useState("");
  const [documentDigest, setDocumentDigest] = useState("");
  const [reportSummary, setReportSummary] = useState("");
  const [retestOutcome, setRetestOutcome] = useState<RetestOutcome | null>(null);
  const [reportDrawerOpen, setReportDrawerOpen] = useState(false);
  const [reportSubmitted, setReportSubmitted] = useState(false);
  const [submittingReport, setSubmittingReport] = useState(false);
  const [reportError, setReportError] = useState("");

  const createRequestRef = useRef<RequestCache | null>(null);
  const reportRequestRef = useRef<RequestCache | null>(null);
  const uploadRequestRef = useRef<RequestCache | null>(null);
  const uploadedFileRef = useRef<{ key: string; file: ReportFile } | null>(null);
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
    uploadRequestRef.current = null;
    uploadedFileRef.current = null;
    setAssessedOn("");
    setDocumentMode("file");
    setReportFile(null);
    setDocumentReference("");
    setDocumentDigest("");
    setReportSummary("");
    setRetestOutcome(null);
    setReportSubmitted(false);
    setSubmittingReport(false);
    setReportError("");
    setReportDrawerOpen(false);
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
        withRequestTimeout(controller.signal),
      );
      if (epoch !== scopeEpochRef.current) return;
      if (created.workspaceId !== workspaceId) {
        onAccessChange();
        return;
      }
      resetCreateForm(true);
      toast.done(auditT("findingAssigned", { title: created.title, tester: personInSentence(created.tester ?? created.testerMemberId) }));
      setListState((current) => {
        if (current.kind !== "ready") {
          return {
            kind: "ready",
            findings: [created],
            total: 1,
            nextAfter: null,
            loadedAfter: null,
            loadedFilterKey: UNFILTERED_FINDINGS_KEY,
            loadedAt: new Date().toISOString(),
          };
        }
        const merged = mergeUniqueFindings([created], current.findings);
        const added = merged.length - current.findings.length;
        return {
          ...current,
          findings: merged,
          total: current.total !== null ? current.total + added : null,
          loadedAt: new Date().toISOString(),
        };
      });
      // DESIGN.md 1.6 & 1.2: open the newly created record in the peek on desktop, or its record page below 640 px.
      const narrow = typeof window !== "undefined" && window.matchMedia("(width < 40rem)").matches;
      const matchesFilters = filterFindings([created], route.q, route.status).length > 0;
      const baseRoute = matchesFilters
        ? { ...route, after: null }
        : { ...route, q: "", status: [], after: null };
      onNavigateSearch(
        buildFindingsRouteSearch(
          narrow
            ? { ...baseRoute, peekId: null, findingId: created.id, tab: "reports" }
            : { ...baseRoute, findingId: null, peekId: created.id },
        ),
        { replace: false },
      );
      refreshList();
    } catch (failure: unknown) {
      if (epoch !== scopeEpochRef.current) return;
      if (isAuthError(failure)) {
        await revalidateSession(failure, controller.signal);
        return;
      }
      if (failure instanceof ApiError && failure.status === 409 && failure.reason === "request_id_reused") {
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

  const latestReport: Report | undefined = detailState.kind === "ready"
    ? (detailState.latestReport ?? detailState.details.reports[0])
    : undefined;
  const isRetest = latestReport !== undefined;
  const effectiveOutcome: ReportOutcome | null = isRetest ? retestOutcome : "finding_confirmed";
  const fileLimits = detailState.kind === "ready" ? detailState.details.reportFileLimits : null;
  const effectiveDocumentMode: ReportDocumentMode = fileLimits === null ? "custodian" : documentMode;
  const reportValidation = validateRecordReport(
    assessedOn,
    { mode: effectiveDocumentMode, file: reportFile, limits: fileLimits, documentReference, documentDigest },
    reportSummary,
    isRetest,
    latestReport?.assessedOn,
    retestOutcome,
  );

  async function submitReport() {
    if (!isTester || detailState.kind !== "ready" || reportPendingRef.current) return;
    const findingId = detailState.details.id;
    setReportSubmitted(true);
    setReportError("");
    if (!reportValidation.isValid || effectiveOutcome === null) return;

    reportPendingRef.current = true;
    setSubmittingReport(true);
    const epoch = scopeEpochRef.current;
    const controller = new AbortController();
    let uploading = false;
    try {
      let document: Pick<RecordReport, "documentReference" | "documentDigest" | "reportFileId">;
      if (effectiveDocumentMode === "file" && reportFile) {
        const key = JSON.stringify([findingId, reportFile.name, reportFile.size, reportFile.type, reportFile.lastModified]);
        let stored = uploadedFileRef.current?.key === key ? uploadedFileRef.current.file : null;
        if (!stored) {
          uploading = true;
          stored = await uploadReportFile(
            { workspaceId, memberId },
            findingId,
            reportFile,
            resolveRequestId(uploadRequestRef, key),
            controller.signal,
          );
          if (epoch !== scopeEpochRef.current) return;
          uploading = false;
          uploadedFileRef.current = { key, file: stored };
        }
        document = { reportFileId: stored.id };
      } else {
        document = {
          documentReference: reportValidation.normalizedDocRef,
          documentDigest: reportValidation.normalizedDocDigest,
        };
      }
      const payloadBase = {
        workspaceId,
        memberId,
        assessedOn: reportValidation.normalizedAssessedOn,
        ...document,
        summary: reportValidation.normalizedSummary,
        outcome: effectiveOutcome,
      };
      const requestId = resolveRequestId(reportRequestRef, JSON.stringify({ findingId, ...payloadBase }));
      const body: RecordReport = { ...payloadBase, requestId };
      const savedReport = await recordExternalFindingReport(
        findingId,
        body,
        withRequestTimeout(controller.signal),
      );
      if (epoch !== scopeEpochRef.current) return;

      resetReportForm();
      toast.done(
        savedReport.revisionNumber === 1
          ? t("originalReportRecordedRevision1")
          : t("retestRecorded", { revision: formatCount(savedReport.revisionNumber) }),
      );
      setDetailState((current) => (current.kind !== "ready" || current.details.id !== findingId) ? current : {
        ...current,
        latestReport: savedReport,
        details: {
          ...current.details,
          latestOutcome: savedReport.outcome,
          reports: isFirstReportPage
            ? mergeUniqueReports(current.details.reports, [savedReport])
            : [savedReport],
        },
        loadedAt: new Date().toISOString(),
      });
      setListState((current) => current.kind !== "ready" ? current : {
        ...current,
        findings: current.findings.map((item) =>
          item.id === findingId ? { ...item, latestOutcome: savedReport.outcome } : item,
        ),
      });
      resetDetailToFirstPage(findingId);
      refreshList();
    } catch (failure: unknown) {
      if (epoch !== scopeEpochRef.current) return;
      if (isAuthError(failure)) {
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
      if (failure instanceof ApiError && failure.status === 409) {
        if (failure.reason === "request_id_reused") {
          if (uploading) uploadRequestRef.current = null;
          else reportRequestRef.current = null;
        }
        setReportError(reportErrorMessage(failure));
        if (
          failure.reason === "original_report_required"
          || failure.reason === "original_report_already_recorded"
          || failure.reason === "retest_precedes_prior_assessment"
        ) {
          resetDetailToFirstPage(findingId);
        }
        return;
      }
      const uploadFailure = failure instanceof ApiError && failure.reason
        ? uploadFailureMessages[failure.reason]
        : undefined;
      if (uploadFailure) {
        if (failure instanceof ApiError && failure.reason === "document_storage_unavailable") refreshDetail();
        setReportError(uploadFailure);
        return;
      }
      if (failure instanceof ApiError && failure.reason === "report_file_unavailable") {
        // The stored file can no longer back this report: the next attempt uploads it again.
        uploadedFileRef.current = null;
        uploadRequestRef.current = null;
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
      isOpen: reportDrawerOpen,
      setOpen: (open: boolean) => { if (open) setReportDrawerOpen(true); else resetReportForm(); },
      isRetest,
      latestReport,
      assessedOn,
      setAssessedOn,
      fileLimits,
      documentMode: effectiveDocumentMode,
      setDocumentMode,
      file: reportFile,
      setFile: setReportFile,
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
