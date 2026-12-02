import { Badge } from "@astryxdesign/core/Badge";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import type { ISODateString } from "@astryxdesign/core/Calendar";
import { Code } from "@astryxdesign/core/Code";
import { DateInput } from "@astryxdesign/core/DateInput";
import { Divider } from "@astryxdesign/core/Divider";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Icon, type IconName } from "@astryxdesign/core/Icon";
import { List, ListItem } from "@astryxdesign/core/List";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { Spinner } from "@astryxdesign/core/Spinner";
import { pixel, proportional, Table } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { VStack } from "@astryxdesign/core/VStack";
import {
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
  type FormEvent,
  type Ref,
} from "react";
import { ApiError, loadSession, type WorkspaceAccess } from "./api";
import {
  codePointLength,
  createExternalFinding,
  createRequestId,
  ExternalFindingApiError,
  getExternalFinding,
  isValidDocumentDigest,
  isValidDocumentReference,
  isValidId,
  isValidIsoDate,
  listExternalFindings,
  recordExternalFindingReport,
  type CreateFinding,
  type Finding,
  type FindingDetails,
  type RecordReport,
  type Report,
  type ReportOutcome,
  type RetestOutcome,
} from "./externalFindingsApi";
import { CheckTimestamp } from "./WorkspaceOverview";
import "./external-findings.css";

export interface ExternalFindingsProps {
  access: WorkspaceAccess;
  search: string;
  verifyingNavigation?: boolean;
  onNavigateSearch: (nextSearch: string, options?: { replace?: boolean }) => void;
  onAccessChange: (error?: ApiError) => void;
}

type ListState =
  | { kind: "loading" }
  | { kind: "error" }
  | { kind: "unavailable" }
  | {
      kind: "ready";
      findings: Finding[];
      nextAfter: string | null;
      loadedAt: string;
      stale?: boolean;
    };

type DetailState =
  | { kind: "idle" }
  | { kind: "loading"; findingId: string }
  | { kind: "unavailable"; findingId: string }
  | { kind: "error"; findingId: string }
  | {
      kind: "ready";
      details: FindingDetails;
      loadedAt: string;
      stale?: boolean;
    };

type RequestCache = {
  key: string;
  requestId: string;
};

type OutcomeDisplay = {
  label: string;
  icon: IconName;
  variant: "orange" | "teal" | "error" | "warning";
  toneClass: string;
};

const OUTCOME_DISPLAY: Record<ReportOutcome, OutcomeDisplay> = {
  finding_confirmed: {
    label: "Finding confirmed",
    icon: "warning",
    variant: "orange",
    toneClass: "finding-outcome-confirmed",
  },
  resolved: {
    label: "Resolved",
    icon: "checkDouble",
    variant: "teal",
    toneClass: "finding-outcome-resolved",
  },
  still_open: {
    label: "Still open",
    icon: "error",
    variant: "error",
    toneClass: "finding-outcome-still-open",
  },
  inconclusive: {
    label: "Inconclusive",
    icon: "warning",
    variant: "warning",
    toneClass: "finding-outcome-inconclusive",
  },
};

const RETEST_OUTCOMES: ReadonlyArray<{
  value: RetestOutcome;
  label: string;
  description: string;
}> = [
  {
    value: "resolved",
    label: "Resolved",
    description: "The issue has been remediated and verified.",
  },
  {
    value: "still_open",
    label: "Still open",
    description: "The issue remains reproducible during retest.",
  },
  {
    value: "inconclusive",
    label: "Inconclusive",
    description: "Retest evidence did not confirm or rule out resolution.",
  },
];

function sameAccess(current: WorkspaceAccess, next: WorkspaceAccess): boolean {
  return current.workspaceId === next.workspaceId
    && current.memberId === next.memberId
    && current.role === next.role;
}

function parseFindingParam(search: string): string | null {
  const value = new URLSearchParams(search).get("finding");
  return value && value.length > 0 ? value : null;
}

function buildFindingsSearch(findingId?: string): string {
  const params = new URLSearchParams({ view: "findings" });
  if (findingId) {
    params.set("finding", findingId);
  }
  return `?${params.toString()}`;
}

function isWideViewport(): boolean {
  return typeof window !== "undefined"
    && window.matchMedia("(min-width: 48rem)").matches;
}

function focusNarrowDetail(heading: HTMLHeadingElement | null) {
  if (!isWideViewport()) {
    heading?.focus();
  }
}

function resolveRequestId(cacheRef: { current: RequestCache | null }, key: string): string {
  if (cacheRef.current && cacheRef.current.key === key) {
    return cacheRef.current.requestId;
  }
  const requestId = createRequestId();
  cacheRef.current = { key, requestId };
  return requestId;
}

function mergeUniqueFindings(existing: Finding[], incoming: Finding[]): Finding[] {
  const seen = new Set(existing.map((entry) => entry.id));
  const merged = [...existing];
  for (const entry of incoming) {
    if (!seen.has(entry.id)) {
      seen.add(entry.id);
      merged.push(entry);
    }
  }
  return merged;
}

function mergeUniqueReports(existing: Report[], incoming: Report[]): Report[] {
  const byId = new Map<string, Report>();
  for (const report of existing) {
    byId.set(report.id, report);
  }
  for (const report of incoming) {
    byId.set(report.id, report);
  }
  return Array.from(byId.values()).sort((a, b) => b.revisionNumber - a.revisionNumber);
}

function ReportOutcomeBadge({ outcome }: { outcome: ReportOutcome }) {
  const spec = OUTCOME_DISPLAY[outcome];
  return (
    <Badge
      className={`finding-outcome-badge ${spec.toneClass}`}
      variant={spec.variant}
      icon={<Icon icon={spec.icon} />}
      label={<span className="finding-outcome-label">{spec.label}</span>}
    />
  );
}

function FindingsSkeleton() {
  return (
    <div className="findings-workspace">
      <VisuallyHidden role="status">Loading external findings</VisuallyHidden>
      <div aria-busy="true">
        <div aria-hidden="true" className="findings-layout">
          <VStack gap={0} className="findings-list-panel">
            <div className="findings-list-header">
              <Skeleton width="min(70%, 8rem)" height={5} radius={1} />
            </div>
            {[0, 1, 2].map((index) => (
              <VStack key={index} gap={0}>
                {index > 0 && <Divider />}
                <div className="findings-feedback-row">
                  <VStack gap={1}>
                    <Skeleton width={index % 2 === 0 ? "min(85%, 14rem)" : "min(70%, 11rem)"} height={4} radius={1} />
                    <Skeleton width="min(55%, 8rem)" height={3} radius={1} />
                  </VStack>
                  <Skeleton width="4.5rem" height={4} radius={1} />
                </div>
              </VStack>
            ))}
          </VStack>
          <VStack gap={5} className="findings-detail-sheet">
            <VStack gap={2}>
              <Skeleton width="min(80%, 18rem)" height={6} radius={1} />
              <Skeleton width="min(60%, 11rem)" height={4} radius={1} />
            </VStack>
            <div className="findings-metadata-panel findings-feedback-meta">
              <VStack gap={1}>
                <Skeleton width="5rem" height={3} radius={1} />
                <Skeleton width="8rem" height={4} radius={1} />
              </VStack>
              <VStack gap={1}>
                <Skeleton width="6rem" height={3} radius={1} />
                <Skeleton width="8rem" height={4} radius={1} />
              </VStack>
            </div>
            <Divider />
            <VStack gap={2}>
              <Skeleton width="6rem" height={5} radius={1} />
              <Skeleton width="95%" height={4} radius={1} />
              <Skeleton width="78%" height={4} radius={1} />
            </VStack>
          </VStack>
        </div>
      </div>
    </div>
  );
}

function createErrorMessage(failure: unknown): string {
  if (failure instanceof ExternalFindingApiError) {
    if (failure.status === 400) {
      return "Check the finding title, scope, and member IDs, then try again.";
    }
    if (failure.status === 404) {
      return "The tester or remediation owner ID was not found with the required role in this workspace.";
    }
    if (failure.status === 409 && failure.reason === "request_id_reused") {
      return "This request ID was already used for different finding inputs. Review and submit again.";
    }
  }
  return "Could not create finding. Try again.";
}

function reportErrorMessage(failure: unknown): string {
  if (failure instanceof ExternalFindingApiError) {
    if (failure.status === 409) {
      switch (failure.reason) {
        case "original_report_required":
          return "An original report must be recorded before adding a retest. Refreshing report history.";
        case "original_report_already_recorded":
          return "The original report was already recorded. Refreshing report history so you can submit a retest.";
        case "retest_precedes_prior_assessment":
          return "The retest assessment date cannot precede the latest recorded report. Refreshing report history.";
        case "report_limit_reached":
          return "This finding has reached the maximum number of report revisions.";
        case "request_id_reused":
          return "This request ID was already used for different report inputs. Review and submit again.";
        default:
          return "Could not record report due to a state conflict. Refreshing finding details.";
      }
    }
    if (failure.status === 400) {
      return "Check the assessment date, document reference, SHA-256 digest, and summary, then try again.";
    }
  }
  return "Could not record report. Try again.";
}

function FindingsListPanel({
  findings,
  selectedId,
  nextAfter,
  loadingMore,
  loadMoreError,
  listHeadingRef,
  selectedButtonRef,
  onSelect,
  onLoadMore,
}: {
  findings: Finding[];
  selectedId: string | null;
  nextAfter: string | null;
  loadingMore: boolean;
  loadMoreError: string;
  listHeadingRef: Ref<HTMLHeadingElement>;
  selectedButtonRef: Ref<HTMLButtonElement>;
  onSelect: (finding: Finding) => void;
  onLoadMore: () => void;
}) {
  return (
    <VStack as="section" gap={0} aria-labelledby="findings-list-heading" className="findings-list-panel">
      <div className="findings-list-header">
        <Heading level={2} id="findings-list-heading" tabIndex={-1} ref={listHeadingRef}>
          Findings
        </Heading>
      </div>
      <div className="findings-table-scroll">
        <Table
          aria-labelledby="findings-list-heading"
          data={findings}
          idKey="id"
          density="compact"
          emptyState={false}
          columns={[
            {
              key: "title",
              header: "Finding",
              width: proportional(1, { minWidth: 140 }),
              renderCell: (finding) => {
                const isSelected = finding.id === selectedId;
                return (
                  <Button
                    aria-current={isSelected ? "true" : undefined}
                    aria-controls="finding-detail"
                    label={`${finding.title} ${finding.id}`}
                    variant={isSelected ? "secondary" : "ghost"}
                    width="100%"
                    className="finding-trigger"
                    ref={isSelected ? selectedButtonRef : undefined}
                    onClick={() => onSelect(finding)}
                  >
                    <Text
                      type="label"
                      weight="semibold"
                      color={isSelected ? "accent" : "primary"}
                      display="block"
                    >
                      {finding.title}
                    </Text>{" "}
                    <Text
                      type="supporting"
                      color={isSelected ? "primary" : "secondary"}
                      display="block"
                    >
                      <Code size="inherit" color="inherit" className="finding-trigger-meta">
                        <bdi>{finding.id}</bdi>
                      </Code>
                    </Text>
                  </Button>
                );
              },
            },
            {
              key: "testerMemberId",
              header: "Assigned tester",
              width: pixel(140),
              renderCell: (finding) => (
                <Code color="secondary" className="finding-code-value">
                  <bdi>{finding.testerMemberId}</bdi>
                </Code>
              ),
            },
          ]}
        />
      </div>
      {(nextAfter !== null || loadMoreError) && (
        <VStack gap={2} className="findings-list-footer">
          {loadMoreError && (
            <Text as="p" role="alert" type="supporting" className="workspace-action-error">
              {loadMoreError}
            </Text>
          )}
          {nextAfter !== null && (
            <Button
              label="Load more findings"
              variant="secondary"
              size="sm"
              isLoading={loadingMore}
              isDisabled={loadingMore}
              onClick={onLoadMore}
            />
          )}
        </VStack>
      )}
    </VStack>
  );
}

export default function ExternalFindings({
  access,
  search,
  verifyingNavigation = false,
  onNavigateSearch,
  onAccessChange,
}: ExternalFindingsProps) {
  const { workspaceId, memberId, role } = access;
  const isOperator = role === "operator";
  const isTester = role === "tester";
  const accessKey = `${workspaceId}:${memberId}:${role}`;
  const requestedFindingId = useMemo(() => parseFindingParam(search), [search]);

  const [listState, setListState] = useState<ListState>({ kind: "loading" });
  const [listAttempt, setListAttempt] = useState(0);
  const [loadingMoreFindings, setLoadingMoreFindings] = useState(false);
  const [loadMoreFindingsError, setLoadMoreFindingsError] = useState("");

  const [detailState, setDetailState] = useState<DetailState>({ kind: "idle" });
  const [detailAttempt, setDetailAttempt] = useState(0);
  const [loadingOlderReports, setLoadingOlderReports] = useState(false);
  const [loadOlderReportsError, setLoadOlderReportsError] = useState("");

  const [createOpen, setCreateOpen] = useState(false);
  const [createTitle, setCreateTitle] = useState("");
  const [createScope, setCreateScope] = useState("");
  const [createTesterId, setCreateTesterId] = useState("");
  const [createOwnerId, setCreateOwnerId] = useState("");
  const [createSubmitted, setCreateSubmitted] = useState(false);
  const [creating, setCreating] = useState(false);
  const [createError, setCreateError] = useState("");

  const [assessedOn, setAssessedOn] = useState<string>("");
  const [documentReference, setDocumentReference] = useState("");
  const [documentDigest, setDocumentDigest] = useState("");
  const [reportSummary, setReportSummary] = useState("");
  const [retestOutcome, setRetestOutcome] = useState<RetestOutcome>("resolved");
  const [reportSubmitted, setReportSubmitted] = useState(false);
  const [submittingReport, setSubmittingReport] = useState(false);
  const [reportError, setReportError] = useState("");
  const [statusAnnouncement, setStatusAnnouncement] = useState("");

  const createRequestRef = useRef<RequestCache | null>(null);
  const reportRequestRef = useRef<RequestCache | null>(null);
  const revalidationRef = useRef<object | null>(null);
  const scopeEpochRef = useRef(0);
  const createPendingRef = useRef(false);
  const reportPendingRef = useRef(false);
  const listAttemptRef = useRef(listAttempt);
  listAttemptRef.current = listAttempt;

  const newFindingButtonRef = useRef<HTMLButtonElement>(null);
  const listHeadingRef = useRef<HTMLHeadingElement>(null);
  const detailHeadingRef = useRef<HTMLHeadingElement>(null);
  const selectedButtonRef = useRef<HTMLButtonElement>(null);
  const pendingFocusRef = useRef<"detail" | "trigger" | null>(
    requestedFindingId !== null ? "detail" : null,
  );

  const resetCreateForm = useCallback((closePanel: boolean) => {
    createRequestRef.current = null;
    setCreateTitle("");
    setCreateScope("");
    setCreateTesterId("");
    setCreateOwnerId("");
    setCreateSubmitted(false);
    setCreating(false);
    setCreateError("");
    createPendingRef.current = false;
    if (closePanel) {
      setCreateOpen(false);
    }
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

  // Reset all view state when authenticated scope/role changes.
  useEffect(() => {
    scopeEpochRef.current += 1;
    revalidationRef.current = null;
    setListState({ kind: "loading" });
    setLoadingMoreFindings(false);
    setLoadMoreFindingsError("");
    setDetailState({ kind: "idle" });
    setLoadingOlderReports(false);
    setLoadOlderReportsError("");
    setStatusAnnouncement("");
    resetCreateForm(true);
    resetReportForm();
  }, [accessKey, resetCreateForm, resetReportForm]);

  // Clear stale finding details and open forms during navigation verification.
  useEffect(() => {
    if (!verifyingNavigation) return;
    setDetailState({ kind: "idle" });
    setLoadingOlderReports(false);
    setLoadOlderReportsError("");
    resetReportForm();
    resetCreateForm(true);
  }, [verifyingNavigation, resetCreateForm, resetReportForm]);

  const revalidateSession = useCallback(async (
    failure: ApiError,
    signal: AbortSignal,
    options?: { allowNotFound?: boolean },
  ): Promise<"scope_changed" | "confirmed_same"> => {
    if (signal.aborted) return "scope_changed";
    if (revalidationRef.current !== null) {
      return options?.allowNotFound ? "confirmed_same" : "scope_changed";
    }
    const token = {};
    revalidationRef.current = token;
    const epoch = scopeEpochRef.current;
    try {
      const session = await loadSession(AbortSignal.any([signal, AbortSignal.timeout(5_000)]));
      if (signal.aborted || epoch !== scopeEpochRef.current) return "scope_changed";
      if (!sameAccess(session, access)) {
        onAccessChange();
        return "scope_changed";
      }
      if (failure.status === 404 && options?.allowNotFound) {
        return "confirmed_same";
      }
      onAccessChange(failure);
      return "scope_changed";
    } catch (sessionError) {
      if (signal.aborted || epoch !== scopeEpochRef.current) return "scope_changed";
      onAccessChange(sessionError instanceof ApiError ? sessionError : failure);
      return "scope_changed";
    } finally {
      if (revalidationRef.current === token) {
        revalidationRef.current = null;
      }
    }
  }, [access, onAccessChange]);

  // Load initial findings list.
  useEffect(() => {
    if (verifyingNavigation) return;
    const controller = new AbortController();
    const epoch = scopeEpochRef.current;
    const signal = AbortSignal.any([controller.signal, AbortSignal.timeout(10_000)]);

    void listExternalFindings(undefined, signal).then(
      (page) => {
        if (controller.signal.aborted || epoch !== scopeEpochRef.current) return;
        if (page.findings.some((entry) => entry.workspaceId !== workspaceId)) {
          onAccessChange();
          return;
        }
        setLoadMoreFindingsError("");
        setListState({
          kind: "ready",
          findings: page.findings,
          nextAfter: page.nextAfter ?? null,
          loadedAt: new Date().toISOString(),
        });
      },
      (failure: unknown) => {
        if (controller.signal.aborted || epoch !== scopeEpochRef.current) return;
        if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
          void revalidateSession(failure, controller.signal);
          return;
        }
        if (failure instanceof ApiError && failure.status === 404) {
          void revalidateSession(failure, controller.signal, { allowNotFound: true }).then((result) => {
            if (!controller.signal.aborted && epoch === scopeEpochRef.current && result === "confirmed_same") {
              setListState({ kind: "unavailable" });
            }
          });
          return;
        }
        setListState((current) => current.kind === "ready"
          ? { ...current, stale: true }
          : { kind: "error" });
      },
    );

    return () => controller.abort();
  }, [accessKey, listAttempt, onAccessChange, revalidateSession, verifyingNavigation, workspaceId]);

  const activeFindingId = requestedFindingId
    ?? (listState.kind === "ready" ? (listState.findings[0]?.id ?? null) : null);

  // Clear report form only when switching scope, selected finding, or verifying navigation.
  useEffect(() => {
    resetReportForm();
    setLoadingOlderReports(false);
    setLoadOlderReportsError("");
  }, [accessKey, activeFindingId, verifyingNavigation, resetReportForm]);

  // Load details whenever the selected finding changes or refresh is requested.
  useEffect(() => {
    if (verifyingNavigation || !activeFindingId) {
      setDetailState({ kind: "idle" });
      return;
    }

    const controller = new AbortController();
    const epoch = scopeEpochRef.current;
    const signal = AbortSignal.any([controller.signal, AbortSignal.timeout(10_000)]);
    setDetailState((current) => (
      current.kind === "ready" && current.details.id === activeFindingId
        ? current
        : { kind: "loading", findingId: activeFindingId }
    ));

    void getExternalFinding(activeFindingId, undefined, signal).then(
      (details) => {
        if (controller.signal.aborted || epoch !== scopeEpochRef.current) return;
        if (details.workspaceId !== workspaceId) {
          onAccessChange();
          return;
        }
        setDetailState({
          kind: "ready",
          details: {
            ...details,
            reports: mergeUniqueReports([], details.reports),
          },
          loadedAt: new Date().toISOString(),
        });
      },
      (failure: unknown) => {
        if (controller.signal.aborted || epoch !== scopeEpochRef.current) return;
        if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
          void revalidateSession(failure, controller.signal);
          return;
        }
        if (failure instanceof ApiError && failure.status === 404) {
          void revalidateSession(failure, controller.signal, { allowNotFound: true }).then((result) => {
            if (controller.signal.aborted || epoch !== scopeEpochRef.current || result !== "confirmed_same") {
              return;
            }
            setDetailState({ kind: "unavailable", findingId: activeFindingId });
            setListState((current) => {
              if (current.kind !== "ready") return current;
              const filtered = current.findings.filter((item) => item.id !== activeFindingId);
              return filtered.length === current.findings.length
                ? current
                : { ...current, findings: filtered };
            });
          });
          return;
        }
        setDetailState((current) => (
          current.kind === "ready" && current.details.id === activeFindingId
            ? { ...current, stale: true }
            : { kind: "error", findingId: activeFindingId }
        ));
      },
    );

    return () => controller.abort();
  }, [
    accessKey,
    activeFindingId,
    detailAttempt,
    onAccessChange,
    revalidateSession,
    verifyingNavigation,
    workspaceId,
  ]);

  // Restore or move focus after detail or list state settles.
  useEffect(() => {
    const target = pendingFocusRef.current;
    if (!target || verifyingNavigation) return;
    if (target === "detail" && detailState.kind === "ready") {
      pendingFocusRef.current = null;
      window.requestAnimationFrame(() => focusNarrowDetail(detailHeadingRef.current));
    } else if (target === "trigger" && listState.kind === "ready") {
      pendingFocusRef.current = null;
      window.requestAnimationFrame(() => {
        if (selectedButtonRef.current) {
          selectedButtonRef.current.focus();
        } else {
          listHeadingRef.current?.focus();
        }
      });
    }
  }, [detailState.kind, listState.kind, verifyingNavigation]);

  async function handleLoadMoreFindings() {
    if (listState.kind !== "ready" || listState.nextAfter === null || loadingMoreFindings) return;
    const cursor = listState.nextAfter;
    const epoch = scopeEpochRef.current;
    const controller = new AbortController();
    setLoadingMoreFindings(true);
    setLoadMoreFindingsError("");
    try {
      const page = await listExternalFindings(
        cursor,
        AbortSignal.any([controller.signal, AbortSignal.timeout(10_000)]),
      );
      if (epoch !== scopeEpochRef.current) return;
      if (page.findings.some((entry) => entry.workspaceId !== workspaceId)) {
        onAccessChange();
        return;
      }
      setListState((current) => {
        if (current.kind !== "ready") return current;
        return {
          ...current,
          findings: mergeUniqueFindings(current.findings, page.findings),
          nextAfter: page.nextAfter ?? null,
          loadedAt: new Date().toISOString(),
          stale: false,
        };
      });
    } catch (failure: unknown) {
      if (epoch !== scopeEpochRef.current) return;
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
        await revalidateSession(failure, controller.signal);
        return;
      }
      setLoadMoreFindingsError("Could not load more findings. Try again.");
    } finally {
      if (epoch === scopeEpochRef.current) {
        setLoadingMoreFindings(false);
      }
    }
  }

  async function handleLoadOlderReports() {
    if (
      detailState.kind !== "ready"
      || detailState.details.nextBeforeRevision == null
      || loadingOlderReports
    ) {
      return;
    }
    const findingId = detailState.details.id;
    const cursor = detailState.details.nextBeforeRevision;
    const epoch = scopeEpochRef.current;
    const controller = new AbortController();
    setLoadingOlderReports(true);
    setLoadOlderReportsError("");
    try {
      const older = await getExternalFinding(
        findingId,
        cursor,
        AbortSignal.any([controller.signal, AbortSignal.timeout(10_000)]),
      );
      if (epoch !== scopeEpochRef.current || older.id !== findingId) return;
      if (older.workspaceId !== workspaceId) {
        onAccessChange();
        return;
      }
      setDetailState((current) => {
        if (current.kind !== "ready" || current.details.id !== findingId) return current;
        return {
          ...current,
          details: {
            ...current.details,
            reports: mergeUniqueReports(current.details.reports, older.reports),
            nextBeforeRevision: older.nextBeforeRevision ?? null,
          },
          loadedAt: new Date().toISOString(),
          stale: false,
        };
      });
    } catch (failure: unknown) {
      if (epoch !== scopeEpochRef.current) return;
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
        await revalidateSession(failure, controller.signal);
        return;
      }
      if (failure instanceof ApiError && failure.status === 404) {
        const result = await revalidateSession(failure, controller.signal, { allowNotFound: true });
        if (result === "confirmed_same" && epoch === scopeEpochRef.current) {
          setDetailState({ kind: "unavailable", findingId });
        }
        return;
      }
      setLoadOlderReportsError("Could not load older reports. Try again.");
    } finally {
      if (epoch === scopeEpochRef.current) {
        setLoadingOlderReports(false);
      }
    }
  }

  // Normalized create finding validation.
  const normalizedTitle = createTitle.trim();
  const normalizedScope = createScope.trim();
  const normalizedTesterId = createTesterId.trim();
  const normalizedOwnerId = createOwnerId.trim();

  const createTitleError = createSubmitted
    ? (normalizedTitle.length === 0 || normalizedTitle.includes("\0")
      ? "Enter a finding title."
      : codePointLength(normalizedTitle) > 160
        ? "Title must be 160 characters or fewer."
        : undefined)
    : undefined;
  const createScopeError = createSubmitted
    ? (normalizedScope.length === 0 || normalizedScope.includes("\0")
      ? "Enter the finding scope."
      : codePointLength(normalizedScope) > 2000
        ? "Scope must be 2,000 characters or fewer."
        : undefined)
    : undefined;
  const createTesterError = createSubmitted
    ? (!isValidId(normalizedTesterId)
      ? "Use 1 to 64 lowercase letters, digits, hyphens, or underscores."
      : undefined)
    : undefined;
  const createOwnerError = createSubmitted
    ? (!isValidId(normalizedOwnerId)
      ? "Use 1 to 64 lowercase letters, digits, hyphens, or underscores."
      : undefined)
    : undefined;

  async function handleCreateSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!isOperator || createPendingRef.current) return;
    setCreateSubmitted(true);
    setCreateError("");
    setStatusAnnouncement("");

    const valid = normalizedTitle.length > 0
      && !normalizedTitle.includes("\0")
      && codePointLength(normalizedTitle) <= 160
      && normalizedScope.length > 0
      && !normalizedScope.includes("\0")
      && codePointLength(normalizedScope) <= 2000
      && isValidId(normalizedTesterId)
      && isValidId(normalizedOwnerId);
    if (!valid) return;

    const payloadBase = {
      workspaceId,
      memberId,
      title: normalizedTitle,
      scope: normalizedScope,
      testerMemberId: normalizedTesterId,
      remediationOwnerMemberId: normalizedOwnerId,
    };
    const payloadKey = JSON.stringify(payloadBase);
    const requestId = resolveRequestId(createRequestRef, payloadKey);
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

      // Retire committed form immediately before awaiting GET refresh.
      resetCreateForm(true);
      setStatusAnnouncement(`Finding "${created.title}" assigned to ${created.testerMemberId}.`);
      setListState((current) => {
        if (current.kind !== "ready") {
          return {
            kind: "ready",
            findings: [created],
            nextAfter: null,
            loadedAt: new Date().toISOString(),
          };
        }
        return {
          ...current,
          findings: mergeUniqueFindings([created], current.findings),
          loadedAt: new Date().toISOString(),
        };
      });
      onNavigateSearch(buildFindingsSearch(created.id), { replace: false });
      setListAttempt((value) => value + 1);
    } catch (failure: unknown) {
      if (epoch !== scopeEpochRef.current) return;
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) {
        await revalidateSession(failure, controller.signal);
        return;
      }
      if (failure instanceof ExternalFindingApiError
        && failure.status === 409
        && failure.reason === "request_id_reused") {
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

  // Normalized report submission validation.
  const currentReports = detailState.kind === "ready" ? detailState.details.reports : [];
  const latestReport = currentReports[0];
  const isRetest = currentReports.length > 0;
  const effectiveOutcome: ReportOutcome = isRetest ? retestOutcome : "finding_confirmed";

  const normalizedAssessedOn = assessedOn.trim();
  const normalizedDocRef = documentReference.trim();
  const normalizedDocDigest = documentDigest.trim();
  const normalizedSummary = reportSummary.trim();

  const assessedOnError = reportSubmitted
    ? (!isValidIsoDate(normalizedAssessedOn)
      ? "Enter a valid UTC assessment date (YYYY-MM-DD)."
      : isRetest && latestReport && normalizedAssessedOn < latestReport.assessedOn
        ? `Retest date must be on or after ${latestReport.assessedOn}.`
        : undefined)
    : undefined;
  const docRefError = reportSubmitted
    ? (!isValidDocumentReference(normalizedDocRef)
      ? "Use 1 to 160 characters from A-Z, a-z, 0-9, period, underscore, or hyphen."
      : undefined)
    : undefined;
  const docDigestError = reportSubmitted
    ? (!isValidDocumentDigest(normalizedDocDigest)
      ? "Enter sha256: followed by 64 lowercase hexadecimal characters."
      : undefined)
    : undefined;
  const summaryError = reportSubmitted
    ? (normalizedSummary.length === 0 || normalizedSummary.includes("\0")
      ? "Enter a report summary."
      : codePointLength(normalizedSummary) > 2000
        ? "Summary must be 2,000 characters or fewer."
        : undefined)
    : undefined;

  async function handleReportSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!isTester || detailState.kind !== "ready" || reportPendingRef.current) return;
    const findingId = detailState.details.id;
    setReportSubmitted(true);
    setReportError("");
    setStatusAnnouncement("");

    const validDate = isValidIsoDate(normalizedAssessedOn)
      && (!isRetest || !latestReport || normalizedAssessedOn >= latestReport.assessedOn);
    const valid = validDate
      && isValidDocumentReference(normalizedDocRef)
      && isValidDocumentDigest(normalizedDocDigest)
      && normalizedSummary.length > 0
      && !normalizedSummary.includes("\0")
      && codePointLength(normalizedSummary) <= 2000;
    if (!valid) return;

    const payloadBase = {
      workspaceId,
      memberId,
      assessedOn: normalizedAssessedOn,
      documentReference: normalizedDocRef,
      documentDigest: normalizedDocDigest,
      summary: normalizedSummary,
      outcome: effectiveOutcome,
    };
    const payloadKey = JSON.stringify({ findingId, ...payloadBase });
    const requestId = resolveRequestId(reportRequestRef, payloadKey);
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

      // Retire committed form immediately before awaiting GET refresh.
      resetReportForm();
      setStatusAnnouncement(
        savedReport.revisionNumber === 1
          ? "Original report recorded (revision 1)."
          : `Retest recorded (revision ${savedReport.revisionNumber}).`,
      );
      setDetailState((current) => {
        if (current.kind !== "ready" || current.details.id !== findingId) return current;
        return {
          ...current,
          details: {
            ...current.details,
            reports: mergeUniqueReports(current.details.reports, [savedReport]),
          },
          loadedAt: new Date().toISOString(),
        };
      });
      setDetailAttempt((value) => value + 1);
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
          setListAttempt((value) => value + 1);
        }
        return;
      }
      if (failure instanceof ExternalFindingApiError && failure.status === 409) {
        if (failure.reason === "request_id_reused") {
          reportRequestRef.current = null;
        }
        setReportError(reportErrorMessage(failure));
        if (
          failure.reason === "original_report_required"
          || failure.reason === "original_report_already_recorded"
          || failure.reason === "retest_precedes_prior_assessment"
        ) {
          setDetailAttempt((value) => value + 1);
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

  if (verifyingNavigation || listState.kind === "loading") {
    return <FindingsSkeleton />;
  }

  if (listState.kind === "unavailable") {
    return (
      <EmptyState
        title="External findings unavailable"
        description="External findings are not available in your current workspace scope."
        headingLevel={2}
      />
    );
  }

  if (listState.kind === "error") {
    return (
      <Banner
        status="error"
        role="alert"
        title={<Heading level={2}>Could not load external findings</Heading>}
        description="The findings could not be retrieved. Try again."
        endContent={
          <Button
            label="Retry"
            onClick={() => {
              setListState({ kind: "loading" });
              setListAttempt((value) => value + 1);
            }}
          />
        }
      />
    );
  }

  const findings = listState.findings;
  const showStaleBanner = listState.stale || (detailState.kind === "ready" && detailState.stale);
  const staleLoadedAt = detailState.kind === "ready" && detailState.stale
    ? detailState.loadedAt
    : listState.loadedAt;

  return (
    <VStack gap={5} className="findings-workspace">
      {showStaleBanner && (
        <Banner
          status="warning"
          role="status"
          title="Findings could not be refreshed"
          description={<>Showing results loaded at <CheckTimestamp value={staleLoadedAt} />.</>}
          endContent={
            <Button
              label="Retry"
              onClick={() => {
                setListAttempt((value) => value + 1);
                setDetailAttempt((value) => value + 1);
              }}
            />
          }
        />
      )}

      {statusAnnouncement && (
        <Banner
          status="success"
          role="status"
          title={statusAnnouncement}
          isDismissable
          dismissLabel="Dismiss notification"
          onDismiss={() => setStatusAnnouncement("")}
        />
      )}

      {isOperator && (
        <HStack gap={3} wrap="wrap" justify="between" vAlign="center" className="findings-toolbar">
          <Text as="p" color="secondary">
            Assign scoped external findings to testers and inspect retained report history.
          </Text>
          <Button
            ref={newFindingButtonRef}
            label={createOpen ? "Close assignment form" : "New finding"}
            variant={createOpen ? "secondary" : "primary"}
            onClick={() => {
              if (createOpen) {
                resetCreateForm(true);
              } else {
                setCreateOpen(true);
              }
            }}
          />
        </HStack>
      )}

      {isOperator && createOpen && (
        <VStack as="section" gap={4} aria-labelledby="assign-finding-heading" className="findings-form-sheet">
          <Heading level={2} id="assign-finding-heading">Assign external finding</Heading>
          <form noValidate onSubmit={(event) => void handleCreateSubmit(event)}>
            <VStack gap={4} maxWidth="42rem">
              <TextInput
                label="Title"
                value={createTitle}
                onChange={setCreateTitle}
                isRequired
                isDisabled={creating}
                description="Concise finding title (1 to 160 characters)."
                status={createTitleError ? { type: "error", message: createTitleError } : undefined}
              />
              <TextArea
                label="Scope"
                value={createScope}
                onChange={setCreateScope}
                isRequired
                isDisabled={creating}
                rows={4}
                maxLength={2000}
                description="Assessment boundaries and systems in scope (1 to 2,000 characters)."
                status={createScopeError ? { type: "error", message: createScopeError } : undefined}
              />
              <HStack gap={4} wrap="wrap">
                <TextInput
                  label="Tester member ID"
                  value={createTesterId}
                  onChange={setCreateTesterId}
                  isRequired
                  isDisabled={creating}
                  autoCapitalize="none"
                  hasAutoCorrect={false}
                  hasSpellCheck={false}
                  width="min(100%, 20rem)"
                  description="Provisioned tester ID (lowercase letters, digits, - or _)."
                  status={createTesterError ? { type: "error", message: createTesterError } : undefined}
                />
                <TextInput
                  label="Remediation owner member ID"
                  value={createOwnerId}
                  onChange={setCreateOwnerId}
                  isRequired
                  isDisabled={creating}
                  autoCapitalize="none"
                  hasAutoCorrect={false}
                  hasSpellCheck={false}
                  width="min(100%, 20rem)"
                  description="Provisioned operator ID (lowercase letters, digits, - or _)."
                  status={createOwnerError ? { type: "error", message: createOwnerError } : undefined}
                />
              </HStack>
              {createError && (
                <Text as="p" role="alert">
                  <Text as="span" color="primary">{createError}</Text>
                </Text>
              )}
              <HStack gap={2} wrap="wrap">
                <Button
                  type="submit"
                  label="Create finding"
                  variant="primary"
                  isLoading={creating}
                  isDisabled={creating}
                />
                <Button
                  label="Cancel"
                  variant="ghost"
                  isDisabled={creating}
                  onClick={() => {
                    resetCreateForm(true);
                    window.requestAnimationFrame(() => newFindingButtonRef.current?.focus());
                  }}
                />
              </HStack>
            </VStack>
          </form>
        </VStack>
      )}

      {findings.length === 0 && !activeFindingId ? (
        isOperator ? (
          <EmptyState
            title="No external findings yet"
            description="Assign a scoped finding to an external tester to collect dated reports and retests."
            headingLevel={2}
            actions={!createOpen ? (
              <Button
                label="New finding"
                variant="primary"
                onClick={() => setCreateOpen(true)}
              />
            ) : undefined}
          />
        ) : (
          <EmptyState
            title="No assigned findings"
            description="External findings assigned to you by a workspace operator will appear here."
            headingLevel={2}
          />
        )
      ) : (
        <div className="findings-layout">
          {findings.length > 0 ? (
            <FindingsListPanel
              findings={findings}
              selectedId={activeFindingId}
              nextAfter={listState.nextAfter}
              loadingMore={loadingMoreFindings}
              loadMoreError={loadMoreFindingsError}
              listHeadingRef={listHeadingRef}
              selectedButtonRef={selectedButtonRef}
              onSelect={(finding) => {
                const nextSearch = buildFindingsSearch(finding.id);
                if (nextSearch === search) {
                  window.requestAnimationFrame(() => focusNarrowDetail(detailHeadingRef.current));
                  return;
                }
                pendingFocusRef.current = "detail";
                onNavigateSearch(nextSearch, { replace: false });
              }}
              onLoadMore={() => void handleLoadMoreFindings()}
            />
          ) : (
            <EmptyState
              title="No assigned findings"
              description="No findings appear in the current list."
              headingLevel={2}
              isCompact
            />
          )}

          {detailState.kind === "loading" && (
            <VStack
              as="section"
              id="finding-detail"
              gap={3}
              hAlign="start"
              className="findings-detail-sheet"
            >
              <Spinner label="Loading finding details" />
            </VStack>
          )}

          {detailState.kind === "unavailable" && (
            <VStack as="section" id="finding-detail" gap={3} className="findings-detail-sheet">
              <EmptyState
                title="Finding unavailable"
                description="This finding is not available in your current workspace scope."
                headingLevel={2}
                actions={
                  <Button
                    label="Back to findings"
                    variant="secondary"
                    onClick={() => {
                      pendingFocusRef.current = "trigger";
                      onNavigateSearch(buildFindingsSearch(), { replace: true });
                    }}
                  />
                }
              />
            </VStack>
          )}

          {detailState.kind === "error" && (
            <Banner
              status="error"
              role="alert"
              title={<Heading level={2}>Could not load finding details</Heading>}
              description="The finding and its report history could not be retrieved. Try again."
              endContent={
                <Button
                  label="Retry"
                  onClick={() => setDetailAttempt((value) => value + 1)}
                />
              }
            />
          )}

          {detailState.kind === "ready" && (
            <VStack
              as="article"
              id="finding-detail"
              aria-labelledby="selected-finding"
              gap={6}
              className="findings-detail-sheet"
            >
              <VStack as="header" gap={2}>
                <Heading level={2} id="selected-finding" tabIndex={-1} ref={detailHeadingRef}>
                  {detailState.details.title}
                </Heading>
                <HStack gap={2} wrap="wrap" vAlign="center">
                  {detailState.details.reports[0] ? (
                    <ReportOutcomeBadge outcome={detailState.details.reports[0].outcome} />
                  ) : (
                    <Badge variant="neutral" label="Awaiting original report" />
                  )}
                  <Code color="secondary" className="finding-id-code">
                    <bdi>{detailState.details.id}</bdi>
                  </Code>
                </HStack>
                <Button
                  label="Back to findings"
                  variant="ghost"
                  icon={<Icon icon="chevronLeft" />}
                  className="findings-back-button"
                  onClick={() => {
                    if (selectedButtonRef.current) {
                      selectedButtonRef.current.focus();
                    } else {
                      pendingFocusRef.current = "trigger";
                      onNavigateSearch(buildFindingsSearch(), { replace: false });
                    }
                  }}
                />
              </VStack>

              <div className="findings-metadata-panel">
                <MetadataList label={{ position: "top" }} orientation="horizontal">
                  <MetadataListItem label="Assigned tester">
                    <Code className="finding-code-value"><bdi>{detailState.details.testerMemberId}</bdi></Code>
                  </MetadataListItem>
                  <MetadataListItem label="Remediation owner">
                    <Code className="finding-code-value"><bdi>{detailState.details.remediationOwnerMemberId}</bdi></Code>
                  </MetadataListItem>
                  <MetadataListItem label="Assigned by">
                    <Code className="finding-code-value"><bdi>{detailState.details.createdByMemberId}</bdi></Code>
                  </MetadataListItem>
                  <MetadataListItem label="Created">
                    <CheckTimestamp value={detailState.details.createdAt} />
                  </MetadataListItem>
                </MetadataList>
              </div>

              <VStack as="section" gap={2} aria-labelledby="finding-scope-heading">
                <Heading level={3} id="finding-scope-heading">Scope</Heading>
                <Text as="p">
                  <span className="finding-prewrap">{detailState.details.scope}</span>
                </Text>
              </VStack>

              {isTester && (
                <>
                  <Divider />
                  <VStack
                    as="section"
                    gap={4}
                    aria-labelledby="record-report-heading"
                    className="findings-form-panel"
                  >
                    <VStack gap={1}>
                      <Heading level={3} id="record-report-heading">
                        {isRetest ? "Record retest" : "Record original report"}
                      </Heading>
                      <Text as="p" type="supporting" color="secondary">
                        {isRetest && latestReport
                          ? `Appends revision ${latestReport.revisionNumber + 1}. Enter an opaque external custodian reference and SHA-256 digest; raw files are not uploaded.`
                          : "Records revision 1 with outcome Finding confirmed. Enter an opaque external custodian reference and SHA-256 digest; raw files are not uploaded."}
                      </Text>
                    </VStack>

                    <form noValidate onSubmit={(event) => void handleReportSubmit(event)}>
                      <VStack gap={4}>
                        {!isRetest ? (
                          <HStack gap={2} vAlign="center" wrap="wrap">
                            <Text type="label" weight="semibold">Outcome</Text>
                            <ReportOutcomeBadge outcome="finding_confirmed" />
                          </HStack>
                        ) : (
                          <RadioList
                            label="Retest outcome"
                            value={retestOutcome}
                            onChange={(value) => setRetestOutcome(value as RetestOutcome)}
                            isRequired
                            isDisabled={submittingReport}
                          >
                            {RETEST_OUTCOMES.map((option) => (
                              <RadioListItem
                                key={option.value}
                                value={option.value}
                                label={option.label}
                                description={option.description}
                              />
                            ))}
                          </RadioList>
                        )}

                        <DateInput
                          label="Assessed on (UTC date)"
                          presentation="native"
                          value={(assessedOn || undefined) as ISODateString | undefined}
                          onChange={(value) => setAssessedOn(value ?? "")}
                          isRequired
                          isDisabled={submittingReport}
                          description={
                            isRetest && latestReport
                              ? `Must be on or after ${latestReport.assessedOn}.`
                              : "Calendar date when the assessment was completed."
                          }
                          status={assessedOnError ? { type: "error", message: assessedOnError } : undefined}
                        />

                        <TextInput
                          label="External document reference"
                          value={documentReference}
                          onChange={setDocumentReference}
                          isRequired
                          isDisabled={submittingReport}
                          autoCapitalize="none"
                          hasAutoCorrect={false}
                          hasSpellCheck={false}
                          description="Custodian reference (1 to 160 characters: A-Z, a-z, 0-9, ., _, -)."
                          status={docRefError ? { type: "error", message: docRefError } : undefined}
                        />

                        <TextInput
                          label="Document SHA-256 digest"
                          value={documentDigest}
                          onChange={setDocumentDigest}
                          isRequired
                          isDisabled={submittingReport}
                          autoCapitalize="none"
                          hasAutoCorrect={false}
                          hasSpellCheck={false}
                          placeholder="sha256:..."
                          description="sha256: followed by 64 lowercase hex characters."
                          status={docDigestError ? { type: "error", message: docDigestError } : undefined}
                        />

                        <TextArea
                          label="Report summary"
                          value={reportSummary}
                          onChange={setReportSummary}
                          isRequired
                          isDisabled={submittingReport}
                          rows={4}
                          maxLength={2000}
                          description="Key findings or retest verification notes (1 to 2,000 characters)."
                          status={summaryError ? { type: "error", message: summaryError } : undefined}
                        />

                        {reportError && (
                          <Text as="p" role="alert">
                            <span className="workspace-action-error">{reportError}</span>
                          </Text>
                        )}

                        <HStack gap={2} wrap="wrap">
                          <Button
                            type="submit"
                            label={isRetest ? "Record retest" : "Record original report"}
                            variant="primary"
                            isLoading={submittingReport}
                            isDisabled={submittingReport}
                          />
                        </HStack>
                      </VStack>
                    </form>
                  </VStack>
                </>
              )}

              <Divider />

              <VStack as="section" gap={3} aria-labelledby="report-history-heading">
                <HStack gap={2} justify="between" vAlign="center" wrap="wrap">
                  <Heading level={3} id="report-history-heading">Report history</Heading>
                  <Text type="supporting" color="secondary" hasTabularNumbers>
                    {detailState.details.reports.length}{" "}
                    {detailState.details.reports.length === 1 ? "revision loaded" : "revisions loaded"}
                  </Text>
                </HStack>

                {detailState.details.reports.length === 0 ? (
                  <Text as="p" color="secondary">
                    {isTester
                      ? "No reports recorded yet. Submit the original report above to begin the history."
                      : "No reports recorded yet. Waiting for the assigned tester to record the original report."}
                  </Text>
                ) : (
                  <List density="balanced" hasDividers edge="flush">
                    {detailState.details.reports.map((report) => (
                      <ListItem
                        key={report.id}
                        align="start"
                        label={
                          <HStack as="span" gap={2} wrap="wrap" vAlign="center">
                            <Text weight="semibold" hasTabularNumbers>
                              Revision {report.revisionNumber}
                            </Text>
                            <ReportOutcomeBadge outcome={report.outcome} />
                          </HStack>
                        }
                        description={
                          <VStack as="span" gap={2} className="findings-report-meta">
                            <Text as="span">
                              <span className="finding-prewrap">{report.summary}</span>
                            </Text>
                            <Text as="span" type="supporting" color="secondary" hasTabularNumbers>
                              Assessed{" "}
                              <time dateTime={report.assessedOn} className="finding-tabular-date">
                                {report.assessedOn}
                              </time>
                              {" · "}Recorded <CheckTimestamp value={report.recordedAt} />
                            </Text>
                            <Text as="span" type="supporting" color="secondary">
                              Recorder{" "}
                              <Code size="inherit" color="secondary" className="finding-code-value">
                                <bdi>{report.recordedByMemberId}</bdi>
                              </Code>
                            </Text>
                            <Text as="span" type="supporting" color="secondary">
                              Document reference{" "}
                              <Code size="inherit" color="secondary" className="finding-code-value">
                                <bdi>{report.documentReference}</bdi>
                              </Code>
                            </Text>
                            <Text as="span" type="supporting" color="secondary">
                              Document digest{" "}
                              <Code size="inherit" color="secondary" className="finding-code-value">
                                <bdi>{report.documentDigest}</bdi>
                              </Code>
                            </Text>
                            <Text as="span" type="supporting" color="secondary">
                              Report ID{" "}
                              <Code size="inherit" color="secondary" className="finding-code-value">
                                <bdi>{report.id}</bdi>
                              </Code>
                            </Text>
                          </VStack>
                        }
                      />
                    ))}
                  </List>
                )}

                {loadOlderReportsError && (
                  <Text as="p" role="alert" type="supporting">
                    <span className="workspace-action-error">{loadOlderReportsError}</span>
                  </Text>
                )}

                {detailState.details.nextBeforeRevision != null && (
                  <HStack gap={2} wrap="wrap">
                    <Button
                      label="Load older reports"
                      variant="secondary"
                      size="sm"
                      isLoading={loadingOlderReports}
                      isDisabled={loadingOlderReports}
                      onClick={() => void handleLoadOlderReports()}
                    />
                  </HStack>
                )}
              </VStack>
            </VStack>
          )}
        </div>
      )}
    </VStack>
  );
}
