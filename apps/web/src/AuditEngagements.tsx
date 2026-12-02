import { AlertDialog } from "@astryxdesign/core/AlertDialog";
import { Badge } from "@astryxdesign/core/Badge";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import type { ISODateString } from "@astryxdesign/core/Calendar";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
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
import { SegmentedControl, SegmentedControlItem } from "@astryxdesign/core/SegmentedControl";
import { Skeleton, type SkeletonRadius } from "@astryxdesign/core/Skeleton";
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
  type ReactNode,
  type RefObject,
} from "react";
import { ApiError, loadChecks, type Check, type WorkspaceAccess } from "./api";
import {
  canonicalizeSelections,
  createAuditEngagement,
  createRequestId,
  EngagementApiError,
  exportAuditHandoff,
  getAuditEngagement,
  getAuditEngagementFollowUp,
  getOperatorExternalFinding,
  isValidFeedbackText,
  isValidId,
  isValidIsoDate,
  isValidSha256,
  isValidTitle,
  listAuditEngagementFeedback,
  listAuditEngagements,
  listOperatorExternalFindings,
  loadOperatorCheckReview,
  parsePinnedCheckEvidence,
  readAuditCheckRevision,
  readAuditExternalReport,
  recordAuditEngagementFeedback,
  revokeAuditEngagement,
  sameAccess,
  selectionKey,
  selectionMatches,
  type AuditCheckEvidence,
  type AuditEngagement,
  type AuditEngagementDetail,
  type AuditFeedbackEvent,
  type AuditFeedbackKind,
  type AuditFeedbackThread,
  type AuditReportEvidence,
  type AuditSelection,
  type ExternalFinding,
  type ExternalFindingDetails,
  type RecordedDisposition,
  type ReportOutcome,
} from "./auditEngagementsApi";
import { CheckResult, CheckTimestamp } from "./WorkspaceOverview";
import "./audit-engagements.css";

export interface AuditEngagementsProps {
  access: WorkspaceAccess;
  search: string;
  verifyingNavigation?: boolean;
  onNavigateSearch: (nextSearch: string, options?: { replace?: boolean }) => void;
  onAccessChange: (error?: ApiError) => void;
}

type ParsedParams = {
  engagementId?: string;
  item?: AuditSelection | "invalid";
  followUpId?: string;
};

type BadgeTone = "neutral" | "warning" | "error";

type BadgeSpec = {
  label: string;
  icon: IconName;
  variant: BadgeTone;
  toneClass: string;
};

const REPORT_OUTCOMES: Record<ReportOutcome, BadgeSpec> = {
  finding_confirmed: {
    label: "Finding confirmed",
    icon: "error",
    variant: "error",
    toneClass: "engagements-badge-error",
  },
  still_open: {
    label: "Still open",
    icon: "warning",
    variant: "error",
    toneClass: "engagements-badge-error",
  },
  inconclusive: {
    label: "Inconclusive",
    icon: "info",
    variant: "warning",
    toneClass: "engagements-badge-warning",
  },
  resolved: {
    label: "Resolved",
    icon: "check",
    variant: "neutral",
    toneClass: "engagements-badge-neutral",
  },
};

const DISPOSITIONS: Record<RecordedDisposition, BadgeSpec> = {
  accepted: {
    label: "Accepted",
    icon: "check",
    variant: "neutral",
    toneClass: "engagements-badge-neutral",
  },
  follow_up_requested: {
    label: "Follow-up requested",
    icon: "info",
    variant: "warning",
    toneClass: "engagements-badge-warning",
  },
  exception_noted: {
    label: "Exception noted",
    icon: "warning",
    variant: "warning",
    toneClass: "engagements-badge-warning",
  },
};

const FEEDBACK_KINDS: Record<AuditFeedbackKind, BadgeSpec> = {
  disposition: {
    label: "Disposition",
    icon: "check",
    variant: "neutral",
    toneClass: "engagements-badge-neutral",
  },
  follow_up: {
    label: "Follow-up",
    icon: "info",
    variant: "warning",
    toneClass: "engagements-badge-warning",
  },
  response: {
    label: "Response",
    icon: "chevronRight",
    variant: "neutral",
    toneClass: "engagements-badge-neutral",
  },
  resolution: {
    label: "Resolution",
    icon: "checkDouble",
    variant: "neutral",
    toneClass: "engagements-badge-neutral",
  },
};

function SemanticBadge({ spec }: { spec: BadgeSpec }) {
  return (
    <Badge
      className={`engagements-badge ${spec.toneClass}`}
      variant={spec.variant}
      icon={<Icon icon={spec.icon} />}
      label={<span className="result-label">{spec.label}</span>}
    />
  );
}

function EngagementStateBadge({ revoked }: { revoked: boolean }) {
  return (
    <SemanticBadge
      spec={
        revoked
          ? {
              label: "Revoked",
              icon: "close",
              variant: "warning",
              toneClass: "engagements-badge-warning",
            }
          : {
              label: "Active",
              icon: "check",
              variant: "neutral",
              toneClass: "engagements-badge-neutral",
            }
      }
    />
  );
}

function PeriodCoverageBadge({
  date,
  periodFrom,
  periodUntil,
}: {
  date: string;
  periodFrom: string;
  periodUntil: string;
}) {
  if (!isValidIsoDate(periodFrom) || !isValidIsoDate(periodUntil) || periodFrom >= periodUntil) {
    return null;
  }
  const inside = date >= periodFrom && date < periodUntil;
  return (
    <SemanticBadge
      spec={
        inside
          ? {
              label: "In period",
              icon: "check",
              variant: "neutral",
              toneClass: "engagements-badge-neutral",
            }
          : {
              label: "Outside period",
              icon: "warning",
              variant: "warning",
              toneClass: "engagements-badge-warning",
            }
      }
    />
  );
}

function parseEngagementParams(search: string): ParsedParams {
  const params = new URLSearchParams(search);
  const engagementId = params.get("engagement") || undefined;
  const followUpId = params.get("followUp") || undefined;
  const itemKind = params.get("item");
  let item: ParsedParams["item"];
  if (itemKind === "check") {
    const checkId = params.get("check");
    const revision = params.get("revision");
    item = checkId && revision
      ? { kind: "check", checkId, evidenceRevisionDigest: revision }
      : "invalid";
  } else if (itemKind === "report") {
    const findingId = params.get("finding");
    const reportId = params.get("report");
    item = findingId && reportId
      ? { kind: "report", findingId, reportId }
      : "invalid";
  } else if (itemKind !== null) {
    item = "invalid";
  }
  return { engagementId, item, followUpId };
}

function buildEngagementsSearch({
  engagementId,
  item,
  followUpId,
}: {
  engagementId?: string;
  item?: AuditSelection;
  followUpId?: string;
}): string {
  const params = new URLSearchParams({ view: "engagements" });
  if (engagementId) params.set("engagement", engagementId);
  if (item) {
    if (item.kind === "check") {
      params.set("item", "check");
      params.set("check", item.checkId);
      params.set("revision", item.evidenceRevisionDigest);
    } else {
      params.set("item", "report");
      params.set("finding", item.findingId);
      params.set("report", item.reportId);
    }
  }
  if (followUpId) params.set("followUp", followUpId);
  return `?${params.toString()}`;
}

function focusNarrowHeading(heading: HTMLHeadingElement | null) {
  if (!window.matchMedia("(min-width: 48rem)").matches) {
    heading?.focus();
  }
}

function isAuthError(error: unknown): error is ApiError {
  return error instanceof ApiError && (error.status === 401 || error.status === 403);
}

function isNotFoundError(error: unknown): boolean {
  return error instanceof ApiError && error.status === 404;
}

function formatSelectionLabel(selection: AuditSelection): string {
  return selection.kind === "check"
    ? `Check ${selection.checkId}`
    : `Finding ${selection.findingId} / Report ${selection.reportId}`;
}

function roleLabel(role: WorkspaceAccess["role"]): string {
  if (role === "operator") return "Operator";
  if (role === "reviewer") return "Reviewer";
  return "Tester";
}

function SkeletonBlock({
  width = "100%",
  height = 4,
  radius = 1,
}: {
  width?: string;
  height?: number;
  radius?: SkeletonRadius;
}) {
  return (
    <Skeleton
      className="workspace-feedback-shape"
      width={width}
      height={`var(--spacing-${height})`}
      radius={radius}
    />
  );
}

function EngagementsSkeleton({ label = "Loading audit engagements" }: { label?: string }) {
  return (
    <div className="workspace-feedback">
      <VisuallyHidden role="status">{label}</VisuallyHidden>
      <div aria-busy="true">
        <div aria-hidden="true" className="evidence-layout">
          <div className="engagements-panel workspace-feedback-panel">
            <div className="engagements-panel-header">
              <SkeletonBlock width="min(70%, 9rem)" height={5} />
            </div>
            <VStack gap={3} padding={4}>
              {[0, 1, 2].map((index) => (
                <VStack key={index} gap={1}>
                  <SkeletonBlock width={index % 2 === 0 ? "82%" : "70%"} />
                  <SkeletonBlock width="55%" height={3} />
                </VStack>
              ))}
            </VStack>
          </div>
          <VStack gap={5} className="engagements-detail-sheet workspace-feedback-sheet">
            <VStack gap={2}>
              <SkeletonBlock width="min(82%, 16rem)" height={6} />
              <SkeletonBlock width="min(60%, 10rem)" height={4} />
            </VStack>
            <SkeletonBlock width="100%" height={10} radius={2} />
            <Divider />
            <SkeletonBlock width="100%" height={10} radius={2} />
          </VStack>
        </div>
      </div>
    </div>
  );
}

function useStableRequestId(normalizedKey: string) {
  const ref = useRef<{ key: string; requestId: string } | undefined>(undefined);

  const getRequestId = useCallback(
    (prefix: string) => {
      if (ref.current && ref.current.key === normalizedKey) {
        return ref.current.requestId;
      }
      const next = createRequestId(prefix);
      ref.current = { key: normalizedKey, requestId: next };
      return next;
    },
    [normalizedKey],
  );

  const rotateRequestId = useCallback(() => {
    ref.current = undefined;
  }, []);

  return { getRequestId, rotateRequestId };
}

type CheckCandidateState = {
  loading: boolean;
  error?: string;
  checks: Check[];
  digests: Record<string, string>;
  resolvingId?: string;
};

type FindingCandidateState = {
  loading: boolean;
  loadingMore: boolean;
  error?: string;
  findings: ExternalFinding[];
  nextAfter: string | null;
  detailsByFinding: Record<string, ExternalFindingDetails>;
  loadingFindingId?: string;
};

function CreateEngagementPanel({
  access,
  knownReviewers,
  onCreated,
  onCancel,
  onAuthFailure,
  headingRef,
}: {
  access: WorkspaceAccess;
  knownReviewers: string[];
  onCreated: (engagement: AuditEngagement) => void;
  onCancel: () => void;
  onAuthFailure: (error?: ApiError) => void;
  headingRef: RefObject<HTMLHeadingElement | null>;
}) {
  const [title, setTitle] = useState("");
  const [reviewerMemberId, setReviewerMemberId] = useState("");
  const [periodFrom, setPeriodFrom] = useState("");
  const [periodUntil, setPeriodUntil] = useState("");
  const [selections, setSelections] = useState<AuditSelection[]>([]);
  const [pickerSource, setPickerSource] = useState<"checks" | "findings" | "manual">("checks");

  const [checkState, setCheckState] = useState<CheckCandidateState>({
    loading: true,
    checks: [],
    digests: {},
  });
  const [findingState, setFindingState] = useState<FindingCandidateState>({
    loading: true,
    loadingMore: false,
    findings: [],
    nextAfter: null,
    detailsByFinding: {},
  });

  const [manualKind, setManualKind] = useState<"check" | "report">("check");
  const [manualCheckId, setManualCheckId] = useState("");
  const [manualDigest, setManualDigest] = useState("");
  const [manualFindingId, setManualFindingId] = useState("");
  const [manualReportId, setManualReportId] = useState("");
  const [manualError, setManualError] = useState("");

  const [submitting, setSubmitting] = useState(false);
  const [submitError, setSubmitError] = useState("");
  const submittingRef = useRef(false);
  const controllerRef = useRef<AbortController | null>(null);

  useEffect(() => {
    headingRef.current?.focus();
    const controller = new AbortController();
    controllerRef.current = controller;

    void loadChecks(AbortSignal.any([controller.signal, AbortSignal.timeout(10_000)])).then(
      (response) => {
        if (controller.signal.aborted) return;
        if (response.access && !sameAccess(response.access, access)) {
          onAuthFailure();
          return;
        }
        setCheckState((prev) => ({ ...prev, loading: false, error: undefined, checks: response.checks }));
      },
      (error: unknown) => {
        if (controller.signal.aborted) return;
        if (isAuthError(error)) {
          onAuthFailure(error);
          return;
        }
        setCheckState((prev) => ({
          ...prev,
          loading: false,
          error: "Could not load workspace checks for selection.",
        }));
      },
    );

    void listOperatorExternalFindings(undefined, AbortSignal.any([controller.signal, AbortSignal.timeout(10_000)])).then(
      (page) => {
        if (controller.signal.aborted) return;
        if (page.findings.some((item) => item.workspaceId !== access.workspaceId)) {
          onAuthFailure();
          return;
        }
        setFindingState((prev) => ({
          ...prev,
          loading: false,
          error: undefined,
          findings: page.findings,
          nextAfter: page.nextAfter ?? null,
        }));
      },
      (error: unknown) => {
        if (controller.signal.aborted) return;
        if (isAuthError(error)) {
          onAuthFailure(error);
          return;
        }
        setFindingState((prev) => ({
          ...prev,
          loading: false,
          error: "Could not load external findings for selection.",
        }));
      },
    );

    return () => controller.abort();
  }, [access, headingRef, onAuthFailure]);

  const canonicalSelections = useMemo(() => canonicalizeSelections(selections), [selections]);
  const normalizedTitle = title.trim();
  const normalizedReviewer = reviewerMemberId.trim();
  const periodValid = isValidIsoDate(periodFrom) && isValidIsoDate(periodUntil) && periodFrom < periodUntil;
  const reviewerValid = isValidId(normalizedReviewer) && normalizedReviewer !== access.memberId;
  const titleValid = isValidTitle(normalizedTitle);
  const canSubmit = titleValid
    && reviewerValid
    && periodValid
    && canonicalSelections.length >= 1
    && canonicalSelections.length <= 50;

  const normalizedKey = useMemo(
    () =>
      JSON.stringify({
        workspaceId: access.workspaceId,
        memberId: access.memberId,
        title: normalizedTitle,
        reviewerMemberId: normalizedReviewer,
        periodFrom,
        periodUntil,
        selections: canonicalSelections,
      }),
    [access.memberId, access.workspaceId, canonicalSelections, normalizedReviewer, normalizedTitle, periodFrom, periodUntil],
  );
  const { getRequestId, rotateRequestId } = useStableRequestId(normalizedKey);

  function addSelection(selection: AuditSelection) {
    setSelections((prev) => {
      if (prev.some((entry) => selectionMatches(entry, selection))) return prev;
      if (prev.length >= 50) return prev;
      return [...prev, selection];
    });
  }

  function removeSelection(selection: AuditSelection) {
    setSelections((prev) => prev.filter((entry) => !selectionMatches(entry, selection)));
  }

  async function toggleCheckSelection(check: Check) {
    const existing = selections.find(
      (entry): entry is Extract<AuditSelection, { kind: "check" }> =>
        entry.kind === "check" && entry.checkId === check.id,
    );
    if (existing) {
      removeSelection(existing);
      return;
    }
    const cachedDigest = checkState.digests[check.id];
    if (cachedDigest) {
      addSelection({ kind: "check", checkId: check.id, evidenceRevisionDigest: cachedDigest });
      return;
    }
    const signal = controllerRef.current?.signal;
    if (!signal || signal.aborted) return;
    setCheckState((prev) => ({ ...prev, resolvingId: check.id, error: undefined }));
    try {
      const review = await loadOperatorCheckReview(
        check.id,
        AbortSignal.any([signal, AbortSignal.timeout(10_000)]),
      );
      if (signal.aborted) return;
      if (
        review.workspaceId !== access.workspaceId
        || review.memberId !== access.memberId
        || review.role !== access.role
      ) {
        onAuthFailure();
        return;
      }
      setCheckState((prev) => ({
        ...prev,
        resolvingId: undefined,
        digests: { ...prev.digests, [check.id]: review.evidenceRevisionDigest },
      }));
      addSelection({
        kind: "check",
        checkId: check.id,
        evidenceRevisionDigest: review.evidenceRevisionDigest,
      });
    } catch (error: unknown) {
      if (signal.aborted) return;
      if (isAuthError(error)) {
        onAuthFailure(error);
        return;
      }
      setCheckState((prev) => ({
        ...prev,
        resolvingId: undefined,
        error: `Could not resolve revision digest for check ${check.id}.`,
      }));
    }
  }

  async function loadFindingReports(findingId: string, beforeRevision?: number) {
    const signal = controllerRef.current?.signal;
    if (!signal || signal.aborted) return;
    setFindingState((prev) => ({ ...prev, loadingFindingId: findingId, error: undefined }));
    try {
      const details = await getOperatorExternalFinding(
        findingId,
        beforeRevision,
        AbortSignal.any([signal, AbortSignal.timeout(10_000)]),
      );
      if (signal.aborted) return;
      if (details.workspaceId !== access.workspaceId) {
        onAuthFailure();
        return;
      }
      setFindingState((prev) => {
        const previous = prev.detailsByFinding[findingId];
        const mergedReports = beforeRevision !== undefined && previous
          ? [
              ...previous.reports,
              ...details.reports.filter(
                (nextReport) => !previous.reports.some((existing) => existing.id === nextReport.id),
              ),
            ]
          : details.reports;
        return {
          ...prev,
          loadingFindingId: undefined,
          detailsByFinding: {
            ...prev.detailsByFinding,
            [findingId]: { ...details, reports: mergedReports },
          },
        };
      });
    } catch (error: unknown) {
      if (signal.aborted) return;
      if (isAuthError(error)) {
        onAuthFailure(error);
        return;
      }
      setFindingState((prev) => ({
        ...prev,
        loadingFindingId: undefined,
        error: `Could not load reports for finding ${findingId}.`,
      }));
    }
  }

  async function loadMoreFindings() {
    const signal = controllerRef.current?.signal;
    if (!signal || signal.aborted || !findingState.nextAfter) return;
    setFindingState((prev) => ({ ...prev, loadingMore: true, error: undefined }));
    try {
      const page = await listOperatorExternalFindings(
        findingState.nextAfter,
        AbortSignal.any([signal, AbortSignal.timeout(10_000)]),
      );
      if (signal.aborted) return;
      if (page.findings.some((item) => item.workspaceId !== access.workspaceId)) {
        onAuthFailure();
        return;
      }
      setFindingState((prev) => ({
        ...prev,
        loadingMore: false,
        findings: [
          ...prev.findings,
          ...page.findings.filter((item) => !prev.findings.some((existing) => existing.id === item.id)),
        ],
        nextAfter: page.nextAfter ?? null,
      }));
    } catch (error: unknown) {
      if (signal.aborted) return;
      if (isAuthError(error)) {
        onAuthFailure(error);
        return;
      }
      setFindingState((prev) => ({
        ...prev,
        loadingMore: false,
        error: "Could not load additional findings.",
      }));
    }
  }

  function addManualSelection() {
    setManualError("");
    if (selections.length >= 50) {
      setManualError("At most 50 selections can be included in one engagement.");
      return;
    }
    if (manualKind === "check") {
      const checkId = manualCheckId.trim();
      const digest = manualDigest.trim();
      if (!checkId || !isValidSha256(digest)) {
        setManualError("Enter a check ID and a valid sha256: evidence revision digest.");
        return;
      }
      addSelection({ kind: "check", checkId, evidenceRevisionDigest: digest });
      setManualCheckId("");
      setManualDigest("");
    } else {
      const findingId = manualFindingId.trim();
      const reportId = manualReportId.trim();
      if (!findingId || !reportId) {
        setManualError("Enter both a finding ID and a report ID.");
        return;
      }
      addSelection({ kind: "report", findingId, reportId });
      setManualFindingId("");
      setManualReportId("");
    }
  }

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const signal = controllerRef.current?.signal;
    if (!signal || signal.aborted || submittingRef.current || !canSubmit) return;

    submittingRef.current = true;
    setSubmitting(true);
    setSubmitError("");
    const requestId = getRequestId("eng");
    try {
      const created = await createAuditEngagement(
        {
          workspaceId: access.workspaceId,
          memberId: access.memberId,
          requestId,
          title: normalizedTitle,
          reviewerMemberId: normalizedReviewer,
          periodFrom,
          periodUntil,
          selections: canonicalSelections,
        },
        AbortSignal.any([signal, AbortSignal.timeout(10_000)]),
      );
      if (signal.aborted) return;
      // Retire committed request token and close form immediately before refreshing.
      rotateRequestId();
      onCreated(created);
    } catch (error: unknown) {
      if (signal.aborted) return;
      if (isAuthError(error)) {
        onAuthFailure(error);
        return;
      }
      if (error instanceof EngagementApiError) {
        if (error.code === "request_id_reused") {
          rotateRequestId();
          setSubmitError("This request ID was already used for different parameters. Submit again to retry with a new request ID.");
        } else if (error.code === "selection_unavailable") {
          setSubmitError(
            "One or more selected check revisions or reports are outside the UTC period or unavailable in this workspace.",
          );
        } else if (error.status === 404) {
          setSubmitError("The reviewer member ID was not found as a reviewer in this workspace.");
        } else if (error.status === 400) {
          setSubmitError("Verify the title, reviewer member ID, UTC dates, and selected items.");
        } else {
          setSubmitError("Could not create the audit engagement. Try again.");
        }
      } else {
        setSubmitError("Could not create the audit engagement. Try again.");
      }
    } finally {
      submittingRef.current = false;
      if (!signal.aborted) setSubmitting(false);
    }
  }

  return (
    <VStack
      as="section"
      gap={5}
      className="engagements-detail-sheet engagements-form-section"
      aria-labelledby="create-engagement-heading"
    >
      <HStack gap={3} justify="between" vAlign="center" wrap="wrap">
        <Heading level={2} id="create-engagement-heading" tabIndex={-1} ref={headingRef}>
          Create audit engagement
        </Heading>
        <Button label="Cancel" variant="ghost" onClick={onCancel} isDisabled={submitting} />
      </HStack>

      <form onSubmit={(event) => void handleSubmit(event)}>
        <VStack gap={4}>
          <TextInput
            label="Engagement title"
            description="Up to 160 characters."
            value={title}
            onChange={setTitle}
            isRequired
            isDisabled={submitting}
            status={
              title.trim().length > 0 && !titleValid
                ? { type: "error", message: "Title must be 1 to 160 printable characters." }
                : undefined
            }
          />

          <VStack gap={2}>
            <TextInput
              label="Reviewer member ID"
              description="Provisioned reviewer ID (1-64 characters: a-z, 0-9, -, _)."
              value={reviewerMemberId}
              onChange={setReviewerMemberId}
              autoCapitalize="none"
              hasAutoCorrect={false}
              hasSpellCheck={false}
              isRequired
              isDisabled={submitting}
              status={
                reviewerMemberId.trim().length > 0 && !reviewerValid
                  ? {
                      type: "error",
                      message:
                        normalizedReviewer === access.memberId
                          ? "Reviewer must be a different member from the operator."
                          : "Use 1 to 64 lowercase letters, digits, hyphens, or underscores.",
                    }
                  : undefined
              }
            />
            {knownReviewers.length > 0 && (
              <HStack gap={2} wrap="wrap" vAlign="center">
                <Text type="supporting" color="secondary">Known reviewers:</Text>
                {knownReviewers.map((candidate) => (
                  <Button
                    key={candidate}
                    label={`Use ${candidate}`}
                    size="sm"
                    variant="secondary"
                    isDisabled={submitting}
                    onClick={() => setReviewerMemberId(candidate)}
                  />
                ))}
              </HStack>
            )}
          </VStack>

          <div className="engagements-period-grid">
            <DateInput
              label="Period start (UTC, inclusive)"
              description="First included UTC date."
              presentation="native"
              value={isValidIsoDate(periodFrom) ? (periodFrom as ISODateString) : undefined}
              onChange={(next) => setPeriodFrom(next ?? "")}
              isRequired
              isDisabled={submitting}
            />
            <DateInput
              label="Period end (UTC, exclusive)"
              description="First excluded UTC date."
              presentation="native"
              value={isValidIsoDate(periodUntil) ? (periodUntil as ISODateString) : undefined}
              onChange={(next) => setPeriodUntil(next ?? "")}
              isRequired
              isDisabled={submitting}
              status={
                isValidIsoDate(periodFrom) && isValidIsoDate(periodUntil) && periodFrom >= periodUntil
                  ? { type: "error", message: "Period end must be after period start." }
                  : undefined
              }
            />
          </div>

          <Divider />

          <VStack gap={3} aria-labelledby="selection-picker-heading">
            <HStack gap={2} justify="between" vAlign="center" wrap="wrap">
              <Heading level={3} id="selection-picker-heading">
                Pin evidence selections ({canonicalSelections.length} / 50)
              </Heading>
              <SegmentedControl
                label="Evidence source"
                value={pickerSource}
                onChange={(value) => {
                  if (value === "checks" || value === "findings" || value === "manual") {
                    setPickerSource(value);
                  }
                }}
              >
                <SegmentedControlItem value="checks" label="Checks" />
                <SegmentedControlItem value="findings" label="External reports" />
                <SegmentedControlItem value="manual" label="Manual input" />
              </SegmentedControl>
            </HStack>

            {pickerSource === "checks" && (
              <VStack gap={3} className="engagements-subpanel">
                <Text type="supporting" color="secondary">
                  Selecting a check resolves its exact revision digest from check review. GitHub captures use their UTC merge date when checked by the server.
                </Text>
                {checkState.loading && <Spinner label="Loading workspace checks" />}
                {checkState.error && <Banner status="error" role="alert" title={checkState.error} />}
                {!checkState.loading && checkState.checks.length === 0 && (
                  <Text as="p" color="secondary">No workspace checks are available.</Text>
                )}
                {checkState.checks.map((check) => {
                  const isSelected = selections.some(
                    (entry) => entry.kind === "check" && entry.checkId === check.id,
                  );
                  const checkedDate = check.checkedAt.slice(0, 10);
                  const resolvedDigest = checkState.digests[check.id];
                  return (
                    <div key={check.id} className="engagements-picker-row">
                      <HStack gap={2} justify="between" vAlign="center" wrap="wrap">
                        <VStack gap={1}>
                          <Text type="label" weight="semibold">{check.title}</Text>
                          <HStack gap={2} wrap="wrap" vAlign="center">
                            <Code color="secondary" className="engagements-code">
                              <bdi>{check.id}</bdi>
                            </Code>
                            <CheckResult status={check.status} />
                            <PeriodCoverageBadge
                              date={checkedDate}
                              periodFrom={periodFrom}
                              periodUntil={periodUntil}
                            />
                          </HStack>
                          <Text type="supporting" color="secondary">
                            Checked UTC date: <time dateTime={check.checkedAt}>{checkedDate}</time>
                          </Text>
                          {resolvedDigest && (
                            <Code color="secondary" className="engagements-code">
                              <bdi>{resolvedDigest}</bdi>
                            </Code>
                          )}
                        </VStack>
                        <Button
                          label={isSelected ? `Remove ${check.title}` : `Select ${check.title}`}
                          variant={isSelected ? "secondary" : "primary"}
                          size="sm"
                          className="engagements-touch-action"
                          isLoading={checkState.resolvingId === check.id}
                          isDisabled={submitting || (!isSelected && selections.length >= 50)}
                          onClick={() => void toggleCheckSelection(check)}
                        />
                      </HStack>
                    </div>
                  );
                })}
              </VStack>
            )}

            {pickerSource === "findings" && (
              <VStack gap={3} className="engagements-subpanel">
                <Text type="supporting" color="secondary">
                  Load reports for a finding to inspect assessed dates against the half-open UTC period.
                </Text>
                {findingState.loading && <Spinner label="Loading external findings" />}
                {findingState.error && <Banner status="error" role="alert" title={findingState.error} />}
                {!findingState.loading && findingState.findings.length === 0 && (
                  <Text as="p" color="secondary">No external findings exist in this workspace.</Text>
                )}
                {findingState.findings.map((finding) => {
                  const details = findingState.detailsByFinding[finding.id];
                  return (
                    <div key={finding.id} className="engagements-picker-row">
                      <HStack gap={2} justify="between" vAlign="center" wrap="wrap">
                        <VStack gap={1}>
                          <Text type="label" weight="semibold">{finding.title}</Text>
                          <Code color="secondary" className="engagements-code">
                            <bdi>{finding.id}</bdi>
                          </Code>
                        </VStack>
                        {!details && (
                          <Button
                            label={`Load reports for ${finding.title}`}
                            variant="secondary"
                            size="sm"
                            className="engagements-touch-action"
                            isLoading={findingState.loadingFindingId === finding.id}
                            onClick={() => void loadFindingReports(finding.id)}
                          />
                        )}
                      </HStack>
                      {details && (
                        <VStack gap={2} className="engagements-card-surface">
                          {details.reports.length === 0 ? (
                            <Text type="supporting" color="secondary">No reports recorded for this finding.</Text>
                          ) : (
                            details.reports.map((report) => {
                              const selection: AuditSelection = {
                                kind: "report",
                                findingId: finding.id,
                                reportId: report.id,
                              };
                              const checked = selections.some((entry) => selectionMatches(entry, selection));
                              return (
                                <HStack key={report.id} gap={2} justify="between" vAlign="start" wrap="wrap">
                                  <CheckboxInput
                                    label={`Revision ${report.revisionNumber} · ${report.assessedOn}`}
                                    description={`${report.documentReference} · ${REPORT_OUTCOMES[report.outcome].label}`}
                                    value={checked}
                                    isDisabled={submitting || (!checked && selections.length >= 50)}
                                    onChange={(nextChecked) => {
                                      if (nextChecked) addSelection(selection);
                                      else removeSelection(selection);
                                    }}
                                  />
                                  <HStack gap={1.5} wrap="wrap" vAlign="center">
                                    <SemanticBadge spec={REPORT_OUTCOMES[report.outcome]} />
                                    <PeriodCoverageBadge
                                      date={report.assessedOn}
                                      periodFrom={periodFrom}
                                      periodUntil={periodUntil}
                                    />
                                  </HStack>
                                </HStack>
                              );
                            })
                          )}
                          {details.nextBeforeRevision !== null && details.nextBeforeRevision !== undefined && (
                            <Button
                              label="Load older reports"
                              variant="ghost"
                              size="sm"
                              isLoading={findingState.loadingFindingId === finding.id}
                              onClick={() => void loadFindingReports(finding.id, details.nextBeforeRevision ?? undefined)}
                            />
                          )}
                        </VStack>
                      )}
                    </div>
                  );
                })}
                {findingState.nextAfter && (
                  <Button
                    label="Load more findings"
                    variant="secondary"
                    size="sm"
                    isLoading={findingState.loadingMore}
                    onClick={() => void loadMoreFindings()}
                  />
                )}
              </VStack>
            )}

            {pickerSource === "manual" && (
              <VStack gap={3} className="engagements-subpanel">
                <SegmentedControl
                  label="Selection kind"
                  value={manualKind}
                  onChange={(value) => {
                    if (value === "check" || value === "report") {
                      setManualKind(value);
                      setManualError("");
                    }
                  }}
                >
                  <SegmentedControlItem value="check" label="Check revision" />
                  <SegmentedControlItem value="report" label="External report" />
                </SegmentedControl>
                {manualKind === "check" ? (
                  <>
                    <TextInput
                      label="Check ID"
                      value={manualCheckId}
                      onChange={setManualCheckId}
                      isDisabled={submitting}
                    />
                    <TextInput
                      label="Evidence revision digest"
                      description="Must start with sha256: followed by 64 lowercase hex characters."
                      value={manualDigest}
                      onChange={setManualDigest}
                      autoCapitalize="none"
                      hasAutoCorrect={false}
                      hasSpellCheck={false}
                      isDisabled={submitting}
                    />
                  </>
                ) : (
                  <>
                    <TextInput
                      label="Finding ID"
                      value={manualFindingId}
                      onChange={setManualFindingId}
                      isDisabled={submitting}
                    />
                    <TextInput
                      label="Report ID"
                      value={manualReportId}
                      onChange={setManualReportId}
                      isDisabled={submitting}
                    />
                  </>
                )}
                {manualError && <Text as="p" role="alert">{manualError}</Text>}
                <Button
                  label="Add exact selection"
                  variant="secondary"
                  className="engagements-touch-action"
                  isDisabled={submitting || selections.length >= 50}
                  onClick={addManualSelection}
                />
              </VStack>
            )}

            {canonicalSelections.length > 0 && (
              <VStack gap={2} className="engagements-card-surface" aria-label="Selected evidence items">
                <Text type="label" weight="semibold">Selected items</Text>
                <List density="compact" hasDividers edge="flush">
                  {canonicalSelections.map((selection) => {
                    const key = selectionKey(selection);
                    return (
                      <ListItem
                        key={key}
                        label={formatSelectionLabel(selection)}
                        description={
                          <Code color="secondary" className="engagements-code">
                            <bdi>
                              {selection.kind === "check"
                                ? selection.evidenceRevisionDigest
                                : `${selection.findingId}/${selection.reportId}`}
                            </bdi>
                          </Code>
                        }
                        endContent={
                          <Button
                            label={`Remove ${formatSelectionLabel(selection)}`}
                            variant="ghost"
                            size="sm"
                            isDisabled={submitting}
                            onClick={() => removeSelection(selection)}
                          />
                        }
                      />
                    );
                  })}
                </List>
              </VStack>
            )}
          </VStack>

          {submitError && <Banner status="error" role="alert" title={submitError} />}

          <HStack gap={2} wrap="wrap">
            <Button
              type="submit"
              label="Create engagement"
              variant="primary"
              className="engagements-touch-action"
              isLoading={submitting}
              isDisabled={!canSubmit}
            />
            <Button
              label="Cancel"
              variant="ghost"
              className="engagements-touch-action"
              isDisabled={submitting}
              onClick={onCancel}
            />
          </HStack>
        </VStack>
      </form>
    </VStack>
  );
}

function PinnedEvidenceViewer({
  selection,
  checkEvidence,
  reportEvidence,
  loading,
  error,
  onRetry,
  onClearInvalid,
  isInvalidItem,
}: {
  selection?: AuditSelection;
  checkEvidence?: AuditCheckEvidence;
  reportEvidence?: AuditReportEvidence;
  loading: boolean;
  error?: string;
  onRetry: () => void;
  onClearInvalid: () => void;
  isInvalidItem: boolean;
}) {
  if (isInvalidItem) {
    return (
      <EmptyState
        title="Selected item unavailable"
        description="The requested evidence item is not part of this engagement."
        headingLevel={4}
        actions={
          <Button label="Clear item selection" variant="secondary" onClick={onClearInvalid} />
        }
      />
    );
  }

  if (!selection) {
    return (
      <Text as="p" color="secondary">
        Select a pinned check revision or external report above to inspect it.
      </Text>
    );
  }

  if (loading) {
    return <Spinner label="Loading pinned evidence" />;
  }

  if (error) {
    return (
      <Banner
        status="error"
        role="alert"
        title={error}
        endContent={<Button label="Retry" onClick={onRetry} />}
      />
    );
  }

  if (selection.kind === "check" && checkEvidence) {
    const parsedCheck = parsePinnedCheckEvidence(checkEvidence.evidence);
    if (!parsedCheck) {
      return (
        <VStack gap={3} className="engagements-card-surface">
          <Heading level={4}>Pinned check receipt</Heading>
          <Code className="engagements-code">
            <bdi>{checkEvidence.evidenceRevisionDigest}</bdi>
          </Code>
          <pre className="engagements-raw-receipt">
            {JSON.stringify(checkEvidence.evidence, null, 2)}
          </pre>
        </VStack>
      );
    }

    return (
      <VStack gap={4} className="engagements-card-surface" aria-labelledby="pinned-check-heading">
        <VStack gap={2}>
          <Heading level={4} id="pinned-check-heading">{parsedCheck.title}</Heading>
          <HStack gap={2} wrap="wrap" vAlign="center">
            <CheckResult status={parsedCheck.status} />
            <Code color="secondary" className="engagements-code">
              <bdi>{parsedCheck.id}</bdi>
            </Code>
          </HStack>
          <Text as="p" color="secondary">{parsedCheck.description}</Text>
        </VStack>

        <div className="evidence-metadata-panel">
          <MetadataList label={{ position: "top" }} orientation="horizontal">
            <MetadataListItem label="Repository">
              <Code className="engagements-code"><bdi>{parsedCheck.repository}</bdi></Code>
            </MetadataListItem>
            <MetadataListItem label="Checked">
              <CheckTimestamp value={parsedCheck.checkedAt} />
            </MetadataListItem>
            <MetadataListItem label="Evidence revision">
              <Code className="engagements-code"><bdi>{checkEvidence.evidenceRevisionDigest}</bdi></Code>
            </MetadataListItem>
            {checkEvidence.captureDigest && (
              <MetadataListItem label="Capture digest">
                <Code className="engagements-code"><bdi>{checkEvidence.captureDigest}</bdi></Code>
              </MetadataListItem>
            )}
          </MetadataList>
        </div>

        <VStack gap={1}>
          <Heading level={5}>Rule</Heading>
          <Text as="p">{parsedCheck.rule}</Text>
        </VStack>

        <VStack gap={2}>
          <Heading level={5}>Observations</Heading>
          {parsedCheck.observations.length > 0 ? (
            <List density="compact" hasDividers edge="flush" listStyle="decimal">
              {parsedCheck.observations.map((observation) => (
                <ListItem
                  key={observation.id}
                  label={<Text type="label" weight="semibold">{observation.label}</Text>}
                  description={
                    <VStack as="span" gap={1}>
                      <Text color="secondary">
                        <span className="engagements-pre">{observation.detail}</span>
                      </Text>
                      <Text type="supporting" color="secondary">
                        <CheckTimestamp value={observation.recordedAt} />
                      </Text>
                      <Text type="supporting">
                        <Text type="supporting" weight="semibold">Source</Text>{" "}
                        <bdi>{observation.source}</bdi>
                      </Text>
                    </VStack>
                  }
                />
              ))}
            </List>
          ) : (
            <Text as="p" color="secondary">No observations were recorded for this check.</Text>
          )}
        </VStack>
      </VStack>
    );
  }

  if (selection.kind === "report" && reportEvidence) {
    const { report } = reportEvidence;
    return (
      <VStack gap={4} className="engagements-card-surface" aria-labelledby="pinned-report-heading">
        <VStack gap={2}>
          <HStack gap={2} wrap="wrap" vAlign="center">
            <Heading level={4} id="pinned-report-heading">
              External report · Revision {report.revisionNumber}
            </Heading>
            <SemanticBadge spec={REPORT_OUTCOMES[report.outcome]} />
          </HStack>
          <HStack gap={2} wrap="wrap">
            <Code color="secondary" className="engagements-code">
              <bdi>{report.findingId}</bdi>
            </Code>
            <Code color="secondary" className="engagements-code">
              <bdi>{report.id}</bdi>
            </Code>
          </HStack>
        </VStack>

        <div className="evidence-metadata-panel">
          <MetadataList label={{ position: "top" }} orientation="horizontal">
            <MetadataListItem label="Assessed on (UTC)">
              <time dateTime={report.assessedOn}>{report.assessedOn}</time>
            </MetadataListItem>
            <MetadataListItem label="Recorded">
              <CheckTimestamp value={report.recordedAt} />
            </MetadataListItem>
            <MetadataListItem label="Recorded by">
              <Code className="engagements-code"><bdi>{report.recordedByMemberId}</bdi></Code>
            </MetadataListItem>
            <MetadataListItem label="Document reference">
              <Code className="engagements-code"><bdi>{report.documentReference}</bdi></Code>
            </MetadataListItem>
            <MetadataListItem label="Document digest">
              <Code className="engagements-code"><bdi>{report.documentDigest}</bdi></Code>
            </MetadataListItem>
          </MetadataList>
        </div>

        <VStack gap={1}>
          <Heading level={5}>Summary</Heading>
          <Text as="p" className="engagements-pre">{report.summary}</Text>
        </VStack>
      </VStack>
    );
  }

  return null;
}

function ReviewerSelectionFeedbackForms({
  access,
  engagementId,
  selection,
  onCommitted,
  onEngagementMissing,
  onAuthFailure,
}: {
  access: WorkspaceAccess;
  engagementId: string;
  selection: AuditSelection;
  onCommitted: () => void;
  onEngagementMissing: () => void;
  onAuthFailure: (error?: ApiError) => void;
}) {
  const [disposition, setDisposition] = useState<RecordedDisposition>("accepted");
  const [rationale, setRationale] = useState("");
  const [dispositionBusy, setDispositionBusy] = useState(false);
  const [dispositionError, setDispositionError] = useState("");
  const [dispositionRetired, setDispositionRetired] = useState(false);

  const [prompt, setPrompt] = useState("");
  const [followUpBusy, setFollowUpBusy] = useState(false);
  const [followUpError, setFollowUpError] = useState("");
  const [followUpRetired, setFollowUpRetired] = useState(false);

  const controllerRef = useRef<AbortController | null>(null);
  const dispositionPending = useRef(false);
  const followUpPending = useRef(false);

  useEffect(() => {
    setDispositionRetired(false);
    setFollowUpRetired(false);
    setDispositionError("");
    setFollowUpError("");
    const controller = new AbortController();
    controllerRef.current = controller;
    return () => controller.abort();
  }, [engagementId, selection]);

  const dispositionKey = useMemo(
    () =>
      JSON.stringify({
        workspaceId: access.workspaceId,
        memberId: access.memberId,
        engagementId,
        action: "disposition",
        selection,
        disposition,
        rationale: rationale.trim(),
      }),
    [access.memberId, access.workspaceId, disposition, engagementId, rationale, selection],
  );
  const dispositionToken = useStableRequestId(dispositionKey);

  const followUpKey = useMemo(
    () =>
      JSON.stringify({
        workspaceId: access.workspaceId,
        memberId: access.memberId,
        engagementId,
        action: "follow_up",
        selection,
        prompt: prompt.trim(),
      }),
    [access.memberId, access.workspaceId, engagementId, prompt, selection],
  );
  const followUpToken = useStableRequestId(followUpKey);

  async function submitDisposition(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const signal = controllerRef.current?.signal;
    if (!signal || signal.aborted || dispositionPending.current || !isValidFeedbackText(rationale)) return;

    dispositionPending.current = true;
    setDispositionBusy(true);
    setDispositionError("");
    const requestId = dispositionToken.getRequestId("disp");

    try {
      await recordAuditEngagementFeedback(
        engagementId,
        {
          workspaceId: access.workspaceId,
          memberId: access.memberId,
          requestId,
          action: "disposition",
          selection,
          disposition,
          rationale: rationale.trim(),
        },
        AbortSignal.any([signal, AbortSignal.timeout(10_000)]),
      );
      if (signal.aborted) return;
      // Retire committed form immediately before awaiting GET refresh.
      dispositionToken.rotateRequestId();
      setRationale("");
      setDisposition("accepted");
      setDispositionRetired(true);
      onCommitted();
    } catch (error: unknown) {
      if (signal.aborted) return;
      if (isAuthError(error)) {
        onAuthFailure(error);
        return;
      }
      if (isNotFoundError(error)) {
        onEngagementMissing();
        return;
      }
      if (error instanceof EngagementApiError && error.code === "request_id_reused") {
        dispositionToken.rotateRequestId();
        setDispositionError("This request ID conflicted with a prior submission. Submit again to retry.");
      } else {
        setDispositionError("Could not record disposition. Try again.");
      }
    } finally {
      dispositionPending.current = false;
      if (!signal.aborted) setDispositionBusy(false);
    }
  }

  async function submitFollowUp(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const signal = controllerRef.current?.signal;
    if (!signal || signal.aborted || followUpPending.current || !isValidFeedbackText(prompt)) return;

    followUpPending.current = true;
    setFollowUpBusy(true);
    setFollowUpError("");
    const requestId = followUpToken.getRequestId("fup");

    try {
      await recordAuditEngagementFeedback(
        engagementId,
        {
          workspaceId: access.workspaceId,
          memberId: access.memberId,
          requestId,
          action: "follow_up",
          selection,
          prompt: prompt.trim(),
        },
        AbortSignal.any([signal, AbortSignal.timeout(10_000)]),
      );
      if (signal.aborted) return;
      // Retire committed form immediately before awaiting GET refresh.
      followUpToken.rotateRequestId();
      setPrompt("");
      setFollowUpRetired(true);
      onCommitted();
    } catch (error: unknown) {
      if (signal.aborted) return;
      if (isAuthError(error)) {
        onAuthFailure(error);
        return;
      }
      if (isNotFoundError(error)) {
        onEngagementMissing();
        return;
      }
      if (error instanceof EngagementApiError && error.code === "request_id_reused") {
        followUpToken.rotateRequestId();
        setFollowUpError("This request ID conflicted with a prior submission. Submit again to retry.");
      } else {
        setFollowUpError("Could not open follow-up. Try again.");
      }
    } finally {
      followUpPending.current = false;
      if (!signal.aborted) setFollowUpBusy(false);
    }
  }

  return (
    <VStack gap={4} className="engagements-subpanel" aria-label="Reviewer feedback actions">
      {dispositionRetired ? (
        <VStack gap={2} role="status" className="engagements-form-section">
          <Heading level={5}>Disposition recorded</Heading>
          <Text as="p" color="secondary">Your disposition was saved to the engagement feedback ledger.</Text>
          <Button
            label="Record another disposition"
            variant="secondary"
            size="sm"
            className="engagements-touch-action"
            onClick={() => setDispositionRetired(false)}
          />
        </VStack>
      ) : (
        <form onSubmit={(event) => void submitDisposition(event)}>
          <VStack gap={3} className="engagements-form-section">
            <Heading level={5}>Record disposition</Heading>
            <RadioList
              label="Disposition"
              value={disposition}
              onChange={(value) => {
                if (value === "accepted" || value === "follow_up_requested" || value === "exception_noted") {
                  setDisposition(value);
                }
              }}
              isDisabled={dispositionBusy}
              isRequired
            >
              <RadioListItem label="Accepted" value="accepted" />
              <RadioListItem label="Follow-up requested" value="follow_up_requested" />
              <RadioListItem label="Exception noted" value="exception_noted" />
            </RadioList>
            <TextArea
              label="Disposition rationale"
              description="Up to 2,000 characters."
              value={rationale}
              onChange={setRationale}
              isRequired
              isDisabled={dispositionBusy}
              rows={3}
            />
            {dispositionError && <Text as="p" role="alert">{dispositionError}</Text>}
            <Button
              type="submit"
              label="Record disposition"
              variant="primary"
              className="engagements-touch-action"
              isLoading={dispositionBusy}
              isDisabled={!isValidFeedbackText(rationale)}
            />
          </VStack>
        </form>
      )}

      <Divider />

      {followUpRetired ? (
        <VStack gap={2} role="status" className="engagements-form-section">
          <Heading level={5}>Follow-up opened</Heading>
          <Text as="p" color="secondary">Your follow-up question was posted to the engagement feedback ledger.</Text>
          <Button
            label="Open another follow-up"
            variant="secondary"
            size="sm"
            className="engagements-touch-action"
            onClick={() => setFollowUpRetired(false)}
          />
        </VStack>
      ) : (
        <form onSubmit={(event) => void submitFollowUp(event)}>
          <VStack gap={3} className="engagements-form-section">
            <Heading level={5}>Open follow-up question</Heading>
            <TextArea
              label="Follow-up prompt"
              description="Request clarification from the operator on this selected item."
              value={prompt}
              onChange={setPrompt}
              isRequired
              isDisabled={followUpBusy}
              rows={3}
            />
            {followUpError && <Text as="p" role="alert">{followUpError}</Text>}
            <Button
              type="submit"
              label="Open follow-up"
              variant="secondary"
              className="engagements-touch-action"
              isLoading={followUpBusy}
              isDisabled={!isValidFeedbackText(prompt)}
            />
          </VStack>
        </form>
      )}
    </VStack>
  );
}

function FollowUpThreadPanel({
  access,
  engagement,
  followUpId,
  refreshNonce,
  onClose,
  onInspectSelection,
  onFeedbackCommitted,
  onEngagementMissing,
  onAuthFailure,
}: {
  access: WorkspaceAccess;
  engagement: AuditEngagement;
  followUpId: string;
  refreshNonce: number;
  onClose: () => void;
  onInspectSelection: (selection: AuditSelection) => void;
  onFeedbackCommitted: () => void;
  onEngagementMissing: () => void;
  onAuthFailure: (error?: ApiError) => void;
}) {
  const [thread, setThread] = useState<AuditFeedbackThread>();
  const [loading, setLoading] = useState(true);
  const [loadingMore, setLoadingMore] = useState(false);
  const [notFound, setNotFound] = useState(false);
  const [error, setError] = useState("");
  const [localRefresh, setLocalRefresh] = useState(0);

  const [replyNote, setReplyNote] = useState("");
  const [replyBusy, setReplyBusy] = useState(false);
  const [replyError, setReplyError] = useState("");
  const [replyRetired, setReplyRetired] = useState(false);

  const [resolutionNote, setResolutionNote] = useState("");
  const [resolveBusy, setResolveBusy] = useState(false);
  const [resolveError, setResolveError] = useState("");
  const [resolveRetired, setResolveRetired] = useState(false);

  const headingRef = useRef<HTMLHeadingElement>(null);
  const controllerRef = useRef<AbortController | null>(null);
  const replyPending = useRef(false);
  const resolvePending = useRef(false);

  useEffect(() => {
    setThread(undefined);
    setLoading(true);
    setNotFound(false);
    setError("");
    setReplyNote("");
    setReplyError("");
    setReplyRetired(false);
    setResolutionNote("");
    setResolveError("");
    setResolveRetired(false);
  }, [engagement.id, followUpId]);

  useEffect(() => {
    const controller = new AbortController();
    controllerRef.current = controller;
    setLoading(true);
    setError("");
    setNotFound(false);

    void getAuditEngagementFollowUp(
      engagement.id,
      followUpId,
      undefined,
      AbortSignal.any([controller.signal, AbortSignal.timeout(10_000)]),
    ).then(
      (nextThread) => {
        if (controller.signal.aborted) return;
        if (!sameAccess(nextThread.access, access)) {
          onAuthFailure();
          return;
        }
        setThread(nextThread);
        setLoading(false);
        setReplyRetired(nextThread.resolved);
        setResolveRetired(nextThread.resolved);
      },
      (failure: unknown) => {
        if (controller.signal.aborted) return;
        if (isAuthError(failure)) {
          onAuthFailure(failure);
          return;
        }
        if (isNotFoundError(failure)) {
          setLoading(false);
          setNotFound(true);
          return;
        }
        setLoading(false);
        setError("Could not load follow-up thread.");
      },
    );

    return () => controller.abort();
  }, [access, engagement.id, followUpId, localRefresh, onAuthFailure, refreshNonce]);

  const replyKey = useMemo(
    () =>
      JSON.stringify({
        workspaceId: access.workspaceId,
        memberId: access.memberId,
        engagementId: engagement.id,
        action: "response",
        followUpId,
        note: replyNote.trim(),
      }),
    [access.memberId, access.workspaceId, engagement.id, followUpId, replyNote],
  );
  const replyToken = useStableRequestId(replyKey);

  const resolveKey = useMemo(
    () =>
      JSON.stringify({
        workspaceId: access.workspaceId,
        memberId: access.memberId,
        engagementId: engagement.id,
        action: "resolution",
        followUpId,
        note: resolutionNote.trim() || null,
      }),
    [access.memberId, access.workspaceId, engagement.id, followUpId, resolutionNote],
  );
  const resolveToken = useStableRequestId(resolveKey);

  async function loadOlderReplies() {
    const signal = controllerRef.current?.signal;
    if (!signal || signal.aborted || !thread?.nextBefore || loadingMore) return;
    setLoadingMore(true);
    setError("");
    try {
      const page = await getAuditEngagementFollowUp(
        engagement.id,
        followUpId,
        thread.nextBefore,
        AbortSignal.any([signal, AbortSignal.timeout(10_000)]),
      );
      if (signal.aborted) return;
      if (!sameAccess(page.access, access)) {
        onAuthFailure();
        return;
      }
      setThread((prev) =>
        prev
          ? {
              ...page,
              entries: [
                ...prev.entries,
                ...page.entries.filter((entry) => !prev.entries.some((existing) => existing.id === entry.id)),
              ],
            }
          : page,
      );
    } catch (failure: unknown) {
      if (signal.aborted) return;
      if (isAuthError(failure)) {
        onAuthFailure(failure);
        return;
      }
      if (isNotFoundError(failure)) {
        onEngagementMissing();
        return;
      }
      setError("Could not load older thread replies.");
    } finally {
      if (!signal.aborted) setLoadingMore(false);
    }
  }

  async function submitReply(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const signal = controllerRef.current?.signal;
    if (!signal || signal.aborted || replyPending.current || !isValidFeedbackText(replyNote)) return;
    replyPending.current = true;
    setReplyBusy(true);
    setReplyError("");
    const requestId = replyToken.getRequestId("resp");

    try {
      await recordAuditEngagementFeedback(
        engagement.id,
        {
          workspaceId: access.workspaceId,
          memberId: access.memberId,
          requestId,
          action: "response",
          followUpId,
          note: replyNote.trim(),
        },
        AbortSignal.any([signal, AbortSignal.timeout(10_000)]),
      );
      if (signal.aborted) return;
      // Retire committed form immediately before awaiting GET refresh.
      replyToken.rotateRequestId();
      setReplyNote("");
      setReplyRetired(true);
      onFeedbackCommitted();
      setLocalRefresh((value) => value + 1);
    } catch (failure: unknown) {
      if (signal.aborted) return;
      if (isAuthError(failure)) {
        onAuthFailure(failure);
        return;
      }
      if (isNotFoundError(failure)) {
        onEngagementMissing();
        return;
      }
      if (failure instanceof EngagementApiError && failure.code === "follow_up_resolved") {
        replyToken.rotateRequestId();
        setReplyRetired(true);
        setThread((prev) => (prev ? { ...prev, resolved: true } : prev));
        setReplyError("This follow-up was already resolved.");
        setLocalRefresh((value) => value + 1);
      } else if (failure instanceof EngagementApiError && failure.code === "request_id_reused") {
        replyToken.rotateRequestId();
        setReplyError("This request ID conflicted with a prior reply. Submit again to retry.");
      } else {
        setReplyError("Could not post response. Try again.");
      }
    } finally {
      replyPending.current = false;
      if (!signal.aborted) setReplyBusy(false);
    }
  }

  async function submitResolution(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const signal = controllerRef.current?.signal;
    const trimmed = resolutionNote.trim();
    if (
      !signal
      || signal.aborted
      || resolvePending.current
      || (trimmed.length > 0 && !isValidFeedbackText(trimmed))
    ) {
      return;
    }

    resolvePending.current = true;
    setResolveBusy(true);
    setResolveError("");
    const requestId = resolveToken.getRequestId("res");

    try {
      await recordAuditEngagementFeedback(
        engagement.id,
        {
          workspaceId: access.workspaceId,
          memberId: access.memberId,
          requestId,
          action: "resolution",
          followUpId,
          note: trimmed.length > 0 ? trimmed : null,
        },
        AbortSignal.any([signal, AbortSignal.timeout(10_000)]),
      );
      if (signal.aborted) return;
      // Retire committed form immediately before awaiting GET refresh.
      resolveToken.rotateRequestId();
      setResolutionNote("");
      setResolveRetired(true);
      onFeedbackCommitted();
      setLocalRefresh((value) => value + 1);
    } catch (failure: unknown) {
      if (signal.aborted) return;
      if (isAuthError(failure)) {
        onAuthFailure(failure);
        return;
      }
      if (isNotFoundError(failure)) {
        onEngagementMissing();
        return;
      }
      if (failure instanceof EngagementApiError && failure.code === "follow_up_resolved") {
        resolveToken.rotateRequestId();
        setResolveRetired(true);
        setThread((prev) => (prev ? { ...prev, resolved: true } : prev));
        setResolveError("This follow-up was already resolved.");
        setLocalRefresh((value) => value + 1);
      } else if (failure instanceof EngagementApiError && failure.code === "request_id_reused") {
        resolveToken.rotateRequestId();
        setResolveError("This request ID conflicted with a prior submission. Submit again to retry.");
      } else {
        setResolveError("Could not resolve follow-up. Try again.");
      }
    } finally {
      resolvePending.current = false;
      if (!signal.aborted) setResolveBusy(false);
    }
  }

  const isActiveEngagement = !engagement.revokedAt;
  const resolutionNoteValid = resolutionNote.trim().length === 0 || isValidFeedbackText(resolutionNote);

  return (
    <VStack
      as="section"
      gap={4}
      className="engagements-card-surface"
      aria-labelledby="engagement-thread-heading"
    >
      <HStack gap={2} justify="between" vAlign="center" wrap="wrap">
        <HStack gap={2} vAlign="center" wrap="wrap">
          <Heading level={4} id="engagement-thread-heading" tabIndex={-1} ref={headingRef}>
            Follow-up thread
          </Heading>
          <Code color="secondary" className="engagements-code"><bdi>{followUpId}</bdi></Code>
          {thread && (
            <SemanticBadge
              spec={
                thread.resolved
                  ? {
                      label: "Resolved",
                      icon: "checkDouble",
                      variant: "neutral",
                      toneClass: "engagements-badge-neutral",
                    }
                  : {
                      label: "Open",
                      icon: "info",
                      variant: "warning",
                      toneClass: "engagements-badge-warning",
                    }
              }
            />
          )}
        </HStack>
        <Button label="Close thread" variant="ghost" size="sm" onClick={onClose} />
      </HStack>

      {loading && <Spinner label="Loading follow-up thread" />}

      {notFound && (
        <EmptyState
          title="Follow-up thread unavailable"
          description="This follow-up could not be found in the current engagement."
          headingLevel={5}
          actions={<Button label="Back to feedback ledger" variant="secondary" onClick={onClose} />}
        />
      )}

      {error && (
        <Banner
          status="error"
          role="alert"
          title={error}
          endContent={<Button label="Retry" onClick={() => setLocalRefresh((v) => v + 1)} />}
        />
      )}

      {thread && (
        <>
          <VStack gap={2} className="engagements-subpanel">
            <HStack gap={2} justify="between" vAlign="center" wrap="wrap">
              <HStack gap={2} wrap="wrap" vAlign="center">
                <Code color="secondary" className="engagements-code">
                  <bdi>{thread.followUp.authorMemberId}</bdi>
                </Code>
                <Badge variant="neutral" label={roleLabel(thread.followUp.authorRole)} />
                <Text type="supporting" color="secondary">
                  <CheckTimestamp value={thread.followUp.recordedAt} />
                </Text>
              </HStack>
              <Button
                label={`Inspect ${formatSelectionLabel(thread.followUp.selection)}`}
                variant="ghost"
                size="sm"
                onClick={() => onInspectSelection(thread.followUp.selection)}
              />
            </HStack>
            {thread.followUp.message && (
              <Text as="p" className="engagements-pre">{thread.followUp.message}</Text>
            )}
          </VStack>

          {thread.entries.length > 0 ? (
            <List density="compact" hasDividers edge="flush">
              {thread.entries.map((entry) => (
                <ListItem
                  key={entry.id}
                  label={
                    <HStack gap={2} wrap="wrap" vAlign="center">
                      <SemanticBadge spec={FEEDBACK_KINDS[entry.kind]} />
                      <Code color="secondary" className="engagements-code">
                        <bdi>{entry.authorMemberId}</bdi>
                      </Code>
                      <Badge variant="neutral" label={roleLabel(entry.authorRole)} />
                    </HStack>
                  }
                  description={
                    <VStack as="span" gap={1}>
                      {entry.message && <Text className="engagements-pre">{entry.message}</Text>}
                      <Text type="supporting" color="secondary">
                        <CheckTimestamp value={entry.recordedAt} />
                      </Text>
                    </VStack>
                  }
                />
              ))}
            </List>
          ) : (
            <Text as="p" color="secondary">No replies recorded yet.</Text>
          )}

          {thread.nextBefore && (
            <Button
              label="Load older replies"
              variant="secondary"
              size="sm"
              className="engagements-touch-action"
              isLoading={loadingMore}
              onClick={() => void loadOlderReplies()}
            />
          )}

          {replyError && <Text as="p" role="alert">{replyError}</Text>}
          {resolveError && <Text as="p" role="alert">{resolveError}</Text>}

          {isActiveEngagement && !thread.resolved && access.role === "operator" && !replyRetired && (
            <form onSubmit={(event) => void submitReply(event)}>
              <VStack gap={3} className="engagements-form-section">
                <TextArea
                  label="Operator response"
                  description="Up to 2,000 characters."
                  value={replyNote}
                  onChange={setReplyNote}
                  isRequired
                  isDisabled={replyBusy}
                  rows={3}
                />
                <Button
                  type="submit"
                  label="Send response"
                  variant="primary"
                  className="engagements-touch-action"
                  isLoading={replyBusy}
                  isDisabled={!isValidFeedbackText(replyNote)}
                />
              </VStack>
            </form>
          )}

          {isActiveEngagement && !thread.resolved && access.role === "reviewer" && !resolveRetired && (
            <form onSubmit={(event) => void submitResolution(event)}>
              <VStack gap={3} className="engagements-form-section">
                <TextArea
                  label="Resolution note"
                  description="Optional closing note (up to 2,000 characters)."
                  value={resolutionNote}
                  onChange={setResolutionNote}
                  isOptional
                  isDisabled={resolveBusy}
                  rows={2}
                />
                <Button
                  type="submit"
                  label="Resolve follow-up"
                  variant="primary"
                  className="engagements-touch-action"
                  isLoading={resolveBusy}
                  isDisabled={!resolutionNoteValid}
                />
              </VStack>
            </form>
          )}
        </>
      )}
    </VStack>
  );
}

function EngagementDetailPanel({
  access,
  engagementId,
  requestedItem,
  requestedFollowUpId,
  detailRefreshNonce,
  focusHeadingOnLoad,
  onHeadingFocused,
  onSelectItem,
  onOpenFollowUp,
  onCloseFollowUp,
  onRevoked,
  onBackToList,
  onEngagementMissing,
  onAuthFailure,
  headingRef,
}: {
  access: WorkspaceAccess;
  engagementId: string;
  requestedItem?: AuditSelection | "invalid";
  requestedFollowUpId?: string;
  detailRefreshNonce: number;
  focusHeadingOnLoad: boolean;
  onHeadingFocused: () => void;
  onSelectItem: (selection?: AuditSelection) => void;
  onOpenFollowUp: (followUpId: string) => void;
  onCloseFollowUp: () => void;
  onRevoked: () => void;
  onBackToList: () => void;
  onEngagementMissing: () => void;
  onAuthFailure: (error?: ApiError) => void;
  headingRef: RefObject<HTMLHeadingElement | null>;
}) {
  const [detail, setDetail] = useState<AuditEngagementDetail>();
  const [detailLoadedAt, setDetailLoadedAt] = useState<string>();
  const [detailLoading, setDetailLoading] = useState(true);
  const [detailError, setDetailError] = useState("");
  const [detailStale, setDetailStale] = useState(false);
  const [detailMissing, setDetailMissing] = useState(false);

  const [checkEvidence, setCheckEvidence] = useState<AuditCheckEvidence>();
  const [reportEvidence, setReportEvidence] = useState<AuditReportEvidence>();
  const [evidenceLoading, setEvidenceLoading] = useState(false);
  const [evidenceError, setEvidenceError] = useState("");

  const [feedbackEntries, setFeedbackEntries] = useState<AuditFeedbackEvent[]>([]);
  const [feedbackNextBefore, setFeedbackNextBefore] = useState<string | null>(null);
  const [feedbackLoading, setFeedbackLoading] = useState(true);
  const [feedbackLoadingMore, setFeedbackLoadingMore] = useState(false);
  const [feedbackError, setFeedbackError] = useState("");

  const [localRefresh, setLocalRefresh] = useState(0);
  const [feedbackRefresh, setFeedbackRefresh] = useState(0);
  const [evidenceRetry, setEvidenceRetry] = useState(0);

  const [revokeOpen, setRevokeOpen] = useState(false);
  const [revokeBusy, setRevokeBusy] = useState(false);
  const [revokeError, setRevokeError] = useState("");

  const [exportBusy, setExportBusy] = useState(false);
  const [exportError, setExportError] = useState("");

  const controllerRef = useRef<AbortController | null>(null);

  useEffect(() => {
    setDetail(undefined);
    setDetailLoadedAt(undefined);
    setDetailLoading(true);
    setDetailError("");
    setDetailStale(false);
    setDetailMissing(false);
    setCheckEvidence(undefined);
    setReportEvidence(undefined);
    setEvidenceError("");
    setFeedbackEntries([]);
    setFeedbackNextBefore(null);
    setFeedbackLoading(true);
    setFeedbackError("");
    setRevokeOpen(false);
    setRevokeError("");
    setExportError("");
  }, [access.memberId, access.role, access.workspaceId, engagementId]);

  useEffect(() => {
    const controller = new AbortController();
    controllerRef.current = controller;
    setDetailLoading((prev) => (detail ? prev : true));
    setDetailError("");
    setDetailStale(false);
    setDetailMissing(false);

    void getAuditEngagement(
      engagementId,
      AbortSignal.any([controller.signal, AbortSignal.timeout(10_000)]),
    ).then(
      (nextDetail) => {
        if (controller.signal.aborted) return;
        if (!sameAccess(nextDetail.access, access)) {
          onAuthFailure();
          return;
        }
        setDetail(nextDetail);
        setDetailLoadedAt(new Date().toISOString());
        setDetailLoading(false);
      },
      (failure: unknown) => {
        if (controller.signal.aborted) return;
        if (isAuthError(failure)) {
          onAuthFailure(failure);
          return;
        }
        if (isNotFoundError(failure)) {
          setDetail(undefined);
          setDetailLoading(false);
          setDetailMissing(true);
          onEngagementMissing();
          return;
        }
        setDetailLoading(false);
        if (detail) {
          setDetailStale(true);
        } else {
          setDetailError("Could not load this audit engagement.");
        }
      },
    );

    return () => controller.abort();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [access, detailRefreshNonce, engagementId, localRefresh, onAuthFailure]);

  useEffect(() => {
    if (!focusHeadingOnLoad || detailLoading || !detail) return;
    window.requestAnimationFrame(() => focusNarrowHeading(headingRef.current));
    onHeadingFocused();
  }, [detail, detailLoading, focusHeadingOnLoad, headingRef, onHeadingFocused]);

  const activeSelection = useMemo(() => {
    if (!detail) return undefined;
    if (requestedItem === "invalid") return undefined;
    if (requestedItem) {
      return detail.selections.find((entry) => selectionMatches(entry, requestedItem));
    }
    return detail.selections[0];
  }, [detail, requestedItem]);

  const isInvalidItem = Boolean(
    detail && (requestedItem === "invalid" || (requestedItem !== undefined && activeSelection === undefined)),
  );

  useEffect(() => {
    setCheckEvidence(undefined);
    setReportEvidence(undefined);
    setEvidenceError("");
    if (!detail || !activeSelection) {
      setEvidenceLoading(false);
      return;
    }

    const controller = new AbortController();
    setEvidenceLoading(true);
    const signal = AbortSignal.any([controller.signal, AbortSignal.timeout(10_000)]);

    if (activeSelection.kind === "check") {
      void readAuditCheckRevision(
        engagementId,
        activeSelection.checkId,
        activeSelection.evidenceRevisionDigest,
        signal,
      ).then(
        (response) => {
          if (controller.signal.aborted) return;
          if (!sameAccess(response.access, access)) {
            onAuthFailure();
            return;
          }
          setCheckEvidence(response);
          setEvidenceLoading(false);
        },
        (failure: unknown) => {
          if (controller.signal.aborted) return;
          if (isAuthError(failure)) {
            onAuthFailure(failure);
            return;
          }
          if (isNotFoundError(failure)) {
            setEvidenceLoading(false);
            setLocalRefresh((v) => v + 1);
            setEvidenceError("This pinned check revision is no longer available.");
            return;
          }
          setEvidenceLoading(false);
          setEvidenceError("Could not load pinned check evidence.");
        },
      );
    } else {
      void readAuditExternalReport(
        engagementId,
        activeSelection.findingId,
        activeSelection.reportId,
        signal,
      ).then(
        (response) => {
          if (controller.signal.aborted) return;
          if (!sameAccess(response.access, access)) {
            onAuthFailure();
            return;
          }
          setReportEvidence(response);
          setEvidenceLoading(false);
        },
        (failure: unknown) => {
          if (controller.signal.aborted) return;
          if (isAuthError(failure)) {
            onAuthFailure(failure);
            return;
          }
          if (isNotFoundError(failure)) {
            setEvidenceLoading(false);
            setLocalRefresh((v) => v + 1);
            setEvidenceError("This pinned external report is no longer available.");
            return;
          }
          setEvidenceLoading(false);
          setEvidenceError("Could not load pinned external report.");
        },
      );
    }

    return () => controller.abort();
  }, [access, activeSelection, detail, engagementId, evidenceRetry, onAuthFailure]);

  useEffect(() => {
    if (!detail) return;
    const controller = new AbortController();
    setFeedbackLoading(true);
    setFeedbackError("");

    void listAuditEngagementFeedback(
      engagementId,
      undefined,
      AbortSignal.any([controller.signal, AbortSignal.timeout(10_000)]),
    ).then(
      (page) => {
        if (controller.signal.aborted) return;
        if (!sameAccess(page.access, access)) {
          onAuthFailure();
          return;
        }
        setFeedbackEntries(page.entries);
        setFeedbackNextBefore(page.nextBefore ?? null);
        setFeedbackLoading(false);
      },
      (failure: unknown) => {
        if (controller.signal.aborted) return;
        if (isAuthError(failure)) {
          onAuthFailure(failure);
          return;
        }
        if (isNotFoundError(failure)) {
          setFeedbackLoading(false);
          setLocalRefresh((v) => v + 1);
          return;
        }
        setFeedbackLoading(false);
        setFeedbackError("Could not load feedback ledger.");
      },
    );

    return () => controller.abort();
  }, [access, detail, engagementId, feedbackRefresh, onAuthFailure]);

  async function loadOlderFeedback() {
    const signal = controllerRef.current?.signal;
    if (!signal || signal.aborted || !feedbackNextBefore || feedbackLoadingMore) return;
    setFeedbackLoadingMore(true);
    setFeedbackError("");
    try {
      const page = await listAuditEngagementFeedback(
        engagementId,
        feedbackNextBefore,
        AbortSignal.any([signal, AbortSignal.timeout(10_000)]),
      );
      if (signal.aborted) return;
      if (!sameAccess(page.access, access)) {
        onAuthFailure();
        return;
      }
      setFeedbackEntries((prev) => [
        ...prev,
        ...page.entries.filter((entry) => !prev.some((existing) => existing.id === entry.id)),
      ]);
      setFeedbackNextBefore(page.nextBefore ?? null);
    } catch (failure: unknown) {
      if (signal.aborted) return;
      if (isAuthError(failure)) {
        onAuthFailure(failure);
        return;
      }
      if (isNotFoundError(failure)) {
        setLocalRefresh((v) => v + 1);
        return;
      }
      setFeedbackError("Could not load older feedback entries.");
    } finally {
      if (!signal.aborted) setFeedbackLoadingMore(false);
    }
  }

  async function confirmRevoke() {
    const signal = controllerRef.current?.signal;
    if (!signal || signal.aborted || revokeBusy) return;
    setRevokeBusy(true);
    setRevokeError("");
    try {
      const updated = await revokeAuditEngagement(
        engagementId,
        { workspaceId: access.workspaceId, memberId: access.memberId },
        AbortSignal.any([signal, AbortSignal.timeout(10_000)]),
      );
      if (signal.aborted) return;
      setRevokeOpen(false);
      setDetail((prev) => (prev ? { ...prev, engagement: updated } : prev));
      onRevoked();
    } catch (failure: unknown) {
      if (signal.aborted) return;
      if (isAuthError(failure)) {
        setRevokeOpen(false);
        onAuthFailure(failure);
        return;
      }
      setRevokeOpen(false);
      setRevokeError("Could not revoke engagement access. Try again.");
    } finally {
      if (!signal.aborted) setRevokeBusy(false);
    }
  }

  async function handleExportHandoff() {
    const signal = controllerRef.current?.signal;
    if (!signal || signal.aborted || exportBusy) return;
    setExportBusy(true);
    setExportError("");
    try {
      const blob = await exportAuditHandoff(
        engagementId,
        { workspaceId: access.workspaceId, memberId: access.memberId },
        AbortSignal.any([signal, AbortSignal.timeout(15_000)]),
      );
      if (signal.aborted) return;
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement("a");
      anchor.href = url;
      anchor.download = "open-compliance-audit-handoff.json";
      anchor.click();
      window.setTimeout(() => URL.revokeObjectURL(url), 1_000);
    } catch (failure: unknown) {
      if (signal.aborted) return;
      if (isAuthError(failure)) {
        onAuthFailure(failure);
        return;
      }
      if (isNotFoundError(failure)) {
        setLocalRefresh((v) => v + 1);
        return;
      }
      if (failure instanceof EngagementApiError && failure.status === 422) {
        setExportError("This handoff exceeds the maximum export size.");
      } else {
        setExportError("Could not export audit handoff.");
      }
    } finally {
      if (!signal.aborted) setExportBusy(false);
    }
  }

  if (detailLoading && !detail) {
    return (
      <VStack gap={4} className="engagements-detail-sheet">
        <Spinner label="Loading engagement details" />
      </VStack>
    );
  }

  if (detailMissing) {
    return (
      <VStack gap={4} className="engagements-detail-sheet">
        <EmptyState
          title="Engagement unavailable"
          description="This engagement could not be found or is no longer active in your scope."
          headingLevel={2}
          actions={<Button label="Back to engagements" variant="secondary" onClick={onBackToList} />}
        />
      </VStack>
    );
  }

  if (detailError && !detail) {
    return (
      <VStack gap={4} className="engagements-detail-sheet">
        <Banner
          status="error"
          role="alert"
          title={detailError}
          endContent={<Button label="Retry" onClick={() => setLocalRefresh((v) => v + 1)} />}
        />
      </VStack>
    );
  }

  if (!detail) return null;

  const { engagement, selections } = detail;
  const revoked = Boolean(engagement.revokedAt);

  return (
    <VStack
      as="article"
      id="engagement-detail"
      aria-labelledby="selected-engagement"
      gap={5}
      className="engagements-detail-sheet"
    >
      <VStack as="header" gap={2}>
        <HStack gap={2} justify="between" vAlign="center" wrap="wrap">
          <Heading level={2} id="selected-engagement" tabIndex={-1} ref={headingRef}>
            {engagement.title}
          </Heading>
          <HStack gap={2} wrap="wrap">
            <Button
              label="Export handoff"
              variant="secondary"
              size="sm"
              className="engagements-touch-action"
              isLoading={exportBusy}
              onClick={() => void handleExportHandoff()}
            />
            {access.role === "operator" && !revoked && (
              <Button
                label="Revoke engagement"
                variant="destructive"
                size="sm"
                className="engagements-touch-action"
                onClick={() => setRevokeOpen(true)}
              />
            )}
          </HStack>
        </HStack>

        <HStack gap={2} wrap="wrap" vAlign="center">
          <EngagementStateBadge revoked={revoked} />
          <Code color="secondary" className="engagements-code">
            <bdi>{engagement.id}</bdi>
          </Code>
        </HStack>

        <Button
          label="Back to engagements"
          variant="ghost"
          icon={<Icon icon="chevronLeft" />}
          className="engagements-back-button"
          onClick={onBackToList}
        />
      </VStack>

      {detailStale && detailLoadedAt && (
        <Banner
          status="warning"
          role="status"
          title="Engagement details could not be refreshed"
          description={<>Showing data loaded at <CheckTimestamp value={detailLoadedAt} />.</>}
          endContent={<Button label="Retry" onClick={() => setLocalRefresh((v) => v + 1)} />}
        />
      )}

      {revokeError && <Banner status="error" role="alert" title={revokeError} />}
      {exportError && <Banner status="error" role="alert" title={exportError} />}

      {revoked && access.role === "operator" && (
        <Banner
          status="warning"
          title="Engagement revoked"
          description="Assigned reviewer access has been revoked. You retain read-only inspection of pinned evidence and feedback history."
        />
      )}

      <div className="evidence-metadata-panel">
        <MetadataList label={{ position: "top" }} orientation="horizontal">
          <MetadataListItem label="Period (UTC)">
            <Text hasTabularNumbers>
              <time dateTime={engagement.periodFrom}>{engagement.periodFrom}</time> (inclusive) to{" "}
              <time dateTime={engagement.periodUntil}>{engagement.periodUntil}</time> (exclusive)
            </Text>
          </MetadataListItem>
          <MetadataListItem label="Reviewer">
            <Code className="engagements-code"><bdi>{engagement.reviewerMemberId}</bdi></Code>
          </MetadataListItem>
          <MetadataListItem label="Created by">
            <Code className="engagements-code"><bdi>{engagement.createdByMemberId}</bdi></Code>
          </MetadataListItem>
          <MetadataListItem label="Created">
            <CheckTimestamp value={engagement.createdAt} />
          </MetadataListItem>
          {engagement.revokedAt && (
            <MetadataListItem label="Revoked">
              <CheckTimestamp value={engagement.revokedAt} />
            </MetadataListItem>
          )}
          {engagement.revokedByMemberId && (
            <MetadataListItem label="Revoked by">
              <Code className="engagements-code"><bdi>{engagement.revokedByMemberId}</bdi></Code>
            </MetadataListItem>
          )}
        </MetadataList>
      </div>

      <Divider />

      <VStack as="section" gap={3} aria-labelledby="selected-evidence-heading">
        <Heading level={3} id="selected-evidence-heading">
          Selected evidence ({selections.length})
        </Heading>
        <div className="engagements-selection-list">
          {selections.map((selection) => {
            const key = selectionKey(selection);
            const selected = activeSelection ? selectionMatches(activeSelection, selection) : false;
            const detailText = selection.kind === "check"
              ? selection.evidenceRevisionDigest
              : `${selection.findingId}/${selection.reportId}`;
            return (
              <Button
                key={key}
                aria-current={selected ? "true" : undefined}
                label={`${formatSelectionLabel(selection)} ${detailText}`}
                variant={selected ? "secondary" : "ghost"}
                width="100%"
                className="engagements-selection-button"
                onClick={() => onSelectItem(selection)}
              >
                <VStack gap={0.5}>
                  <Text type="label" weight="semibold">{formatSelectionLabel(selection)}</Text>{" "}
                  <Code color={selected ? "primary" : "secondary"} className="engagements-code">
                    <bdi>{detailText}</bdi>
                  </Code>
                </VStack>
              </Button>
            );
          })}
        </div>

        <PinnedEvidenceViewer
          selection={activeSelection}
          checkEvidence={checkEvidence}
          reportEvidence={reportEvidence}
          loading={evidenceLoading}
          error={evidenceError || undefined}
          onRetry={() => setEvidenceRetry((v) => v + 1)}
          onClearInvalid={() => onSelectItem(undefined)}
          isInvalidItem={isInvalidItem}
        />

        {access.role === "reviewer" && !revoked && activeSelection && !isInvalidItem && (
          <ReviewerSelectionFeedbackForms
            access={access}
            engagementId={engagement.id}
            selection={activeSelection}
            onCommitted={() => setFeedbackRefresh((v) => v + 1)}
            onEngagementMissing={() => setLocalRefresh((v) => v + 1)}
            onAuthFailure={onAuthFailure}
          />
        )}
      </VStack>

      <Divider />

      {requestedFollowUpId && (
        <FollowUpThreadPanel
          access={access}
          engagement={engagement}
          followUpId={requestedFollowUpId}
          refreshNonce={feedbackRefresh}
          onClose={onCloseFollowUp}
          onInspectSelection={(selection) => onSelectItem(selection)}
          onFeedbackCommitted={() => setFeedbackRefresh((v) => v + 1)}
          onEngagementMissing={() => setLocalRefresh((v) => v + 1)}
          onAuthFailure={onAuthFailure}
        />
      )}

      <VStack as="section" gap={3} aria-labelledby="feedback-ledger-heading">
        <Heading level={3} id="feedback-ledger-heading">Feedback ledger</Heading>
        {feedbackLoading && feedbackEntries.length === 0 && <Spinner label="Loading feedback ledger" />}
        {feedbackError && (
          <Banner
            status="error"
            role="alert"
            title={feedbackError}
            endContent={<Button label="Retry" onClick={() => setFeedbackRefresh((v) => v + 1)} />}
          />
        )}
        {!feedbackLoading && !feedbackError && feedbackEntries.length === 0 && (
          <Text as="p" color="secondary">No feedback events have been recorded for this engagement.</Text>
        )}
        {feedbackEntries.length > 0 && (
          <List density="balanced" hasDividers edge="flush">
            {feedbackEntries.map((entry) => {
              const targetThreadId = entry.kind === "follow_up" ? entry.id : entry.followUpId ?? undefined;
              return (
                <ListItem
                  key={entry.id}
                  label={
                    <HStack gap={2} wrap="wrap" vAlign="center">
                      <SemanticBadge spec={FEEDBACK_KINDS[entry.kind]} />
                      {entry.disposition && <SemanticBadge spec={DISPOSITIONS[entry.disposition]} />}
                      <Code color="secondary" className="engagements-code">
                        <bdi>{entry.authorMemberId}</bdi>
                      </Code>
                      <Badge variant="neutral" label={roleLabel(entry.authorRole)} />
                    </HStack>
                  }
                  description={
                    <VStack as="span" gap={1.5}>
                      {entry.message && <Text className="engagements-pre">{entry.message}</Text>}
                      <Text type="supporting" color="secondary">
                        Item: {formatSelectionLabel(entry.selection)} · <CheckTimestamp value={entry.recordedAt} />
                      </Text>
                      <HStack as="span" gap={2} wrap="wrap">
                        <Button
                          label={`Inspect ${formatSelectionLabel(entry.selection)}`}
                          variant="ghost"
                          size="sm"
                          onClick={() => onSelectItem(entry.selection)}
                        />
                        {targetThreadId && (
                          <Button
                            label={`Open thread ${targetThreadId}`}
                            variant="secondary"
                            size="sm"
                            onClick={() => onOpenFollowUp(targetThreadId)}
                          />
                        )}
                      </HStack>
                    </VStack>
                  }
                />
              );
            })}
          </List>
        )}
        {feedbackNextBefore && (
          <Button
            label="Load older feedback"
            variant="secondary"
            size="sm"
            className="engagements-touch-action"
            isLoading={feedbackLoadingMore}
            onClick={() => void loadOlderFeedback()}
          />
        )}
      </VStack>

      <AlertDialog
        isOpen={revokeOpen}
        onOpenChange={setRevokeOpen}
        title="Revoke engagement access?"
        description={`Assigned reviewer ${engagement.reviewerMemberId} will immediately lose access to this engagement and its pinned evidence. You will retain read-only access to the engagement and feedback history.`}
        actionLabel="Revoke engagement"
        actionVariant="destructive"
        isActionLoading={revokeBusy}
        onAction={() => void confirmRevoke()}
      />
    </VStack>
  );
}

export default function AuditEngagements({
  access,
  search,
  verifyingNavigation = false,
  onNavigateSearch,
  onAccessChange,
}: AuditEngagementsProps) {
  const { engagementId: requestedEngagementId, item: requestedItem, followUpId: requestedFollowUpId } = useMemo(
    () => parseEngagementParams(search),
    [search],
  );

  const [engagements, setEngagements] = useState<AuditEngagement[]>([]);
  const [nextAfter, setNextAfter] = useState<string | null>(null);
  const [loadedAt, setLoadedAt] = useState<string>();
  const [loading, setLoading] = useState(true);
  const [loadingMore, setLoadingMore] = useState(false);
  const [stale, setStale] = useState(false);
  const [unavailableForRole, setUnavailableForRole] = useState(false);
  const [errorMessage, setErrorMessage] = useState("");
  const [creating, setCreating] = useState(false);
  const [listAttempt, setListAttempt] = useState(0);
  const [detailRefreshNonce, setDetailRefreshNonce] = useState(0);

  const listControllerRef = useRef<AbortController | null>(null);
  const detailHeadingRef = useRef<HTMLHeadingElement>(null);
  const createHeadingRef = useRef<HTMLHeadingElement>(null);
  const newButtonRef = useRef<HTMLButtonElement>(null);
  const selectedRowButtonRef = useRef<HTMLButtonElement>(null);
  const [focusDetailOnLoad, setFocusDetailOnLoad] = useState(false);
  const focusedInitialDetail = useRef(false);

  const clearAllState = useCallback(() => {
    setEngagements([]);
    setNextAfter(null);
    setLoadedAt(undefined);
    setStale(false);
    setErrorMessage("");
    setCreating(false);
  }, []);

  const handleAuthFailure = useCallback(
    (error?: ApiError) => {
      clearAllState();
      onAccessChange(error);
    },
    [clearAllState, onAccessChange],
  );

  useEffect(() => {
    clearAllState();
    setLoading(true);
    setUnavailableForRole(access.role === "tester");
    focusedInitialDetail.current = false;
  }, [access.memberId, access.role, access.workspaceId, clearAllState]);

  useEffect(() => {
    if (access.role === "tester") {
      setLoading(false);
      setUnavailableForRole(true);
      return;
    }

    const controller = new AbortController();
    listControllerRef.current = controller;
    setLoading((prev) => (loadedAt ? prev : true));
    setErrorMessage("");
    setStale(false);
    setUnavailableForRole(false);

    void listAuditEngagements(
      undefined,
      AbortSignal.any([controller.signal, AbortSignal.timeout(10_000)]),
    ).then(
      (page) => {
        if (controller.signal.aborted) return;
        if (!sameAccess(page.access, access)) {
          handleAuthFailure();
          return;
        }
        setEngagements(page.engagements);
        setNextAfter(page.nextAfter ?? null);
        setLoadedAt(new Date().toISOString());
        setLoading(false);
      },
      (failure: unknown) => {
        if (controller.signal.aborted) return;
        if (isAuthError(failure)) {
          handleAuthFailure(failure);
          return;
        }
        if (isNotFoundError(failure)) {
          clearAllState();
          setLoading(false);
          setUnavailableForRole(true);
          return;
        }
        setLoading(false);
        if (engagements.length > 0) {
          setStale(true);
        } else {
          setErrorMessage("Could not load audit engagements.");
        }
      },
    );

    return () => controller.abort();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [access, clearAllState, handleAuthFailure, listAttempt]);

  const activeEngagementId = requestedEngagementId ?? engagements[0]?.id;

  useEffect(() => {
    if (
      !verifyingNavigation
      && requestedEngagementId
      && !focusedInitialDetail.current
      && !loading
      && !creating
    ) {
      focusedInitialDetail.current = true;
      setFocusDetailOnLoad(true);
    }
  }, [creating, loading, requestedEngagementId, verifyingNavigation]);

  const handleHeadingFocused = useCallback(() => setFocusDetailOnLoad(false), []);

  const knownReviewers = useMemo(() => {
    const unique = new Set<string>();
    for (const engagement of engagements) {
      if (engagement.reviewerMemberId !== access.memberId) {
        unique.add(engagement.reviewerMemberId);
      }
    }
    return [...unique];
  }, [access.memberId, engagements]);

  async function loadMoreEngagements() {
    const signal = listControllerRef.current?.signal;
    if (!signal || signal.aborted || !nextAfter || loadingMore) return;
    setLoadingMore(true);
    setErrorMessage("");
    try {
      const page = await listAuditEngagements(
        nextAfter,
        AbortSignal.any([signal, AbortSignal.timeout(10_000)]),
      );
      if (signal.aborted) return;
      if (!sameAccess(page.access, access)) {
        handleAuthFailure();
        return;
      }
      setEngagements((prev) => [
        ...prev,
        ...page.engagements.filter((item) => !prev.some((existing) => existing.id === item.id)),
      ]);
      setNextAfter(page.nextAfter ?? null);
      setLoadedAt(new Date().toISOString());
    } catch (failure: unknown) {
      if (signal.aborted) return;
      if (isAuthError(failure)) {
        handleAuthFailure(failure);
        return;
      }
      setErrorMessage("Could not load additional engagements.");
    } finally {
      if (!signal.aborted) setLoadingMore(false);
    }
  }

  if (verifyingNavigation) {
    return <EngagementsSkeleton label="Verifying workspace access" />;
  }

  if (unavailableForRole) {
    return (
      <EmptyState
        title="Audit engagements unavailable"
        description="Audit engagements are not available for your current workspace role."
        headingLevel={2}
      />
    );
  }

  if (loading && engagements.length === 0) {
    return <EngagementsSkeleton />;
  }

  if (errorMessage && engagements.length === 0) {
    return (
      <Banner
        status="error"
        role="alert"
        title={errorMessage}
        endContent={<Button label="Retry" onClick={() => setListAttempt((v) => v + 1)} />}
      />
    );
  }

  let detailPane: ReactNode;
  if (creating && access.role === "operator") {
    detailPane = (
      <CreateEngagementPanel
        access={access}
        knownReviewers={knownReviewers}
        headingRef={createHeadingRef}
        onCreated={(created) => {
          setCreating(false);
          setEngagements((prev) => [created, ...prev.filter((item) => item.id !== created.id)]);
          onNavigateSearch(buildEngagementsSearch({ engagementId: created.id }));
          setListAttempt((v) => v + 1);
          setDetailRefreshNonce((v) => v + 1);
        }}
        onCancel={() => {
          setCreating(false);
          window.requestAnimationFrame(() => newButtonRef.current?.focus());
        }}
        onAuthFailure={handleAuthFailure}
      />
    );
  } else if (activeEngagementId) {
    detailPane = (
      <EngagementDetailPanel
        key={`${access.workspaceId}:${access.memberId}:${access.role}:${activeEngagementId}`}
        access={access}
        engagementId={activeEngagementId}
        requestedItem={requestedItem}
        requestedFollowUpId={requestedFollowUpId}
        detailRefreshNonce={detailRefreshNonce}
        focusHeadingOnLoad={focusDetailOnLoad}
        onHeadingFocused={handleHeadingFocused}
        headingRef={detailHeadingRef}
        onSelectItem={(selection) => {
          onNavigateSearch(
            buildEngagementsSearch({
              engagementId: activeEngagementId,
              item: selection,
              followUpId: requestedFollowUpId,
            }),
            { replace: true },
          );
        }}
        onOpenFollowUp={(followUpId) => {
          onNavigateSearch(
            buildEngagementsSearch({
              engagementId: activeEngagementId,
              item: requestedItem === "invalid" ? undefined : requestedItem,
              followUpId,
            }),
          );
        }}
        onCloseFollowUp={() => {
          onNavigateSearch(
            buildEngagementsSearch({
              engagementId: activeEngagementId,
              item: requestedItem === "invalid" ? undefined : requestedItem,
            }),
            { replace: true },
          );
        }}
        onRevoked={() => {
          setListAttempt((v) => v + 1);
        }}
        onBackToList={() => {
          if (selectedRowButtonRef.current) {
            selectedRowButtonRef.current.focus();
          } else {
            onNavigateSearch(buildEngagementsSearch({}), { replace: true });
          }
        }}
        onEngagementMissing={() => {
          if (engagements.some((item) => item.id === activeEngagementId)) {
            setEngagements((prev) => prev.filter((item) => item.id !== activeEngagementId));
            setListAttempt((v) => v + 1);
          }
        }}
        onAuthFailure={handleAuthFailure}
      />
    );
  } else {
    detailPane = (
      <VStack gap={4} className="engagements-detail-sheet">
        <EmptyState
          title={access.role === "operator" ? "No audit engagements yet" : "No audit engagements assigned"}
          description={
            access.role === "operator"
              ? "Create a scoped engagement to share selected checks and external reports with a reviewer."
              : "Audit engagements assigned to you will appear here."
          }
          headingLevel={2}
          actions={
            access.role === "operator" ? (
              <Button
                label="Create engagement"
                variant="primary"
                onClick={() => setCreating(true)}
              />
            ) : undefined
          }
        />
      </VStack>
    );
  }

  return (
    <VStack gap={4} className="engagements-workspace">
      {stale && loadedAt && (
        <Banner
          status="warning"
          role="status"
          title="Engagements list could not be refreshed"
          description={<>Showing results loaded at <CheckTimestamp value={loadedAt} />.</>}
          endContent={<Button label="Retry" onClick={() => setListAttempt((v) => v + 1)} />}
        />
      )}

      {errorMessage && engagements.length > 0 && (
        <Banner
          status="error"
          role="alert"
          title={errorMessage}
          endContent={<Button label="Retry" onClick={() => setListAttempt((v) => v + 1)} />}
        />
      )}

      <div className="evidence-layout">
        <VStack as="section" gap={0} aria-labelledby="engagements-list-heading" className="engagements-panel">
          <div className="engagements-panel-header">
            <Heading level={2} id="engagements-list-heading">Engagements</Heading>
            {access.role === "operator" && (
              <Button
                ref={newButtonRef}
                label="New engagement"
                variant="primary"
                size="sm"
                className="engagements-touch-action"
                onClick={() => setCreating(true)}
              />
            )}
          </div>

          {engagements.length > 0 ? (
            <div className="engagements-table-scroll">
              <Table
                aria-labelledby="engagements-list-heading"
                data={engagements}
                idKey="id"
                density="compact"
                columns={[
                  {
                    key: "title",
                    header: "Engagement",
                    width: proportional(1, { minWidth: 140 }),
                    renderCell: (engagement) => {
                      const selected = !creating && engagement.id === activeEngagementId;
                      return (
                        <Button
                          ref={selected ? selectedRowButtonRef : undefined}
                          aria-current={selected ? "true" : undefined}
                          aria-controls="engagement-detail"
                          label={`${engagement.title} ${engagement.periodFrom} to ${engagement.periodUntil} ${engagement.reviewerMemberId}`}
                          variant={selected ? "secondary" : "ghost"}
                          width="100%"
                          className="engagements-trigger"
                          onClick={() => {
                            setCreating(false);
                            setFocusDetailOnLoad(true);
                            onNavigateSearch(buildEngagementsSearch({ engagementId: engagement.id }), {
                              replace: true,
                            });
                          }}
                        >
                          <VStack gap={0.5}>
                            <Text
                              type="label"
                              weight="semibold"
                              color={selected ? "accent" : "primary"}
                              display="block"
                            >
                              {engagement.title}
                            </Text>{" "}
                            <Text type="supporting" color={selected ? "primary" : "secondary"} display="block">
                              <time dateTime={engagement.periodFrom}>{engagement.periodFrom}</time> to{" "}
                              <time dateTime={engagement.periodUntil}>{engagement.periodUntil}</time>
                            </Text>{" "}
                            <Code color={selected ? "primary" : "secondary"} className="engagements-code">
                              <bdi>{engagement.reviewerMemberId}</bdi>
                            </Code>
                          </VStack>
                        </Button>
                      );
                    },
                  },
                  {
                    key: "status",
                    header: "Status",
                    width: pixel(112),
                    renderCell: (engagement) => (
                      <EngagementStateBadge revoked={Boolean(engagement.revokedAt)} />
                    ),
                  },
                ]}
              />
            </div>
          ) : (
            <div className="engagements-panel-footer">
              <Text as="p" color="secondary">
                {access.role === "operator"
                  ? "No audit engagements created yet."
                  : "No active engagements assigned."}
              </Text>
            </div>
          )}

          {nextAfter && (
            <div className="engagements-panel-footer">
              <Button
                label="Load more engagements"
                variant="secondary"
                size="sm"
                width="100%"
                className="engagements-touch-action"
                isLoading={loadingMore}
                onClick={() => void loadMoreEngagements()}
              />
            </div>
          )}
        </VStack>

        {detailPane}
      </div>
    </VStack>
  );
}
