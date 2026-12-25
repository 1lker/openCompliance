import { GovernancePicker, type ChosenRevision } from "./GovernancePicker";
import { translate, inlineCount } from "../i18n/auditEngagements";
import { testTitle } from "../i18n/testTitles";
import { useTranslation } from "react-i18next";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Heading } from "@astryxdesign/core/Heading";
import { SegmentedControl, SegmentedControlItem } from "@astryxdesign/core/SegmentedControl";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import type { CheckStatus, WorkspaceAccess } from "../api";
import { checkSubjectText } from "../evidence/CheckSourceFacts";
import { ThroughApiToken } from "../evidence-documents/ThroughApiToken";
import { SEVERITY_LABELS } from "../internal-audits/constants";
import { AuditStatusText, NonconformityStatusText, ReviewStatusText } from "../internal-audits/StatusBadges";
import { sessionScopeKey } from "../shared/access";
import type { ApiError } from "../shared/apiError";
import { DateText } from "../ui/DateText";
import { Actions, ContentStack, InlineRow, TightStack } from "../ui/layout";
import { FormDrawerFooterContent } from "../ui/overlay/FormDrawer";
import {
  RecordPicker, SelectionTray, type PickerFilter, type PickerRecord, type TrayItem,
} from "../ui/pickers/RecordPicker";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { LifecycleText } from "../ui/status/LifecycleText";
import { ImportFreshnessText, ScannerCoverageText, ScannerVerdictText } from "../ui/status/ScannerReportText";
import { truncateMiddle } from "../ui/truncate";
import {
  candidateRowKey,
  type EvidenceCandidate,
  type EvidenceCandidateDetail,
  type EvidenceCandidateFilterKind,
  type ProwlerEffectiveVerdict,
} from "./candidatesTransport";
import { PeriodAnswerText, PeriodCheckFailure, RefusedMarker } from "./EngagementStates";
import {
  formatSelectionLabel,
  isValidSha256,
  periodKey,
  pinnedSelectionLabel,
  prowlerRecordKey,
  selectionKey,
  selectionRecord,
  type SelectionTitles,
} from "./helpers";
import {
  MAX_ENGAGEMENT_SELECTIONS,
  type AuditSelection,
  type HeldDocumentVersion,
  type PeriodRecord,
  type RecordPeriod,
} from "./types";
import { lacksViewCapability } from "../workspace-session/capabilities";
import { useEngagementEvidenceCandidates, type CheckResolutionTarget } from "./useEngagementEvidenceCandidates";
import { usePeriodPreview } from "./usePeriodPreview";

export type ChosenManualEvidence = {
  controlId: string;
  controlTitle: string;
  controlRevision: number;
  manualEvidenceId: string;
  title: string;
};

export type ChosenDocumentVersion = {
  controlId: string;
  controlTitle: string;
  pinId: string;
  documentId: string;
  version: number;
  title: string;
  fileName: string;
  uploadedThrough?: string;
};

export type ChosenEvidenceRequestUpload = {
  controlId: string;
  controlTitle: string;
  evidenceRequestId: string;
  attempt: number;
  documentId: string;
  version: number;
  title: string;
  fileName: string;
  uploadedThrough?: string;
};

export type ChosenControl = {
  id: string;
  title: string;
  revision: number;
};

export type ChosenProwlerEvidence = {
  controlId: string;
  controlTitle: string;
  controlRevision: number;
  prowlerEvidenceId: string;
  title: string;
  reportedVerdict: "pass" | "fail";
  reportedCoverage: "complete" | "partial" | "unknown";
  freshnessAtImport: "recent" | "stale";
};

export type ChosenNamedRecord = {
  id: string;
  title: string;
};

export type ChosenStatement = {
  id: string;
  title: string;
  entryCount: number;
};

export type EvidenceSelectionBundle = {
  selections: AuditSelection[];
  manualEvidence: ChosenManualEvidence[];
  prowlerEvidence: ChosenProwlerEvidence[];
  documents: ChosenDocumentVersion[];
  requestUploads: ChosenEvidenceRequestUpload[];
  controls: ChosenControl[];
  policies: ChosenNamedRecord[];
  risks: ChosenNamedRecord[];
  registers: ChosenRevision[];
  internalAudits: ChosenNamedRecord[];
  managementReviews: ChosenNamedRecord[];
  nonconformities: ChosenNamedRecord[];
  statement?: ChosenStatement;
};

export function emptyEvidenceSelectionBundle(): EvidenceSelectionBundle {
  return {
    selections: [],
    manualEvidence: [],
    prowlerEvidence: [],
    documents: [],
    requestUploads: [],
    controls: [],
    policies: [],
    risks: [],
    registers: [],
    internalAudits: [],
    managementReviews: [],
    nonconformities: [],
  };
}

export type HeldEvidence = {
  policyIds?: readonly string[];
  controlIds?: readonly string[];
  riskIds?: readonly string[];
  documents?: readonly HeldDocumentVersion[];
  registerIds?: readonly string[];
  internalAuditIds?: readonly string[];
  managementReviewIds?: readonly string[];
  nonconformityIds?: readonly string[];
  checkIds?: readonly string[];
  reportKeys?: readonly string[];
  manualEvidenceKeys?: readonly string[];
  prowlerEvidenceKeys?: readonly string[];
  applicabilityStatementId?: string | null;
};

const EVIDENCE_TYPE_OPTIONS: readonly { value: EvidenceCandidateFilterKind; label: string }[] = [
  { value: "check", get label() { return translate("check"); } },
  { value: "report", get label() { return translate("externalReport"); } },
  { value: "manual_evidence", get label() { return translate("manualEvidence"); } },
  { value: "document_version", get label() { return translate("documentVersion"); } },
  { value: "evidence_request_upload", get label() { return translate("evidenceUpload"); } },
  { value: "control", get label() { return translate("control"); } },
  { value: "prowler", get label() { return translate("prowlerResult"); } },
  { value: "policy", get label() { return translate("policy"); } },
  { value: "applicability_statement", get label() { return translate("applicabilityStatement"); } },
  { value: "risk", get label() { return translate("risk"); } },
  { value: "internal_audit", get label() { return translate("internalAudit"); } },
  { value: "management_review", get label() { return translate("managementReview"); } },
  { value: "nonconformity", get label() { return translate("correctiveAction"); } },
];

const RESULT_FILTER: readonly { value: CheckStatus; label: string }[] = [
  { value: "failed", get label() { return translate("failed"); } },
  { value: "insufficient_evidence", get label() { return translate("insufficientEvidence"); } },
  { value: "passed", get label() { return translate("passed"); } },
  { value: "not_applicable", get label() { return translate("notApplicable"); } },
];

function isResult(value: string): value is CheckStatus {
  return RESULT_FILTER.some((option) => option.value === value);
}

function FindingVerdictMark({ verdict }: { verdict: ProwlerEffectiveVerdict }) {
  switch (verdict) {
    case "passed":
      return <CheckResultBadge result="passed" />;
    case "failed":
      return <CheckResultBadge result="failed" />;
    case "insufficient_evidence":
      return <CheckResultBadge result="insufficient_evidence" />;
    case "excepted":
      return <LifecycleText kind="prowler_verdict" state="excepted" />;
  }
}

function candidatePeriodRecord(detail: EvidenceCandidateDetail): PeriodRecord | undefined {
  switch (detail.kind) {
    case "check":
    case "prowler_finding":
      return { kind: "check", checkId: detail.checkId };
    case "report":
      return { kind: "report", findingId: detail.findingId, reportId: detail.reportId };
    case "manual_evidence":
      return { kind: "manual_evidence", controlId: detail.controlId, manualEvidenceId: detail.manualEvidenceId };
    case "prowler_evidence":
      return {
        kind: "prowler",
        controlId: detail.controlId,
        controlRevision: detail.controlRevision,
        prowlerEvidenceId: detail.prowlerEvidenceId,
      };
    case "document_version":
      return { kind: "document_version", controlId: detail.controlId, pinId: detail.pinId };
    case "evidence_request_upload":
      return {
        kind: "evidence_request_upload",
        controlId: detail.controlId,
        evidenceRequestId: detail.evidenceRequestId,
        attempt: detail.attempt,
      };
    case "policy":
      return { kind: "policy", policyId: detail.policyId };
    case "control":
    case "risk":
    case "internal_audit":
    case "management_review":
    case "nonconformity":
    case "applicability_statement":
      return undefined;
  }
}

function candidateFallbackDate(detail: EvidenceCandidateDetail): string {
  switch (detail.kind) {
    case "check":
      return detail.checkedAt;
    case "prowler_finding":
    case "prowler_evidence":
      return detail.observedAt;
    case "report":
      return detail.assessedOn;
    case "manual_evidence":
    case "document_version":
    case "evidence_request_upload":
      return detail.evidenceOn;
    case "control":
      return detail.revisedAt;
    case "policy":
      return detail.effectiveFrom ?? detail.lastPublishedAt;
    case "risk":
      return detail.revisedAt;
    case "internal_audit":
      return detail.auditDate ?? detail.plannedDate;
    case "management_review":
      return detail.reviewDate;
    case "nonconformity":
      return detail.dueOn;
    case "applicability_statement":
      return detail.createdAt;
  }
}

function candidateKindLabel(detail: EvidenceCandidateDetail): string {
  switch (detail.kind) {
    case "check":
      return translate("check");
    case "report":
      return translate("externalReport");
    case "manual_evidence":
      return translate("manualEvidence");
    case "document_version":
      return translate("documentVersion");
    case "evidence_request_upload":
      return translate("evidenceUpload");
    case "control":
      return translate("control");
    case "prowler_finding":
    case "prowler_evidence":
      return translate("prowlerResult");
    case "policy":
      return translate("policy");
    case "risk":
      return translate("risk");
    case "internal_audit":
      return translate("internalAudit");
    case "management_review":
      return translate("managementReview");
    case "nonconformity":
      return translate("correctiveAction");
    case "applicability_statement":
      return translate("applicabilityStatement");
  }
}

/** `policyRevisions` are the revisions the engagement takes: those in force in its period. */
function candidateReference(detail: EvidenceCandidateDetail, policyRevisions?: readonly number[] | null): string | undefined {
  switch (detail.kind) {
    case "check":
      return checkSubjectText(detail) || undefined;
    case "report":
      return [translate("revisionRevisionNumber", { revisionNumber: inlineCount(detail.revisionNumber) }), detail.fileName ?? detail.documentReference].filter(Boolean).join(" · ");
    case "manual_evidence":
      return [detail.controlTitle, detail.documentReference].filter(Boolean).join(" · ");
    case "document_version":
      return translate("controltitleVersionVersionFileName", { controlTitle: detail.controlTitle, version: inlineCount(detail.version), fileName: detail.fileName });
    case "evidence_request_upload":
      return translate("controltitleVersionVersionFileName", { controlTitle: detail.controlTitle, version: inlineCount(detail.version), fileName: detail.fileName });
    case "control":
      return translate("revisionRevision", { revision: inlineCount(detail.revision) });
    case "prowler_finding":
      return [
        detail.prowlerCheckId,
        detail.region,
        translate("scanScanId", { scanId: detail.scanId }),
        detail.scannerSuppressed ? translate("mutedInScannerRawStatusCode", { rawStatusCode: detail.rawStatusCode }) : undefined,
      ].filter(Boolean).join(" · ");
    case "prowler_evidence":
      return `${detail.controlTitle} · ${detail.prowlerCheckId}`;
    case "policy":
      return (policyRevisions?.length ? policyRevisions : [detail.latestPublishedRevision])
        .map((revision) => translate("versionLatestPublishedRevision", { latestPublishedRevision: revision }))
        .join(" · ");
    case "risk":
    case "internal_audit":
    case "management_review":
      return translate("revisionRevision", { revision: inlineCount(detail.revision) });
    case "nonconformity":
      return translate("revisionRevisionValue", { revision: inlineCount(detail.revision), value: SEVERITY_LABELS[detail.severity] });
    case "applicability_statement":
      return translate("counts.control", { count: detail.entryCount, value: inlineCount(detail.entryCount) });
  }
}

function candidateResult(detail: EvidenceCandidateDetail): ReactNode {
  switch (detail.kind) {
    case "check":
      return <CheckResultBadge result={detail.status} />;
    case "prowler_finding":
      return (
        <InlineRow>
          <FindingVerdictMark verdict={detail.effectiveVerdict} />
          {detail.superseded && <LifecycleText kind="record" state="superseded" />}
        </InlineRow>
      );
    case "prowler_evidence":
      return (
        <TightStack>
          <ScannerVerdictText verdict={detail.reportedVerdict} />
          <ScannerCoverageText coverage={detail.reportedCoverage} />
          <ImportFreshnessText freshness={detail.freshnessAtImport} />
        </TightStack>
      );
    case "report":
      return <LifecycleText kind="finding" state={detail.outcome} />;
    case "manual_evidence":
      return <Text color="secondary">{translate("revision")} {detail.controlRevision}</Text>;
    case "document_version":
      return (
        <TightStack>
          <Text color="secondary">{detail.newerVersionExists ? translate("newerVersionExists") : translate("pinned")}</Text>
          {detail.uploadedThrough && (
            <Text type="supporting" color="secondary">{translate("uploaded")}<ThroughApiToken name={detail.uploadedThrough} />
            </Text>
          )}
        </TightStack>
      );
    case "evidence_request_upload":
      return (
        <TightStack>
          <Text color="secondary">
            {detail.reviewDecision === "follow_up_requested" ? translate("acceptedWithFollowUp") : translate("accepted")}
          </Text>
          {detail.uploadedThrough && (
            <Text type="supporting" color="secondary">{translate("uploaded")}<ThroughApiToken name={detail.uploadedThrough} />
            </Text>
          )}
        </TightStack>
      );
    case "control":
      return (
        <Text color="secondary">
          {detail.applicability === "excluded" ? translate("excluded") : translate("applicable")}
        </Text>
      );
    case "policy":
      return <Text color="secondary">{detail.retiredAt ? translate("retired") : translate("published")}</Text>;
    case "risk": {
      const rating = detail.likelihood && detail.impact
        ? `${translate("riskLevels." + detail.likelihood)} × ${translate("riskLevels." + detail.impact)}`
        : detail.likelihood
          ? translate("likelihoodValue", { value: translate("riskLevels." + detail.likelihood) })
          : detail.impact
            ? translate("impactValue", { value: translate("riskLevels." + detail.impact) })
            : undefined;
      const summary = [
        rating,
        detail.treatmentStrategy ? translate("treatmentStrategies." + detail.treatmentStrategy) : undefined,
      ].filter(Boolean).join(" · ");
      return <Text color="secondary">{summary || translate("unrated")}</Text>;
    }
    case "internal_audit":
      return <AuditStatusText status={detail.status} />;
    case "management_review":
      return <ReviewStatusText status={detail.status} />;
    case "nonconformity":
      return <NonconformityStatusText status={detail.status} />;
    case "applicability_statement":
      return <Text color="secondary">{translate("complete")}</Text>;
  }
}

/** The server's answer for a chosen record when it needs attention before submitting; nothing when it is in the period. */
function trayWarning(answer: RecordPeriod | undefined, refused: RecordPeriod | undefined, failed: boolean): ReactNode {
  if (refused) {
    return (
      <InlineRow>
        <PeriodAnswerText answer={refused} failed={failed} />
        <RefusedMarker />
      </InlineRow>
    );
  }
  if (answer?.status === "in_period") return undefined;
  return <PeriodAnswerText answer={answer} failed={failed} />;
}

function documentVersionKey(documentId: string, version: number): string {
  return `${documentId}:${version}`;
}

function documentPinKey(controlId: string, pinId: string): string {
  return `${controlId}:${pinId}`;
}

function requestUploadKey(controlId: string, evidenceRequestId: string, attempt: number): string {
  return `${controlId}:${evidenceRequestId}:${attempt}`;
}

export function manualKey(controlId: string, manualEvidenceId: string): string {
  return `${controlId}:${manualEvidenceId}`;
}

const EMPTY_REFUSALS: ReadonlyMap<string, RecordPeriod> = new Map();

/**
 * Unified engagement evidence picker shared by `CreateEngagementForm` (`mode="create"`) and
 * `AddEvidenceDrawer` (`mode="add"`). Searches and filters every allowed evidence kind on the
 * server through `RecordPicker` and renders the single drawer-footer `SelectionTray`.
 */
export function EngagementEvidencePicker({
  access,
  mode,
  periodFrom,
  periodUntil,
  bundle,
  canonicalSelections = bundle.selections,
  selectionLabels = new Map(),
  committedCount,
  heldCount = 0,
  held,
  refusals = EMPTY_REFUSALS,
  extraTrayItems = [],
  replacementCount = 0,
  trayExtraNote,
  policyVersionsSlot,
  submitting,
  onChangeBundle,
  onAddSelection,
  onRemoveSelection,
  onPendingCountChange,
  onAuthFailure,
}: {
  access: WorkspaceAccess;
  mode: "create" | "add";
  periodFrom: string;
  periodUntil: string;
  bundle: EvidenceSelectionBundle;
  canonicalSelections?: readonly AuditSelection[];
  selectionLabels?: SelectionTitles;
  /** Committed count against `MAX_ENGAGEMENT_SELECTIONS` (includes held items in `"add"` mode and scope entries in `"create"` mode). */
  committedCount: number;
  /** Records the engagement already holds in `"add"` mode; subtracted from the picker's tray count and remaining capacity. */
  heldCount?: number;
  held?: HeldEvidence;
  refusals?: ReadonlyMap<string, RecordPeriod>;
  extraTrayItems?: readonly TrayItem[];
  /** Count of 0-slot replacement items included in `extraTrayItems` (e.g. replacing an already-held ISO 27001 SoA). */
  replacementCount?: number;
  /** Optional extra note appended to the selection tray status line. */
  trayExtraNote?: string;
  /** Optional embedded frozen policy version and acknowledgement roster controls inside the single Evidence section. */
  policyVersionsSlot?: ReactNode;
  submitting: boolean;
  onChangeBundle: (updater: (prev: EvidenceSelectionBundle) => EvidenceSelectionBundle) => void;
  onAddSelection?: (selection: AuditSelection, label?: string) => void;
  onRemoveSelection?: (selection: AuditSelection) => void;
  onPendingCountChange?: (count: number) => void;
  onAuthFailure: (error?: ApiError) => void;
}) {
  const { t: auditT } = useTranslation("audit-engagements");
  const [search, setSearch] = useState("");
  const [selectedKinds, setSelectedKinds] = useState<EvidenceCandidateFilterKind[]>([]);
  const [selectedResults, setSelectedResults] = useState<CheckStatus[]>([]);
  const [showExactId, setShowExactId] = useState(false);
  const [manualKind, setManualKind] = useState<"check" | "report">("check");
  const [manualCheckId, setManualCheckId] = useState("");
  const [manualDigest, setManualDigest] = useState("");
  const [manualFindingId, setManualFindingId] = useState("");
  const [manualReportId, setManualReportId] = useState("");
  const [manualError, setManualError] = useState("");

  const typeOptions = useMemo(
    () => (access.workspaceId === "demo"
      ? EVIDENCE_TYPE_OPTIONS.filter((option) => option.value !== "prowler")
      : EVIDENCE_TYPE_OPTIONS),
    [access.workspaceId],
  );

  const allowedKindSet = useMemo(
    () => new Set<EvidenceCandidateFilterKind>(typeOptions.map((option) => option.value)),
    [typeOptions],
  );
  const allowedKinds = useMemo(() => typeOptions.map((option) => option.value), [typeOptions]);
  const effectiveKinds = useMemo(
    () => (selectedKinds.length > 0 ? selectedKinds : allowedKinds),
    [allowedKinds, selectedKinds],
  );
  const supportsResultFilter =
    selectedKinds.length === 0 || selectedKinds.includes("check") || selectedKinds.includes("prowler");
  const effectiveResults = useMemo(
    () => (supportsResultFilter ? selectedResults : []),
    [selectedResults, supportsResultFilter],
  );

  const selectedCheckIds = useMemo(
    () => new Set(canonicalSelections.flatMap((entry) => (entry.kind === "check" ? [entry.checkId] : []))),
    [canonicalSelections],
  );
  const selectedCheckSelectionKeys = useMemo(
    () => new Set(canonicalSelections.flatMap((entry) => (entry.kind === "check" ? [selectionKey(entry)] : []))),
    [canonicalSelections],
  );
  const selectedReportKeys = useMemo(
    () => new Set(canonicalSelections.flatMap((entry) => (entry.kind === "report" ? [`${entry.findingId}:${entry.reportId}`] : []))),
    [canonicalSelections],
  );
  const selectedManualKeys = useMemo(
    () => new Set(bundle.manualEvidence.map((item) => manualKey(item.controlId, item.manualEvidenceId))),
    [bundle.manualEvidence],
  );
  const selectedProwlerKeys = useMemo(
    () => new Set(bundle.prowlerEvidence.map((item) => prowlerRecordKey(item.controlId, item.prowlerEvidenceId))),
    [bundle.prowlerEvidence],
  );
  const selectedDocumentPinKeys = useMemo(
    () => new Set(bundle.documents.map((doc) => documentPinKey(doc.controlId, doc.pinId))),
    [bundle.documents],
  );
  const selectedRequestUploadKeys = useMemo(
    () => new Set(bundle.requestUploads.map((upload) =>
      requestUploadKey(upload.controlId, upload.evidenceRequestId, upload.attempt))),
    [bundle.requestUploads],
  );
  const selectedDocumentVersionKeys = useMemo(
    () => new Set([
      ...bundle.documents.map((doc) => documentVersionKey(doc.documentId, doc.version)),
      ...bundle.requestUploads.map((upload) => documentVersionKey(upload.documentId, upload.version)),
    ]),
    [bundle.documents, bundle.requestUploads],
  );
  const selectedControlIds = useMemo(() => new Set(bundle.controls.map(({ id }) => id)), [bundle.controls]);
  const selectedPolicyIds = useMemo(() => new Set(bundle.policies.map(({ id }) => id)), [bundle.policies]);
  const selectedRiskIds = useMemo(() => new Set(bundle.risks.map(({ id }) => id)), [bundle.risks]);
  const selectedInternalAuditIds = useMemo(() => new Set(bundle.internalAudits.map(({ id }) => id)), [bundle.internalAudits]);
  const selectedManagementReviewIds = useMemo(() => new Set(bundle.managementReviews.map(({ id }) => id)), [bundle.managementReviews]);
  const selectedNonconformityIds = useMemo(() => new Set(bundle.nonconformities.map(({ id }) => id)), [bundle.nonconformities]);

  const heldPolicySet = useMemo(() => new Set(held?.policyIds ?? []), [held?.policyIds]);
  const heldControlSet = useMemo(() => new Set(held?.controlIds ?? []), [held?.controlIds]);
  const heldRiskSet = useMemo(() => new Set(held?.riskIds ?? []), [held?.riskIds]);
  const heldDocumentSet = useMemo(
    () => new Set((held?.documents ?? []).map((doc) => documentVersionKey(doc.documentId, doc.version))),
    [held?.documents],
  );
  const heldInternalAuditSet = useMemo(() => new Set(held?.internalAuditIds ?? []), [held?.internalAuditIds]);
  const heldManagementReviewSet = useMemo(() => new Set(held?.managementReviewIds ?? []), [held?.managementReviewIds]);
  const heldNonconformitySet = useMemo(() => new Set(held?.nonconformityIds ?? []), [held?.nonconformityIds]);
  const heldCheckIdSet = useMemo(() => new Set(held?.checkIds ?? []), [held?.checkIds]);
  const heldReportKeySet = useMemo(() => new Set(held?.reportKeys ?? []), [held?.reportKeys]);
  const heldManualKeySet = useMemo(() => new Set(held?.manualEvidenceKeys ?? []), [held?.manualEvidenceKeys]);
  const heldProwlerKeySet = useMemo(() => new Set(held?.prowlerEvidenceKeys ?? []), [held?.prowlerEvidenceKeys]);
  const heldStatementId = held?.applicabilityStatementId ?? null;

  // A picker that mounts with checks already chosen (the create form's evidence step after Back and Continue) keeps
  // each chosen row on the revision it was chosen at.
  const [tablePinnedCheckDigests, setTablePinnedCheckDigests] = useState<Record<string, string>>(() => Object.fromEntries(
    canonicalSelections.flatMap((entry) => (entry.kind === "check" ? [[entry.checkId, entry.evidenceRevisionDigest]] : [])),
  ));
  const scopeSession = sessionScopeKey(access).join("|");
  const pinnedScopeSession = useRef(scopeSession);
  useEffect(() => {
    if (pinnedScopeSession.current === scopeSession) return;
    pinnedScopeSession.current = scopeSession;
    setTablePinnedCheckDigests({});
  }, [scopeSession]);
  useEffect(() => {
    setTablePinnedCheckDigests((prev) => {
      let changed = false;
      const next: Record<string, string> = {};
      for (const [checkId, digest] of Object.entries(prev)) {
        if (selectedCheckSelectionKeys.has(selectionKey({ kind: "check", checkId, evidenceRevisionDigest: digest }))) {
          next[checkId] = digest;
        } else {
          changed = true;
        }
      }
      return changed ? next : prev;
    });
  }, [selectedCheckSelectionKeys]);

  const canonicalSelectionsRef = useRef(canonicalSelections);
  canonicalSelectionsRef.current = canonicalSelections;
  const onRemoveSelectionRef = useRef(onRemoveSelection);
  onRemoveSelectionRef.current = onRemoveSelection;
  const onAddSelectionRef = useRef(onAddSelection);
  onAddSelectionRef.current = onAddSelection;

  const handleResolvedCheck = useCallback((selection: Extract<AuditSelection, { kind: "check" }>, title: string) => {
    setTablePinnedCheckDigests((prev) => (
      prev[selection.checkId] === selection.evidenceRevisionDigest
        ? prev
        : { ...prev, [selection.checkId]: selection.evidenceRevisionDigest }
    ));
    onAddSelectionRef.current?.(selection, title);
  }, []);

  const handleRemoveCheck = useCallback((checkId: string) => {
    setTablePinnedCheckDigests((prev) => {
      if (!(checkId in prev)) return prev;
      const next = { ...prev };
      delete next[checkId];
      return next;
    });
    for (const entry of canonicalSelectionsRef.current) {
      if (entry.kind === "check" && entry.checkId === checkId) {
        onRemoveSelectionRef.current?.(entry);
      }
    }
  }, []);

  // Choosing a check reads its current revision, which managing the program alone does not allow.
  const opensChecks = !lacksViewCapability(access, "evidence");
  const candidates = useEngagementEvidenceCandidates({
    access,
    search,
    kinds: effectiveKinds,
    results: effectiveResults,
    selectedCheckIds,
    committedCount,
    maxSelections: MAX_ENGAGEMENT_SELECTIONS,
    onResolvedCheck: handleResolvedCheck,
    onRemoveCheck: handleRemoveCheck,
    onAuthFailure,
  });

  const onPendingCountChangeRef = useRef(onPendingCountChange);
  onPendingCountChangeRef.current = onPendingCountChange;
  useEffect(() => {
    onPendingCountChangeRef.current?.(candidates.pendingCount);
  }, [candidates.pendingCount]);

  const totalCount = committedCount + candidates.pendingCount;
  const atLimit = totalCount >= MAX_ENGAGEMENT_SELECTIONS;
  const pickerLimit = Math.max(MAX_ENGAGEMENT_SELECTIONS - heldCount, 0);
  const pickerCount = Math.max(totalCount - heldCount, 0);
  const traySelectedCount = Math.max(committedCount - heldCount, 0) + replacementCount;
  const trayLimit = pickerLimit + replacementCount;
  const trayNoteParts: string[] = [];
  if (heldCount > 0) trayNoteParts.push(auditT("heldcountAlreadyInThisEngagement", { heldCount: inlineCount(heldCount) }));
  if (trayExtraNote) trayNoteParts.push(trayExtraNote);
  if (candidates.pendingCount > 0) {
    trayNoteParts.push(
      translate("counts.checkLoading", { count: candidates.pendingCount, value: inlineCount(candidates.pendingCount) }),
    );
  }
  const trayNote = trayNoteParts.length > 0 ? trayNoteParts.join(" · ") : undefined;

  const periodRecords = useMemo<PeriodRecord[]>(() => {
    const unique = new Map<string, PeriodRecord>();
    const add = (record: PeriodRecord | undefined) => {
      if (!record) return;
      unique.set(periodKey(record), record);
    };
    for (const item of candidates.items) add(candidatePeriodRecord(item.detail));
    for (const selection of canonicalSelections) add(selectionRecord(selection));
    for (const item of bundle.manualEvidence) {
      add({ kind: "manual_evidence", controlId: item.controlId, manualEvidenceId: item.manualEvidenceId });
    }
    for (const item of bundle.prowlerEvidence) {
      add({
        kind: "prowler",
        controlId: item.controlId,
        controlRevision: item.controlRevision,
        prowlerEvidenceId: item.prowlerEvidenceId,
      });
    }
    for (const doc of bundle.documents) {
      add({ kind: "document_version", controlId: doc.controlId, pinId: doc.pinId });
    }
    for (const upload of bundle.requestUploads) {
      add({
        kind: "evidence_request_upload",
        controlId: upload.controlId,
        evidenceRequestId: upload.evidenceRequestId,
        attempt: upload.attempt,
      });
    }
    for (const policy of bundle.policies) {
      add({ kind: "policy", policyId: policy.id });
    }
    return [...unique.values()];
  }, [
    bundle.documents,
    bundle.manualEvidence,
    bundle.policies,
    bundle.prowlerEvidence,
    bundle.requestUploads,
    candidates.items,
    canonicalSelections,
  ]);

  const preview = usePeriodPreview({ periodFrom, periodUntil, records: periodRecords, onAuthFailure });
  const answerFor = (record: PeriodRecord) => (preview.periodValid ? preview.answerFor(record) : undefined);
  const refusalFor = (record: PeriodRecord) => refusals.get(periodKey(record));
  const trayPeriodWarning = (record: PeriodRecord) => (
    preview.periodValid ? trayWarning(answerFor(record), refusalFor(record), preview.failed) : undefined
  );

  const isSelected = useCallback((detail: EvidenceCandidateDetail): boolean => {
    switch (detail.kind) {
      case "check":
      case "prowler_finding":
        return selectedCheckIds.has(detail.checkId);
      case "report":
        return selectedReportKeys.has(`${detail.findingId}:${detail.reportId}`);
      case "manual_evidence":
        return selectedManualKeys.has(manualKey(detail.controlId, detail.manualEvidenceId));
      case "prowler_evidence":
        return selectedProwlerKeys.has(prowlerRecordKey(detail.controlId, detail.prowlerEvidenceId));
      case "document_version":
        return selectedDocumentPinKeys.has(documentPinKey(detail.controlId, detail.pinId));
      case "evidence_request_upload":
        return selectedRequestUploadKeys.has(
          requestUploadKey(detail.controlId, detail.evidenceRequestId, detail.attempt),
        );
      case "control":
        return selectedControlIds.has(detail.controlId);
      case "policy":
        return selectedPolicyIds.has(detail.policyId);
      case "risk":
        return selectedRiskIds.has(detail.riskId);
      case "internal_audit":
        return selectedInternalAuditIds.has(detail.auditId);
      case "management_review":
        return selectedManagementReviewIds.has(detail.reviewId);
      case "nonconformity":
        return selectedNonconformityIds.has(detail.nonconformityId);
      case "applicability_statement":
        return bundle.statement?.id === detail.statementId;
    }
  }, [
    bundle.statement?.id,
    selectedCheckIds,
    selectedControlIds,
    selectedDocumentPinKeys,
    selectedInternalAuditIds,
    selectedManagementReviewIds,
    selectedManualKeys,
    selectedNonconformityIds,
    selectedPolicyIds,
    selectedProwlerKeys,
    selectedReportKeys,
    selectedRequestUploadKeys,
    selectedRiskIds,
  ]);

  const byRowKey = useMemo(
    () => new Map(candidates.items.map((item) => [candidateRowKey(item), item])),
    [candidates.items],
  );

  const selectedRowKeys = useMemo(() => {
    const keys = new Set<string>();
    for (const item of candidates.items) {
      if (isSelected(item.detail)) keys.add(candidateRowKey(item));
    }
    return keys;
  }, [candidates.items, isSelected]);

  /**
   * One document version linked to several evidence items of a control comes back once for each link. Links with the
   * same evidence date read the same and only one of them can be added, so the list shows one: the added one, or else
   * the first. Links with different dates can fall in and outside the period, so each keeps its row.
   */
  const shownItems = useMemo(() => {
    const rowOf = new Map<string, string>();
    for (const item of candidates.items) {
      if (item.detail.kind !== "document_version") continue;
      const version = `${item.detail.controlId}:${documentVersionKey(item.detail.documentId, item.detail.version)}:${item.detail.evidenceOn}`;
      const rowKey = candidateRowKey(item);
      if (!rowOf.has(version) || selectedRowKeys.has(rowKey)) rowOf.set(version, rowKey);
    }
    const shown = new Set(rowOf.values());
    return candidates.items.filter((item) => item.detail.kind !== "document_version" || shown.has(candidateRowKey(item)));
  }, [candidates.items, selectedRowKeys]);

  const pickerRecords: PickerRecord[] = useMemo(() => shownItems.map((item) => {
    const { detail } = item;
    const rowKey = candidateRowKey(item);
    const checked = selectedRowKeys.has(rowKey) || candidates.pendingRowKeys.has(rowKey);
    const periodRecord = candidatePeriodRecord(detail);
    const rawPinnedCheckDigest = periodRecord?.kind === "check"
      ? tablePinnedCheckDigests[periodRecord.checkId]
      : undefined;
    const pinnedCheckDigest = periodRecord?.kind === "check"
      && rawPinnedCheckDigest !== undefined
      && selectedCheckSelectionKeys.has(selectionKey({
        kind: "check",
        checkId: periodRecord.checkId,
        evidenceRevisionDigest: rawPinnedCheckDigest,
      }))
      ? rawPinnedCheckDigest
      : undefined;
    const unDigestedPreviewAnswer = periodRecord && preview.periodValid ? preview.answerFor(periodRecord) : undefined;
    const pinnedPreviewAnswer = periodRecord?.kind === "check" && pinnedCheckDigest && preview.periodValid
      ? preview.answerFor({ kind: "check", checkId: periodRecord.checkId, evidenceRevisionDigest: pinnedCheckDigest })
      : undefined;
    const previewAnswer = periodRecord?.kind === "check" && pinnedCheckDigest
      ? (pinnedPreviewAnswer
        ?? (unDigestedPreviewAnswer?.record.kind === "check"
          && unDigestedPreviewAnswer.record.evidenceRevisionDigest === pinnedCheckDigest
          ? unDigestedPreviewAnswer
          : undefined))
      : unDigestedPreviewAnswer;
    const checkRowDigest = periodRecord?.kind === "check"
      ? (pinnedCheckDigest
        ?? (unDigestedPreviewAnswer?.record.kind === "check"
          ? unDigestedPreviewAnswer.record.evidenceRevisionDigest
          : undefined))
      : undefined;
    const refusedAnswer = !periodRecord
      ? undefined
      : periodRecord.kind === "check"
        ? (checkRowDigest
          ? refusals.get(periodKey({ kind: "check", checkId: periodRecord.checkId, evidenceRevisionDigest: checkRowDigest }))
          : undefined)
        : refusals.get(periodKey(periodRecord));

    let disabledReason: string | undefined;
    let conflictGroup: string | undefined;
    switch (detail.kind) {
      case "check":
      case "prowler_finding":
        if (heldCheckIdSet.has(detail.checkId)) disabledReason = auditT("alreadyInThisEngagement");
        else if (!opensChecks) disabledReason = auditT("yourRoleCannotOpenChecksSoItCannotAdd");
        break;
      case "report":
        if (heldReportKeySet.has(`${detail.findingId}:${detail.reportId}`)) {
          disabledReason = auditT("alreadyInThisEngagement");
        }
        break;
      case "manual_evidence":
        if (heldManualKeySet.has(manualKey(detail.controlId, detail.manualEvidenceId))) {
          disabledReason = auditT("alreadyInThisEngagement");
        }
        break;
      case "prowler_evidence":
        if (heldProwlerKeySet.has(prowlerRecordKey(detail.controlId, detail.prowlerEvidenceId))) {
          disabledReason = auditT("alreadyInThisEngagement");
        }
        break;
      case "document_version": {
        const verKey = documentVersionKey(detail.documentId, detail.version);
        conflictGroup = `document_version:${verKey}`;
        if (heldDocumentSet.has(verKey)) {
          disabledReason = auditT("alreadyInThisEngagement");
        } else if (!checked && selectedDocumentVersionKeys.has(verKey)) {
          disabledReason = auditT("thisDocumentVersionIsAlreadySelected");
        }
        break;
      }
      case "evidence_request_upload": {
        const verKey = documentVersionKey(detail.documentId, detail.version);
        conflictGroup = `document_version:${verKey}`;
        if (heldDocumentSet.has(verKey)) {
          disabledReason = auditT("alreadyInThisEngagement");
        } else if (!checked && selectedDocumentVersionKeys.has(verKey)) {
          disabledReason = auditT("thisDocumentVersionIsAlreadySelected");
        }
        break;
      }
      case "control":
        if (heldControlSet.has(detail.controlId)) disabledReason = auditT("alreadyInThisEngagement");
        break;
      case "policy":
        if (heldPolicySet.has(detail.policyId)) disabledReason = auditT("alreadyInThisEngagement");
        break;
      case "risk":
        if (heldRiskSet.has(detail.riskId)) disabledReason = auditT("alreadyInThisEngagement");
        break;
      case "internal_audit":
        if (heldInternalAuditSet.has(detail.auditId)) disabledReason = auditT("alreadyInThisEngagement");
        break;
      case "management_review":
        if (heldManagementReviewSet.has(detail.reviewId)) disabledReason = auditT("alreadyInThisEngagement");
        break;
      case "nonconformity":
        if (heldNonconformitySet.has(detail.nonconformityId)) disabledReason = auditT("alreadyInThisEngagement");
        break;
      case "applicability_statement":
        conflictGroup = "applicability_statement";
        if (heldStatementId !== null) {
          disabledReason = detail.statementId === heldStatementId
            ? auditT("alreadyInThisEngagement")
            : auditT("thisEngagementAlreadyHoldsAnApplicabilityStatement");
        } else if (!checked && bundle.statement !== undefined) {
          disabledReason = auditT("anEngagementCanIncludeOnlyOneApplicabilityStatement");
        }
        break;
    }

    return {
      key: rowKey,
      title: detail.kind === "check" ? testTitle(item.title) : item.title,
      kind: candidateKindLabel(detail),
      reference: candidateReference(detail, preview.periodValid ? previewAnswer?.policyRevisions : undefined),
      result: candidateResult(detail),
      date: periodRecord && preview.periodValid
        ? refusedAnswer
          ? (
            <TightStack>
              <PeriodAnswerText answer={refusedAnswer} failed={preview.failed} />
              <RefusedMarker />
            </TightStack>
          )
          : <PeriodAnswerText answer={previewAnswer} failed={preview.failed} />
        : <DateText value={candidateFallbackDate(detail)} />,
      disabledReason,
      conflictGroup,
    };
  }), [
    auditT,
    bundle.statement,
    shownItems,
    candidates.pendingRowKeys,
    heldCheckIdSet,
    heldControlSet,
    heldDocumentSet,
    heldInternalAuditSet,
    heldManagementReviewSet,
    heldManualKeySet,
    heldNonconformitySet,
    heldPolicySet,
    heldProwlerKeySet,
    heldReportKeySet,
    opensChecks,
    heldRiskSet,
    heldStatementId,
    preview,
    refusals,
    selectedCheckSelectionKeys,
    selectedDocumentVersionKeys,
    selectedRowKeys,
    tablePinnedCheckDigests,
  ]);

  function applyToggle(rows: readonly EvidenceCandidate[], checked: boolean) {
    const checkTargets: CheckResolutionTarget[] = [];
    const checkIdsToRemove: string[] = [];
    const immediate: EvidenceCandidate[] = [];
    const plannedReportKeys = new Set(selectedReportKeys);
    let reportAdds = 0;

    for (const item of rows) {
      const { detail } = item;
      if (detail.kind === "check" || detail.kind === "prowler_finding") {
        if (checked) {
          if (!heldCheckIdSet.has(detail.checkId)) {
            checkTargets.push({ rowKey: candidateRowKey(item), checkId: detail.checkId, title: testTitle(item.title) });
          }
        } else {
          checkIdsToRemove.push(detail.checkId);
        }
      } else if (detail.kind === "report") {
        const reportKey = `${detail.findingId}:${detail.reportId}`;
        const selection: AuditSelection = { kind: "report", findingId: detail.findingId, reportId: detail.reportId };
        if (checked) {
          if (!heldReportKeySet.has(reportKey)
            && !plannedReportKeys.has(reportKey)
            && totalCount + reportAdds < MAX_ENGAGEMENT_SELECTIONS) {
            plannedReportKeys.add(reportKey);
            reportAdds += 1;
            onAddSelection?.(
              selection,
              pinnedSelectionLabel({
                ...selection,
                title: detail.findingTitle,
                revisionNumber: detail.revisionNumber,
              }),
            );
          }
        } else {
          onRemoveSelection?.(selection);
        }
      } else {
        immediate.push(item);
      }
    }

    let immediateAdded = 0;
    if (immediate.length > 0) {
      if (checked) {
        const room = Math.max(MAX_ENGAGEMENT_SELECTIONS - totalCount - reportAdds, 0);
        const plannedManual = new Set(selectedManualKeys);
        const plannedProwler = new Set(selectedProwlerKeys);
        const plannedDocPins = new Set(selectedDocumentPinKeys);
        const plannedRequestUploads = new Set(selectedRequestUploadKeys);
        const plannedDocVers = new Set(selectedDocumentVersionKeys);
        const plannedControls = new Set(selectedControlIds);
        const plannedPolicies = new Set(selectedPolicyIds);
        const plannedRisks = new Set(selectedRiskIds);
        const plannedAudits = new Set(selectedInternalAuditIds);
        const plannedReviews = new Set(selectedManagementReviewIds);
        const plannedNonconformities = new Set(selectedNonconformityIds);
        let plannedStatement = bundle.statement !== undefined || heldStatementId !== null;
        for (const item of immediate) {
          if (immediateAdded >= room) break;
          const { detail } = item;
          switch (detail.kind) {
            case "manual_evidence": {
              const key = manualKey(detail.controlId, detail.manualEvidenceId);
              if (plannedManual.has(key) || heldManualKeySet.has(key)) break;
              plannedManual.add(key);
              immediateAdded += 1;
              break;
            }
            case "prowler_evidence": {
              const key = prowlerRecordKey(detail.controlId, detail.prowlerEvidenceId);
              if (plannedProwler.has(key) || heldProwlerKeySet.has(key)) break;
              plannedProwler.add(key);
              immediateAdded += 1;
              break;
            }
            case "document_version": {
              const pinKey = documentPinKey(detail.controlId, detail.pinId);
              const verKey = documentVersionKey(detail.documentId, detail.version);
              if (plannedDocPins.has(pinKey) || plannedDocVers.has(verKey) || heldDocumentSet.has(verKey)) break;
              plannedDocPins.add(pinKey);
              plannedDocVers.add(verKey);
              immediateAdded += 1;
              break;
            }
            case "evidence_request_upload": {
              const uploadKey = requestUploadKey(detail.controlId, detail.evidenceRequestId, detail.attempt);
              const verKey = documentVersionKey(detail.documentId, detail.version);
              if (plannedRequestUploads.has(uploadKey) || plannedDocVers.has(verKey) || heldDocumentSet.has(verKey)) break;
              plannedRequestUploads.add(uploadKey);
              plannedDocVers.add(verKey);
              immediateAdded += 1;
              break;
            }
            case "control":
              if (plannedControls.has(detail.controlId) || heldControlSet.has(detail.controlId)) break;
              plannedControls.add(detail.controlId);
              immediateAdded += 1;
              break;
            case "policy":
              if (plannedPolicies.has(detail.policyId) || heldPolicySet.has(detail.policyId)) break;
              plannedPolicies.add(detail.policyId);
              immediateAdded += 1;
              break;
            case "risk":
              if (plannedRisks.has(detail.riskId) || heldRiskSet.has(detail.riskId)) break;
              plannedRisks.add(detail.riskId);
              immediateAdded += 1;
              break;
            case "internal_audit":
              if (plannedAudits.has(detail.auditId) || heldInternalAuditSet.has(detail.auditId)) break;
              plannedAudits.add(detail.auditId);
              immediateAdded += 1;
              break;
            case "management_review":
              if (plannedReviews.has(detail.reviewId) || heldManagementReviewSet.has(detail.reviewId)) break;
              plannedReviews.add(detail.reviewId);
              immediateAdded += 1;
              break;
            case "nonconformity":
              if (plannedNonconformities.has(detail.nonconformityId) || heldNonconformitySet.has(detail.nonconformityId)) break;
              plannedNonconformities.add(detail.nonconformityId);
              immediateAdded += 1;
              break;
            case "applicability_statement":
              if (plannedStatement) break;
              plannedStatement = true;
              immediateAdded += 1;
              break;
            default:
              break;
          }
        }
        onChangeBundle((prev) => {
          let added = 0;
          const manualEvidence = [...prev.manualEvidence];
          const prowlerEvidence = [...prev.prowlerEvidence];
          const documents = [...prev.documents];
          const requestUploads = [...prev.requestUploads];
          const controls = [...prev.controls];
          const policies = [...prev.policies];
          const risks = [...prev.risks];
          const internalAudits = [...prev.internalAudits];
          const managementReviews = [...prev.managementReviews];
          const nonconformities = [...prev.nonconformities];
          let statement = prev.statement;

          const seenManual = new Set(manualEvidence.map((m) => manualKey(m.controlId, m.manualEvidenceId)));
          const seenProwler = new Set(prowlerEvidence.map((p) => prowlerRecordKey(p.controlId, p.prowlerEvidenceId)));
          const seenDocPins = new Set(documents.map((d) => documentPinKey(d.controlId, d.pinId)));
          const seenRequestUploads = new Set(requestUploads.map((u) =>
            requestUploadKey(u.controlId, u.evidenceRequestId, u.attempt)));
          const seenDocVers = new Set([
            ...documents.map((d) => documentVersionKey(d.documentId, d.version)),
            ...requestUploads.map((u) => documentVersionKey(u.documentId, u.version)),
          ]);
          const seenControls = new Set(controls.map(({ id }) => id));
          const seenPolicies = new Set(policies.map(({ id }) => id));
          const seenRisks = new Set(risks.map(({ id }) => id));
          const seenAudits = new Set(internalAudits.map(({ id }) => id));
          const seenReviews = new Set(managementReviews.map(({ id }) => id));
          const seenNonconformities = new Set(nonconformities.map(({ id }) => id));

          for (const item of immediate) {
            if (added >= room) break;
            const { detail } = item;
            switch (detail.kind) {
              case "manual_evidence": {
                const key = manualKey(detail.controlId, detail.manualEvidenceId);
                if (seenManual.has(key) || heldManualKeySet.has(key)) break;
                seenManual.add(key);
                manualEvidence.push({
                  controlId: detail.controlId,
                  controlTitle: detail.controlTitle,
                  controlRevision: detail.controlRevision,
                  manualEvidenceId: detail.manualEvidenceId,
                  title: item.title,
                });
                added += 1;
                break;
              }
              case "prowler_evidence": {
                const key = prowlerRecordKey(detail.controlId, detail.prowlerEvidenceId);
                if (seenProwler.has(key) || heldProwlerKeySet.has(key)) break;
                seenProwler.add(key);
                prowlerEvidence.push({
                  controlId: detail.controlId,
                  controlTitle: detail.controlTitle,
                  controlRevision: detail.controlRevision,
                  prowlerEvidenceId: detail.prowlerEvidenceId,
                  title: item.title,
                  reportedVerdict: detail.reportedVerdict,
                  reportedCoverage: detail.reportedCoverage,
                  freshnessAtImport: detail.freshnessAtImport,
                });
                added += 1;
                break;
              }
              case "document_version": {
                const pinKey = documentPinKey(detail.controlId, detail.pinId);
                const verKey = documentVersionKey(detail.documentId, detail.version);
                if (seenDocPins.has(pinKey) || seenDocVers.has(verKey) || heldDocumentSet.has(verKey)) break;
                seenDocPins.add(pinKey);
                seenDocVers.add(verKey);
                documents.push({
                  controlId: detail.controlId,
                  controlTitle: detail.controlTitle,
                  pinId: detail.pinId,
                  documentId: detail.documentId,
                  version: detail.version,
                  title: item.title,
                  fileName: detail.fileName,
                  ...(detail.uploadedThrough ? { uploadedThrough: detail.uploadedThrough } : {}),
                });
                added += 1;
                break;
              }
              case "evidence_request_upload": {
                const uploadKey = requestUploadKey(detail.controlId, detail.evidenceRequestId, detail.attempt);
                const verKey = documentVersionKey(detail.documentId, detail.version);
                if (seenRequestUploads.has(uploadKey) || seenDocVers.has(verKey) || heldDocumentSet.has(verKey)) break;
                seenRequestUploads.add(uploadKey);
                seenDocVers.add(verKey);
                requestUploads.push({
                  controlId: detail.controlId,
                  controlTitle: detail.controlTitle,
                  evidenceRequestId: detail.evidenceRequestId,
                  attempt: detail.attempt,
                  documentId: detail.documentId,
                  version: detail.version,
                  title: item.title,
                  fileName: detail.fileName,
                  ...(detail.uploadedThrough ? { uploadedThrough: detail.uploadedThrough } : {}),
                });
                added += 1;
                break;
              }
              case "control":
                if (seenControls.has(detail.controlId) || heldControlSet.has(detail.controlId)) break;
                seenControls.add(detail.controlId);
                controls.push({ id: detail.controlId, title: item.title, revision: detail.revision });
                added += 1;
                break;
              case "policy":
                if (seenPolicies.has(detail.policyId) || heldPolicySet.has(detail.policyId)) break;
                seenPolicies.add(detail.policyId);
                policies.push({ id: detail.policyId, title: item.title });
                added += 1;
                break;
              case "risk":
                if (seenRisks.has(detail.riskId) || heldRiskSet.has(detail.riskId)) break;
                seenRisks.add(detail.riskId);
                risks.push({ id: detail.riskId, title: item.title });
                added += 1;
                break;
              case "internal_audit":
                if (seenAudits.has(detail.auditId) || heldInternalAuditSet.has(detail.auditId)) break;
                seenAudits.add(detail.auditId);
                internalAudits.push({ id: detail.auditId, title: item.title });
                added += 1;
                break;
              case "management_review":
                if (seenReviews.has(detail.reviewId) || heldManagementReviewSet.has(detail.reviewId)) break;
                seenReviews.add(detail.reviewId);
                managementReviews.push({ id: detail.reviewId, title: item.title });
                added += 1;
                break;
              case "nonconformity":
                if (seenNonconformities.has(detail.nonconformityId) || heldNonconformitySet.has(detail.nonconformityId)) break;
                seenNonconformities.add(detail.nonconformityId);
                nonconformities.push({ id: detail.nonconformityId, title: item.title });
                added += 1;
                break;
              case "applicability_statement":
                if (statement !== undefined || heldStatementId !== null) break;
                statement = { id: detail.statementId, title: item.title, entryCount: detail.entryCount };
                added += 1;
                break;
              default:
                break;
            }
          }

          if (added === 0) return prev;
          return {
            ...prev,
            manualEvidence,
            prowlerEvidence,
            documents,
            requestUploads,
            controls,
            policies,
            risks,
            internalAudits,
            managementReviews,
            nonconformities,
            statement,
          };
        });
      } else {
        const removeManual = new Set<string>();
        const removeProwler = new Set<string>();
        const removeDocs = new Set<string>();
        const removeRequestUploads = new Set<string>();
        const removeControls = new Set<string>();
        const removePolicies = new Set<string>();
        const removeRisks = new Set<string>();
        const removeAudits = new Set<string>();
        const removeReviews = new Set<string>();
        const removeNonconformities = new Set<string>();
        const removeStatements = new Set<string>();

        for (const item of immediate) {
          const { detail } = item;
          switch (detail.kind) {
            case "manual_evidence":
              removeManual.add(manualKey(detail.controlId, detail.manualEvidenceId));
              break;
            case "prowler_evidence":
              removeProwler.add(prowlerRecordKey(detail.controlId, detail.prowlerEvidenceId));
              break;
            case "document_version":
              removeDocs.add(documentPinKey(detail.controlId, detail.pinId));
              break;
            case "evidence_request_upload":
              removeRequestUploads.add(requestUploadKey(detail.controlId, detail.evidenceRequestId, detail.attempt));
              break;
            case "control":
              removeControls.add(detail.controlId);
              break;
            case "policy":
              removePolicies.add(detail.policyId);
              break;
            case "risk":
              removeRisks.add(detail.riskId);
              break;
            case "internal_audit":
              removeAudits.add(detail.auditId);
              break;
            case "management_review":
              removeReviews.add(detail.reviewId);
              break;
            case "nonconformity":
              removeNonconformities.add(detail.nonconformityId);
              break;
            case "applicability_statement":
              removeStatements.add(detail.statementId);
              break;
            default:
              break;
          }
        }

        onChangeBundle((prev) => ({
          ...prev,
          manualEvidence: removeManual.size > 0
            ? prev.manualEvidence.filter((m) => !removeManual.has(manualKey(m.controlId, m.manualEvidenceId)))
            : prev.manualEvidence,
          prowlerEvidence: removeProwler.size > 0
            ? prev.prowlerEvidence.filter((p) => !removeProwler.has(prowlerRecordKey(p.controlId, p.prowlerEvidenceId)))
            : prev.prowlerEvidence,
          documents: removeDocs.size > 0
            ? prev.documents.filter((d) => !removeDocs.has(documentPinKey(d.controlId, d.pinId)))
            : prev.documents,
          requestUploads: removeRequestUploads.size > 0
            ? prev.requestUploads.filter((u) =>
              !removeRequestUploads.has(requestUploadKey(u.controlId, u.evidenceRequestId, u.attempt)))
            : prev.requestUploads,
          controls: removeControls.size > 0
            ? prev.controls.filter(({ id }) => !removeControls.has(id))
            : prev.controls,
          policies: removePolicies.size > 0
            ? prev.policies.filter(({ id }) => !removePolicies.has(id))
            : prev.policies,
          risks: removeRisks.size > 0
            ? prev.risks.filter(({ id }) => !removeRisks.has(id))
            : prev.risks,
          internalAudits: removeAudits.size > 0
            ? prev.internalAudits.filter(({ id }) => !removeAudits.has(id))
            : prev.internalAudits,
          managementReviews: removeReviews.size > 0
            ? prev.managementReviews.filter(({ id }) => !removeReviews.has(id))
            : prev.managementReviews,
          nonconformities: removeNonconformities.size > 0
            ? prev.nonconformities.filter(({ id }) => !removeNonconformities.has(id))
            : prev.nonconformities,
          statement: prev.statement && removeStatements.has(prev.statement.id) ? undefined : prev.statement,
        }));
      }
    }

    if (checkTargets.length > 0) {
      const checkRoom = Math.max(MAX_ENGAGEMENT_SELECTIONS - totalCount - reportAdds - immediateAdded, 0);
      if (checkRoom > 0) {
        void candidates.selectChecks(checkTargets, checkRoom);
      }
    }
    if (checkIdsToRemove.length > 0) candidates.unselectChecks(checkIdsToRemove);
  }

  function addManualSelection() {
    setManualError("");
    if (atLimit) {
      setManualError(auditT("atMostLimitSelectionsCanBeIncludedInOne", { limit: inlineCount(MAX_ENGAGEMENT_SELECTIONS) }));
      return;
    }
    if (manualKind === "check") {
      const checkId = manualCheckId.trim();
      const digest = manualDigest.trim();
      if (!checkId || !isValidSha256(digest)) {
        setManualError(auditT("enterACheckAndAValidSha256EvidenceRevision"));
        return;
      }
      onAddSelection?.({ kind: "check", checkId, evidenceRevisionDigest: digest });
      setManualCheckId("");
      setManualDigest("");
    } else {
      const findingId = manualFindingId.trim();
      const reportId = manualReportId.trim();
      if (!findingId || !reportId) {
        setManualError(auditT("enterBothAFindingIDAndAReportID"));
        return;
      }
      onAddSelection?.({ kind: "report", findingId, reportId });
      setManualFindingId("");
      setManualReportId("");
    }
  }

  const trayItems: TrayItem[] = [
    ...canonicalSelections.map((selection): TrayItem => {
      const record = selectionRecord(selection);
      const label = formatSelectionLabel(selection, selectionLabels);
      const typedId = selectionLabels.has(selectionKey(selection))
        ? null
        : selection.kind === "check"
          ? selection.checkId
          : `${selection.findingId}/${selection.reportId}`;
      return {
        key: selectionKey(selection),
        label: typedId === null ? label : `${label} ${truncateMiddle(typedId)}`,
        warning: trayPeriodWarning(record),
        isRefused: preview.periodValid && refusalFor(record) !== undefined,
        onRemove: () => onRemoveSelection?.(selection),
      };
    }),
    ...bundle.manualEvidence.map((item): TrayItem => {
      const record: PeriodRecord = {
        kind: "manual_evidence",
        controlId: item.controlId,
        manualEvidenceId: item.manualEvidenceId,
      };
      return {
        key: `manual:${manualKey(item.controlId, item.manualEvidenceId)}`,
        label: item.title,
        detail: <Text type="supporting" color="secondary">{auditT("manualEvidence")}</Text>,
        warning: trayPeriodWarning(record),
        isRefused: preview.periodValid && refusalFor(record) !== undefined,
        onRemove: () => onChangeBundle((prev) => ({
          ...prev,
          manualEvidence: prev.manualEvidence.filter(
            (entry) => manualKey(entry.controlId, entry.manualEvidenceId) !== manualKey(item.controlId, item.manualEvidenceId),
          ),
        })),
      };
    }),
    ...bundle.prowlerEvidence.map((item): TrayItem => {
      const record: PeriodRecord = {
        kind: "prowler",
        controlId: item.controlId,
        controlRevision: item.controlRevision,
        prowlerEvidenceId: item.prowlerEvidenceId,
      };
      const key = prowlerRecordKey(item.controlId, item.prowlerEvidenceId);
      return {
        key: `prowler:${item.controlId}:${item.controlRevision}:${item.prowlerEvidenceId}`,
        label: item.title,
        detail: (
          <InlineRow>
            <ScannerVerdictText verdict={item.reportedVerdict} />
            <ScannerCoverageText coverage={item.reportedCoverage} />
            <ImportFreshnessText freshness={item.freshnessAtImport} />
          </InlineRow>
        ),
        warning: trayPeriodWarning(record),
        isRefused: preview.periodValid && refusalFor(record) !== undefined,
        onRemove: () => onChangeBundle((prev) => ({
          ...prev,
          prowlerEvidence: prev.prowlerEvidence.filter(
            (entry) => prowlerRecordKey(entry.controlId, entry.prowlerEvidenceId) !== key,
          ),
        })),
      };
    }),
    ...bundle.documents.map((doc): TrayItem => {
      const record: PeriodRecord = { kind: "document_version", controlId: doc.controlId, pinId: doc.pinId };
      const pinKey = documentPinKey(doc.controlId, doc.pinId);
      return {
        key: `document:${pinKey}`,
        label: auditT("compactVersion", { title: doc.title, version: inlineCount(doc.version) }),
        detail: <Text type="supporting" color="secondary">{doc.controlTitle}</Text>,
        warning: trayPeriodWarning(record),
        isRefused: preview.periodValid && refusalFor(record) !== undefined,
        onRemove: () => onChangeBundle((prev) => ({
          ...prev,
          documents: prev.documents.filter((entry) => documentPinKey(entry.controlId, entry.pinId) !== pinKey),
        })),
      };
    }),
    ...bundle.requestUploads.map((upload): TrayItem => {
      const record: PeriodRecord = {
        kind: "evidence_request_upload",
        controlId: upload.controlId,
        evidenceRequestId: upload.evidenceRequestId,
        attempt: upload.attempt,
      };
      const key = requestUploadKey(upload.controlId, upload.evidenceRequestId, upload.attempt);
      return {
        key: `upload:${key}`,
        label: auditT("compactVersion", { title: upload.title, version: inlineCount(upload.version) }),
        detail: <Text type="supporting" color="secondary">{upload.controlTitle} {auditT("evidenceUpload2")}</Text>,
        warning: trayPeriodWarning(record),
        isRefused: preview.periodValid && refusalFor(record) !== undefined,
        onRemove: () => onChangeBundle((prev) => ({
          ...prev,
          requestUploads: prev.requestUploads.filter(
            (entry) => requestUploadKey(entry.controlId, entry.evidenceRequestId, entry.attempt) !== key,
          ),
        })),
      };
    }),
    ...bundle.controls.map((control): TrayItem => ({
      key: `control:${control.id}`,
      label: control.title,
      detail: <Text type="supporting" color="secondary">{auditT("controlRevisionLabel", { revision: inlineCount(control.revision) })}</Text>,
      onRemove: () => onChangeBundle((prev) => ({
        ...prev,
        controls: prev.controls.filter(({ id }) => id !== control.id),
      })),
    })),
    ...bundle.policies.map((policy): TrayItem => {
      const record: PeriodRecord = { kind: "policy", policyId: policy.id };
      return {
        key: `policy:${policy.id}`,
        label: policy.title,
        detail: <Text type="supporting" color="secondary">{auditT("policy")}</Text>,
        warning: trayPeriodWarning(record),
        isRefused: preview.periodValid && refusalFor(record) !== undefined,
        onRemove: () => onChangeBundle((prev) => ({
          ...prev,
          policies: prev.policies.filter(({ id }) => id !== policy.id),
        })),
      };
    }),
    ...bundle.risks.map((risk): TrayItem => ({
      key: `risk:${risk.id}`,
      label: risk.title,
      detail: <Text type="supporting" color="secondary">{auditT("risk")}</Text>,
      onRemove: () => onChangeBundle((prev) => ({
        ...prev,
        risks: prev.risks.filter(({ id }) => id !== risk.id),
      })),
    })),
    ...bundle.registers.map((item): TrayItem => ({
      key: "register:" + item.id,
      label: auditT("pinnedRevision", { title: item.title, number: inlineCount(item.revision) }),
      detail: <Text type="supporting" color="secondary">{auditT("registerRecords")}</Text>,
      onRemove: () => onChangeBundle(prev => ({ ...prev, registers: prev.registers.filter(row => row.id !== item.id) })),
    })),
    ...bundle.internalAudits.map((audit): TrayItem => ({
      key: `internal_audit:${audit.id}`,
      label: audit.title,
      detail: <Text type="supporting" color="secondary">{auditT("internalAudit")}</Text>,
      onRemove: () => onChangeBundle((prev) => ({
        ...prev,
        internalAudits: prev.internalAudits.filter(({ id }) => id !== audit.id),
      })),
    })),
    ...bundle.managementReviews.map((review): TrayItem => ({
      key: `management_review:${review.id}`,
      label: review.title,
      detail: <Text type="supporting" color="secondary">{auditT("managementReview")}</Text>,
      onRemove: () => onChangeBundle((prev) => ({
        ...prev,
        managementReviews: prev.managementReviews.filter(({ id }) => id !== review.id),
      })),
    })),
    ...bundle.nonconformities.map((nc): TrayItem => ({
      key: `nonconformity:${nc.id}`,
      label: nc.title,
      detail: <Text type="supporting" color="secondary">{auditT("correctiveAction")}</Text>,
      onRemove: () => onChangeBundle((prev) => ({
        ...prev,
        nonconformities: prev.nonconformities.filter(({ id }) => id !== nc.id),
      })),
    })),
    ...(bundle.statement
      ? [{
        key: `statement:${bundle.statement.id}`,
        label: bundle.statement.title,
        detail: <Text type="supporting" color="secondary">{auditT("applicabilityStatement")}</Text>,
        onRemove: () => onChangeBundle((prev) => ({ ...prev, statement: undefined })),
      } satisfies TrayItem]
      : []),
    ...extraTrayItems,
  ];

  const filters: PickerFilter[] = [
    {
      label: auditT("type"),
      options: typeOptions,
      value: selectedKinds,
      onChange: (values) => {
        const next = values.filter((value): value is EvidenceCandidateFilterKind =>
          allowedKindSet.has(value as EvidenceCandidateFilterKind));
        setSelectedKinds(next);
        if (next.length > 0 && !next.includes("check") && !next.includes("prowler")) {
          setSelectedResults([]);
        }
      },
    },
    ...(supportsResultFilter
      ? [{
        label: auditT("result"),
        options: RESULT_FILTER,
        value: selectedResults,
        onChange: (values: string[]) => setSelectedResults(values.filter(isResult)),
      } satisfies PickerFilter]
      : []),
  ];

  return (
    <ContentStack as="section" aria-labelledby="engagement-evidence-picker-heading">
      <TightStack>
        <Heading level={3} accessibilityLevel={2} id="engagement-evidence-picker-heading">
          {mode === "create" ? auditT("evidence") : auditT("chooseEvidenceToAdd")}
        </Heading>
        <Text color="secondary">
          {mode === "create"
            ? auditT("selectingARecordPinsItsRevisionForThisEngagement")
            : auditT("recordsAlreadyInThisEngagementAreDisabled")}
        </Text>
      </TightStack>

      {!candidates.scopeFailed && preview.failed && <PeriodCheckFailure onRetry={preview.retry} />}

      <RecordPicker
        label={auditT("evidenceRecords")}
        records={pickerRecords}
        selectedKeys={selectedRowKeys}
        pendingKeys={candidates.pendingRowKeys}
        count={pickerCount}
        limit={pickerLimit}
        onToggle={(record, checked) => {
          const item = byRowKey.get(record.key);
          if (item) applyToggle([item], checked);
        }}
        onToggleAll={(rows, checked) => {
          const matched = rows.flatMap((row) => {
            const item = byRowKey.get(row.key);
            return item ? [item] : [];
          });
          if (matched.length > 0) applyToggle(matched, checked);
        }}
        search={search}
        onSearch={setSearch}
        searchLabel={auditT("searchEvidence")}
        searchDescription={auditT("matchesTitleControlRepositoryFileOrIDPressEnter")}
        filters={filters}
        loading={candidates.loading}
        error={candidates.error}
        onRetry={candidates.scopeFailed ? undefined : candidates.retry}
        hasMore={candidates.hasMore}
        loadingMore={candidates.loadingMore}
        onLoadMore={candidates.loadMore}
        isDisabled={submitting}
        emptyText={mode === "add"
          ? auditT("noRecordsAreAvailableToAddInThisWorkspace")
          : auditT("noWorkspaceEvidenceIsAvailableYet")}
        noMatchText={auditT("noEvidenceMatchesThisSearch")}
      />

      {mode === "create" && (
        <ContentStack>
          <Actions stretchBelow="narrow">
            <Button
              type="button"
              label={showExactId ? auditT("hideExactIDEntry") : auditT("addByExactID")}
              variant="secondary"
              aria-expanded={showExactId}
              aria-controls={showExactId ? "engagement-exact-id-entry" : undefined}
              isDisabled={submitting}
              onClick={() => setShowExactId((open) => !open)}
            />
          </Actions>
          {showExactId && (
            <ContentStack id="engagement-exact-id-entry">
              <SegmentedControl
                label={auditT("selectionKind")}
                value={manualKind}
                onChange={(value) => {
                  if (value === "check" || value === "report") {
                    setManualKind(value);
                    setManualError("");
                  }
                }}
              >
                <SegmentedControlItem value="check" label={auditT("checkRevision")} />
                <SegmentedControlItem value="report" label={auditT("externalReport")} />
              </SegmentedControl>
              {manualKind === "check" ? (
                <>
                  <TextInput
                    label={auditT("check")}
                    value={manualCheckId}
                    onChange={setManualCheckId}
                    isDisabled={submitting}
                  />
                  <TextInput
                    label={auditT("evidenceRevisionFingerprint")}
                    labelTooltip={auditT("pasteTheSha256FingerprintFromTheCheckReceipt")}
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
                    label={auditT("findingID")}
                    value={manualFindingId}
                    onChange={setManualFindingId}
                    isDisabled={submitting}
                  />
                  <TextInput
                    label={auditT("reportID")}
                    value={manualReportId}
                    onChange={setManualReportId}
                    isDisabled={submitting}
                  />
                </>
              )}
              {manualError && <Banner status="error" role="alert" title={manualError} />}
              <Actions stretchBelow="narrow">
                <Button
                  type="button"
                  label={auditT("addExactSelection")}
                  variant="secondary"
                  isDisabled={submitting || atLimit}
                  onClick={addManualSelection}
                />
              </Actions>
            </ContentStack>
          )}
        </ContentStack>
      )}

      {policyVersionsSlot}

      <GovernancePicker access={access} disabled={submitting || atLimit} selected={bundle.registers}
        held={held?.registerIds} onAuthFailure={onAuthFailure}
        onSelect={({ id, title, revision, kind }) => onChangeBundle(prev => ({
          ...prev, registers: [...prev.registers, { id, title, revision, kind }],
        }))} />

      <FormDrawerFooterContent>
        <SelectionTray
          items={trayItems}
          count={traySelectedCount}
          limit={trayLimit}
          note={trayNote}
          isDisabled={submitting}
        />
      </FormDrawerFooterContent>
    </ContentStack>
  );
}
