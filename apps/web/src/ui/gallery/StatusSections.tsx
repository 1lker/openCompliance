import { AUDIT_REQUEST_READINESS_FORMS, AuditRequestReadinessText, type AuditRequestReadiness } from "../status/AuditRequestReadinessText";
import { AUDIT_REQUEST_STATE_FORMS, AuditRequestStateText, type AuditRequestState } from "../status/AuditRequestStateText";
import { DocumentsNotCollectedText } from "../status/DocumentsNotCollectedText";
import { MissingFactsText } from "../status/MissingFactsText";
import { EvidenceItemStateText, type EvidenceItemState } from "../status/EvidenceItemStateText";
import { EVIDENCE_REQUEST_STATE_LABELS, EvidenceRequestStateText, type EvidenceRequestState } from "../status/EvidenceRequestStateText";
import { ExceptionStateText, type ExceptionState } from "../status/ExceptionStateText";
import { FRESHNESS_LABELS, FreshnessText, type FreshnessState } from "../status/FreshnessText";
import { PeriodCoverageText, type PeriodCoverage } from "../status/PeriodCoverageText";
import { PinnedChecksText } from "../status/PinnedChecksText";
import { POLICY_GAP_FORMS, PolicyGapText, type PolicyGapState } from "../status/PolicyGapText";
import {
  POPULATION_COMPLETENESS_FORMS,
  PopulationCompletenessText,
  SampleEvidenceText,
  type PopulationCompleteness,
} from "../status/PopulationCompletenessText";
import { READINESS_FORMS, ReadinessText, type RequirementReadiness } from "../status/ReadinessText";
import { RemediationStatusText, type RemediationStatus } from "../status/RemediationStatusText";
import { ImportFreshnessText, ScannerCoverageText, ScannerVerdictText } from "../status/ScannerReportText";
import { Group, Specimen } from "./catalogue";

const readiness = Object.keys(READINESS_FORMS) as RequirementReadiness[];
const freshness = Object.keys(FRESHNESS_LABELS) as FreshnessState[];
const requestStates = Object.keys(EVIDENCE_REQUEST_STATE_LABELS) as EvidenceRequestState[];
const auditStates = Object.keys(AUDIT_REQUEST_STATE_FORMS) as AuditRequestState[];
const auditReadiness = Object.keys(AUDIT_REQUEST_READINESS_FORMS) as AuditRequestReadiness[];
const policyGaps = Object.keys(POLICY_GAP_FORMS) as PolicyGapState[];
const completeness = Object.keys(POPULATION_COMPLETENESS_FORMS) as PopulationCompleteness[];
const periodCoverage: readonly PeriodCoverage[] = ["covered", "gap", "open", "not_required"];
const itemStates: readonly EvidenceItemState[] = ["missing", "current", "due_soon", "stale", "not_applicable"];
const exceptionStates: readonly ExceptionState[] = ["pending", "approved", "rejected", "withdrawn", "expired", "lapsed", "undecidable"];
const remediation: readonly RemediationStatus[] = ["open", "fixed", "verified", "closed_without_proof"];

/** The status families the first catalogue did not show: one specimen per state each family knows. */
export function MoreStatusGroups() {
  return (
    <>
      <Group id="gallery-readiness" title="Readiness">
        {readiness.map((state) => (
          <Specimen key={state} id={`readiness-${state}`} label={`requirement: ${state}`}><ReadinessText state={state} /></Specimen>
        ))}
        {policyGaps.map((state) => (
          <Specimen key={state} id={`policy-gap-${state}`} label={`policy gap: ${state}`}><PolicyGapText state={state} /></Specimen>
        ))}
        <Specimen id="pinned-checks" label="pinned checks">
          <PinnedChecksText passed={9} failed={1} insufficientEvidence={2} notReported={1} />
        </Specimen>
      </Group>

      <Group id="gallery-evidence-status" title="Evidence">
        {freshness.map((state) => (
          <Specimen key={state} id={`freshness-${state}`} label={`freshness: ${state}`}>
            <FreshnessText state={state} date={state === "never_provided" ? null : "2026-11-20"} />
          </Specimen>
        ))}
        {requestStates.map((state) => (
          <Specimen key={state} id={`evidence-request-${state}`} label={`request: ${state}`}><EvidenceRequestStateText state={state} /></Specimen>
        ))}
        {itemStates.map((state) => (
          <Specimen key={state} id={`evidence-item-${state}`} label={`item: ${state}`}>
            <EvidenceItemStateText state={state} required evidenceOn={state === "missing" ? null : "2026-11-20"} dueOn="2026-12-22" />
          </Specimen>
        ))}
        {periodCoverage.map((state) => (
          <Specimen key={state} id={`period-coverage-${state}`} label={`period: ${state}`}><PeriodCoverageText state={state} /></Specimen>
        ))}
        {completeness.map((state) => (
          <Specimen key={state} id={`population-${state}`} label={`population: ${state}`}><PopulationCompletenessText completeness={state} /></Specimen>
        ))}
        <Specimen id="sample-held" label="sample: held"><SampleEvidenceText evidence="held" /></Specimen>
        <Specimen id="sample-outstanding" label="sample: outstanding"><SampleEvidenceText evidence="outstanding" /></Specimen>
        <Specimen id="documents-not-collected" label="documents not collected"><DocumentsNotCollectedText count={3} /></Specimen>
        <Specimen id="missing-facts" label="missing facts"><MissingFactsText count={9} /></Specimen>
      </Group>

      <Group id="gallery-decisions-status" title="Exceptions and remediation">
        {exceptionStates.map((state) => (
          <Specimen key={state} id={`exception-${state}`} label={`exception: ${state}`}>
            <ExceptionStateText state={state} proposedAt="2026-11-30" expiresAt="2027-01-14" />
          </Specimen>
        ))}
        {remediation.map((state) => (
          <Specimen key={state} id={`remediation-${state}`} label={`remediation: ${state}`}><RemediationStatusText status={state} /></Specimen>
        ))}
        <Specimen id="remediation-closed-by-decision" label="remediation: closed by decision">
          <RemediationStatusText status="closed_without_proof" closedByDecision />
        </Specimen>
      </Group>

      <Group id="gallery-audit-status" title="Audit requests">
        {auditStates.map((state) => (
          <Specimen key={state} id={`audit-request-${state}`} label={`state: ${state}`}><AuditRequestStateText state={state} /></Specimen>
        ))}
        {auditReadiness.map((state) => (
          <Specimen key={state} id={`audit-readiness-${state}`} label={`readiness: ${state}`}><AuditRequestReadinessText readiness={state} /></Specimen>
        ))}
      </Group>

      <Group id="gallery-scanner-status" title="Scanner reports">
        <Specimen id="scanner-pass" label="verdict: pass"><ScannerVerdictText verdict="pass" /></Specimen>
        <Specimen id="scanner-fail" label="verdict: fail"><ScannerVerdictText verdict="fail" /></Specimen>
        <Specimen id="scanner-complete" label="coverage: complete"><ScannerCoverageText coverage="complete" /></Specimen>
        <Specimen id="scanner-partial" label="coverage: partial"><ScannerCoverageText coverage="partial" /></Specimen>
        <Specimen id="scanner-unknown" label="coverage: unknown"><ScannerCoverageText coverage="unknown" /></Specimen>
        <Specimen id="scanner-recent" label="import: recent"><ImportFreshnessText freshness="recent" /></Specimen>
        <Specimen id="scanner-stale" label="import: stale"><ImportFreshnessText freshness="stale" /></Specimen>
      </Group>
    </>
  );
}
