import type { components } from "../generated/schema";
import type { PersonRecord } from "../ui/Person";

declare global {
  interface Window {
    __OPEN_COMPLIANCE_REMEDIATION_TIMEOUT_MS__?: number;
  }
}

export type RemediationPage = components["schemas"]["RemediationResponse"];
export type RemediationCheckRef = Pick<
  components["schemas"]["CheckSummary"],
  "id" | "title" | "status" | "repository"
>;
export type RemediationTask = components["schemas"]["Task"];
export type RemediationHistoryEntry = components["schemas"]["HistoryEntry"];
export type RemediationHistoryKind = components["schemas"]["HistoryKind"];
export type VerifiedProof = components["schemas"]["VerifiedProof"];
export type AssignRemediationRequest = components["schemas"]["AssignRequest"];
export type VerifyRemediationRequest = components["schemas"]["VerifyRequest"];
export type ScheduleRun = components["schemas"]["ScheduleRun"];
export type ScheduledSourceScope = components["schemas"]["ScheduledSourceScope"];
export type ScheduleSummary = components["schemas"]["ScheduleResponse"];

export type RemediationDisplayStatus = "unassigned" | "open" | "verified";
export type RunsFetchErrorKind = "timeout" | "error" | null;

export interface EligibleFailureCandidate {
  runId: string;
  checkId: string;
  observedAt: string;
  dueAt: string;
  windowFrom: string;
  windowUntil: string;
  ruleVersion: string;
  title?: string;
  repository?: string;
}

export interface EligibleProofCandidate {
  runId: string;
  checkId: string;
  observedAt: string;
  dueAt: string;
  windowFrom: string;
  windowUntil: string;
  ruleVersion: string;
  sourceScope: ScheduledSourceScope;
  title?: string;
  repository?: string;
}

export type RemediationLookupResult =
  | { status: "unavailable" }
  | { status: "scope_mismatch" }
  | { status: "found"; task: RemediationTask }
  | { status: "absent" }
  | { status: "incomplete"; nextBefore: string };

export type ScheduleRunsLookupResult =
  | { status: "unavailable" }
  | { status: "scope_mismatch" }
  | {
    status: "ready";
    runs: ScheduleRun[];
    complete: boolean;
    nextBefore: string | null;
  };

export type CheckRemediationRetryAction =
  | "reload"
  | "older_remediations"
  | "older_runs"
  | "fresh_runs";

export interface ActionFeedback {
  status: "error" | "warning";
  title: string;
  description?: string;
  source?: "runs" | "remediations" | "assign" | "verify" | "permission";
  retryAction?: CheckRemediationRetryAction;
}

export interface TimelineEntry {
  id: string;
  kind: "failed_observation" | "assigned" | "verified";
  occurredAt: string;
  summary: string;
  actor?: PersonRecord | null;
  owner?: PersonRecord | null;
  taskId?: string;
  failureCheckId?: string;
  failureRunId?: string;
  proofRunId?: string | null;
  proofCheckId?: string | null;
  proofObservedAt?: string | null;
  detail?: string;
}

export interface CheckRemediationReadyState {
  kind: "ready";
  remediationStatus: "found" | "absent" | "incomplete";
  remediationNextBefore: string | null;
  task: RemediationTask | null;
  runs: ScheduleRun[];
  runsComplete: boolean;
  runsNextBefore: string | null;
}

export type CheckLoadState =
  | { kind: "loading" }
  | { kind: "unavailable" }
  | { kind: "denied" }
  | { kind: "error"; timedOut: boolean }
  | CheckRemediationReadyState;

export type OverviewLoadState =
  | { kind: "loading" }
  | { kind: "unavailable" }
  | { kind: "denied" }
  | { kind: "error"; timedOut: boolean }
  | { kind: "ready"; page: RemediationPage; older: boolean };
