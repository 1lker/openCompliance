import type { Check, CheckCursor, CheckSummary, Overview, WorkspaceAccess } from "../api";
import type { ConfirmedReview404 } from "../AuditorReview";

/** One page of Evidence and the check opened beside it. */
export type Evidence = {
  checks: CheckSummary[];
  nextCursor: CheckCursor | null;
  /** The check in the URL or, without one, the first on the page; absent when it is unavailable. */
  selected?: Check;
  access?: WorkspaceAccess | null;
};

export type WorkspaceView =
  | "overview"
  | "evidence"
  | "engagements"
  | "findings"
  | "controls"
  | "program-scope"
  | "risk-register"
  | "applicability-statements"
  | "policies"
  | "assigned-policies"
  | "members"
  | "my-work"
  | "activity"
  | "roadmap"
  | "github"
  | "frameworks"
  | "google-workspace"
  | "setup-check"
  | "tests";

export type ProtectedView = Exclude<WorkspaceView, "roadmap" | "github">;

export type WorkspaceState =
  | { kind: "loading" }
  | { kind: "overview_ready"; overview: Overview; loadedAt: string; stale?: boolean }
  | { kind: "ready"; evidence: Evidence; loadedAt: string; stale?: boolean }
  | { kind: "session_ready"; loadedAt: string; stale?: boolean }
  | { kind: "sign_in" }
  | { kind: "denied"; publicDemo?: true }
  | { kind: "error" };

export type VerifiedReview404 = ConfirmedReview404 & {
  workspaceId: string;
  memberId: string;
  role: WorkspaceAccess["role"];
  checkId: string;
};

export type PendingSessionDenial = {
  seq: number;
  apply: () => void;
};
