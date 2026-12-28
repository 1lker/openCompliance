import type { Check, CheckCursor, CheckPage, CheckSummary, Overview, WorkspaceAccess } from "../api";
import type { ConfirmedReview404 } from "../AuditorReview";
import type { RetentionBlocker } from "../evidence-retention/types";

/** One page of Evidence and the check opened beside it. */
export type Evidence = {
  checks: CheckSummary[];
  resultCounts?: CheckPage["resultCounts"];
  nextCursor: CheckCursor | null;
  /** Identifies the cursor and filters this page was read for. */
  pageKey: string;
  /** The check the detail was read for: the one in the URL or, without one, the first on the page. */
  openedId: string | null;
  /** The detail of `openedId`; absent only when that read found no such check or failed. */
  selected?: Check;
  /** True when reading the detail of `openedId` failed while the Checks page itself loaded. */
  detailFailed?: boolean;
  /** Scheduled deletion date of `selected` under the `connector_receipts` retention rule, when configured. */
  selectedRetentionDueAt?: string | null;
  /** Active holders of `selected`, read with its detail; absent when the member cannot read record retention status. */
  selectedBlockers?: RetentionBlocker[];
  access?: WorkspaceAccess | null;
};

export type WorkspaceView =
  | "overview"
  | "evidence"
  | "evidence-retention"
  | "engagements"
  | "findings"
  | "internal-audits"
  | "access-reviews"
  | "questionnaires"
  | "trends"
  | "soc2-documents"
  | "controls"
  | "program-scope"
  | "responsibilities"
  | "program-profile"
  | "governance"
  | "risk-register"
  | "people"
  | "incidents"
  | "vendors"
  | "changes"
  | "applicability-statements"
  | "policies"
  | "assigned-policies"
  | "members"
  | "scim"
  | "api-tokens"
  | "ai-assistants"
  | "my-work"
  | "inbox"
  | "activity"
  | "github"
  | "frameworks"
  | "iso27001-isms"
  | "hipaa-risk-assessment"
  | "google-workspace"
  | "google-cloud"
  | "slack"
  | "email-domains"
  | "websites"
  | "azure"
  | "aws"
  | "entra"
  | "okta"
  | "rippling"
  | "jumpcloud"
  | "supabase"
  | "vercel"
  | "cloudflare"
  | "netlify"
  | "render"
  | "digitalocean"
  | "mongodb-atlas"
  | "intune"
  | "jamf-pro"
  | "kandji"
  | "azure-devops"
  | "bitbucket"
  | "gitlab"
  | "crowdstrike-falcon"
  | "microsoft-defender-endpoint"
  | "datadog"
  | "knowbe4"
  | "onepassword"
  | "pagerduty"
  | "bamboohr"
  | "deel"
  | "jira"
  | "linear"
  | "snyk"
  | "fleet"
  | "personio"
  | "hibob"
  | "auth0"
  | "tailscale"
  | "sentinelone"
  | "oci"
  | "anthropic"
  | "openai"
  | "clerk"
  | "doppler"
  | "hetzner"
  | "terraform"
  | "kubernetes"
  | "sentry"
  | "posthog"
  | "notion"
  | "confluence"
  | "zendesk"
  | "sophos-central"
  | "snowflake"
  | "tenable-vm"
  | "qualys-vmdr"
  | "people-joins"
  | "setup-check"
  | "migrations"
  | "connectors"
  | "notifications"
  | "tests"
  | "prowler-scans"
  | "task-sync"
  | "connector-coverage"
  | "assets"
  | "cookie-banner"
  | "dpias"
  | "transfer-assessments"
  | "processing-activities"
  | "data-subject-requests"
  | "vulnerabilities"
  | "trust-center"
  | "settings"
  | "privacy"
  | "audits";

/** Every workspace view needs a session: one signed out gets the sign-in screen. */
export type ProtectedView = WorkspaceView;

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

/** The view the server refused for the confirmed session: the navigation and the session scope it was refused under. */
export type ViewRefusal = { navRevision: number; sessionKey: string };

export type PendingSessionDenial = {
  seq: number;
  apply: () => void;
};
