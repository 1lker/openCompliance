import type { Connector } from "../connectors/transport";
import type { components, operations } from "../generated/schema";

type Schemas = components["schemas"];

export type GoogleLatestRunContract =
  operations["getLatestGoogleWorkspaceRun"]["responses"][200]["content"]["application/json"];
export type GoogleRecordedRunContract = Schemas["GoogleRecordedRun"];
export type GoogleConsentStartContract =
  operations["startGoogleWorkspaceConsent"]["responses"][200]["content"]["application/json"];
export type GoogleDirectoryExportContract =
  operations["exportGoogleDirectoryRun"]["responses"][200]["content"]["application/json"];

export type GoogleConnectorHealth = Schemas["ConnectorHealth"];
export type GoogleDirectoryOutcome = Schemas["GoogleDirectoryOutcome"];
export type GoogleDirectoryCoverage = Schemas["GoogleDirectoryRecordedCoverageV1"];
export type GoogleDirectorySourceError = Schemas["GoogleDirectorySourceError"];
export type GoogleDirectoryObservation = Schemas["GoogleDirectoryObservation"];
export type GoogleDirectoryEvaluation = Schemas["GoogleDirectoryRecordedCheckV1"];

export type NarrowedGoogleReceipt =
  | {
      customerId: string;
      selectedUserIds: readonly string[];
      coverage: "complete";
      sourceError: null;
      check: GoogleDirectoryEvaluation;
      observations: readonly GoogleDirectoryObservation[];
    }
  | {
      customerId: string;
      selectedUserIds: readonly string[];
      coverage: "incomplete";
      sourceError: GoogleDirectorySourceError;
      check: GoogleDirectoryEvaluation;
      observations: readonly [];
    };

export type GoogleAdministrator = Schemas["GoogleDirectoryAdministrator"];
export type GoogleAdministratorRoles = Schemas["GoogleAdministratorRoles"];
export type GoogleTwoStepPart = Schemas["GoogleTwoStepPart"];
export type GoogleRosterDifferenceKind = Schemas["GoogleRosterDifferenceKind"];
export type GoogleAdminCoverage = Schemas["ConnectorCoverage"];
export type GoogleAdminCoverageReason = Schemas["ConnectorCoverageReason"];

/** A collection of the confirmed administrator roster. */
export type NarrowedGoogleAdminReceipt = {
  kind: "administrators";
  customerId: string;
  rosterUserIds: readonly string[];
  coverage: GoogleAdminCoverage;
  coverageReasons: readonly GoogleAdminCoverageReason[];
  sourceErrors: {
    discovery: GoogleDirectorySourceError | null;
    accounts: GoogleDirectorySourceError | null;
  };
  missingScopes: readonly string[];
  check: { ruleVersion: string; outcome: GoogleDirectoryOutcome };
  enrollment: GoogleTwoStepPart;
  enforcement: GoogleTwoStepPart;
  suspendedUserIds: readonly string[];
  archivedUserIds: readonly string[];
  administrators: readonly GoogleAdministrator[];
  differences: readonly { userId: string; kind: GoogleRosterDifferenceKind }[];
  observations: readonly GoogleDirectoryObservation[];
};

type RecordedRunBase = {
  id: string;
  recordedAt: string;
  checkId: string | null;
};

/** A run of the earlier selected-list collection, the only kind with a run export. */
export type NarrowedGoogleSelectedListRun = RecordedRunBase & { receipt: NarrowedGoogleReceipt };
/** A run of the administrator roster; its check page exports the portable record. */
export type NarrowedGoogleAdminRun = RecordedRunBase & { receipt: NarrowedGoogleAdminReceipt };
export type NarrowedGoogleRecordedRun = NarrowedGoogleSelectedListRun | NarrowedGoogleAdminRun;

export type GoogleWorkspaceStatus = Schemas["GoogleWorkspaceStatus"];
export type GoogleRosterDecision = Schemas["GoogleRosterDecision"];
export type GoogleRosterDifferenceView = Schemas["GoogleRosterDifferenceView"];
export type GoogleRosterEntry = Schemas["GoogleRosterEntry"];
export type GoogleRosterEntryState = Schemas["GoogleRosterEntryState"];
export type GoogleNewAdministratorCause = Schemas["GoogleNewAdministratorCause"];
export type GoogleRosterDecisionEntry = Schemas["GoogleRosterDecisionEntry"];
export type GoogleRosterDecisionRecord = Schemas["GoogleRosterDecisionRecord"];

/** One Google service that refused a read in the latest collection, with the cause Google named. */
export type GoogleReadRefusal = Schemas["GoogleReadRefusal"];

export type NarrowedGoogleLatestRun = {
  latest: NarrowedGoogleRecordedRun | null;
  health: GoogleConnectorHealth;
  refusals: GoogleReadRefusal[];
};

export type VerifiedGoogleDirectoryExport = {
  blob: Blob;
  filename: "google-directory-run.json";
  sha256: string;
  runId: string;
  workspaceId: string;
};

export type GoogleExportErrorKind =
  | "outside_scope"
  | "unexportable"
  | "integrity_failed"
  | "request_failed";

/** The in-place connection action under way, so its button shows progress and the others wait. */
export type GoogleConnectionAction = "schedule" | "disable_schedule" | "decide" | "disconnect" | "run";

export type GoogleExportState =
  | { kind: "idle" }
  | { kind: "exporting"; runId: string }
  | { kind: "verified"; runId: string; sha256: string; filename: string }
  | { kind: "error"; runId: string; errorKind: GoogleExportErrorKind };

export type GoogleConsentState =
  | { kind: "idle" }
  | { kind: "starting" }
  | { kind: "unconfigured" }
  | { kind: "error" };

export type GoogleWorkspaceViewState =
  | { kind: "loading" }
  | { kind: "demo_disabled" }
  | { kind: "scope_unavailable" }
  | { kind: "error" }
  | {
      kind: "ready";
      connector: Connector | undefined;
      latest: NarrowedGoogleRecordedRun | null;
      health: GoogleConnectorHealth;
      /** What Google refused in the latest collection since the server started, with its cause. */
      refusals: GoogleReadRefusal[];
      /** Null when the server has no Google Workspace settings for this workspace. */
      status: GoogleWorkspaceStatus | null;
      loadedAt: string;
      refreshFailed: boolean;
    };
