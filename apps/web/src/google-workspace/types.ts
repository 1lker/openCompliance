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
export type GoogleDirectoryEvaluation = Schemas["GoogleDirectoryEvaluation"];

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

export type NarrowedGoogleRecordedRun = {
  id: string;
  recordedAt: string;
  receipt: NarrowedGoogleReceipt;
  checkId: string | null;
};

export type NarrowedGoogleLatestRun = {
  latest: NarrowedGoogleRecordedRun | null;
  health: GoogleConnectorHealth;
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
      oidc: boolean;
      connector: Connector | undefined;
      latest: NarrowedGoogleRecordedRun | null;
      health: GoogleConnectorHealth;
      loadedAt: string;
      refreshFailed: boolean;
    };
