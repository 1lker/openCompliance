import type { ReactNode } from "react";
import type { WorkspaceAccess } from "../api";
import type { RunCoverageState } from "../connectors/runCoverage";
import type { ConnectorProvider } from "../connectors/transport";
import { requestControlPayload } from "../controls/transport";
import type { components } from "../generated/schema";
import { sessionScopeKey } from "../shared/access";
import { isNullableTimestamp, isRecord, isTimestamp } from "../shared/decoders";
import type { CoverageReason } from "../test-catalog/transport";
import type { CheckResult } from "../ui/status/CheckResultBadge";
import type { WorkspaceView } from "../workspace-session/types";

/** What every scheduled connector's connection answers, whatever it collects. */
export type BaseRun = {
  trigger: "scheduled" | "manual";
  startedAt: string;
  finishedAt: string;
  failure: string | null;
};

export type BaseConnection = {
  configured: boolean;
  disconnected: boolean;
  health: components["schemas"]["ConnectorHealth"];
  healthReason?: string | null;
  schedule: { enabled: boolean; intervalHours: number } | null;
  nextRunAt: string | null;
  running: boolean;
  latestRun: BaseRun | null;
};

/** One line of the Access region: a permission, scope or role the credential must hold, and whether the latest run was allowed under it. */
export type AccessGrant = { permission: string; purpose: string; granted: boolean | null };

/** What the latest run says of one test. */
export type RunTestResult = {
  outcome: CheckResult;
  coverage: RunCoverageState;
  coverageReasons: CoverageReason[];
  missingParameters: readonly string[];
  checkId: string;
  /** The run's one figure for this test, `41 of 44 encrypted`; null when the run read nothing to count. */
  summary: string | null;
};

export type RunFailureText = { title: string; description: ReactNode };

/**
 * Everything the shared connection screen needs to know about one connector: where it is read, what it tests, how its
 * account and access read, and the regions that show what its latest run found.
 */
export type ConnectorScreenDefinition<C extends BaseConnection> = {
  tokenChecks?: boolean;
  provider: ConnectorProvider;
  view: WorkspaceView;
  /** The connector's API path, `/api/connectors/fleet`. */
  path: string;
  /** The tests the connector ships, in the order they are listed. */
  tests: readonly { ruleId: string; titleKey: string }[];
  /** The scope the test catalogue records results under, to find this connection's own latest check. */
  targetId: (connection: C) => string | null;
  /**
   * Set when `targetId` is exactly the target the server records each check under: a test then never shows a result
   * recorded for another target (a team or account the connector read before it was pointed elsewhere).
   */
  exactTarget?: boolean;
  /** The account facts of the Properties panel, before the schedule facts every connector has. */
  accountFacts: (connection: C) => readonly { label: string; value: ReactNode }[];
  access: {
    grants: (connection: C) => readonly AccessGrant[];
    noun: "permission" | "grant" | "role";
    setupDescription: string;
    connectedDescription: string;
    /** The connected description carries a caution the member must keep seeing, so it never folds away. */
    cautionInDescription?: boolean;
    /** What a refused permission costs, when the server recorded no more specific reason. */
    refusedAdvice: string;
  };
  /** One sentence on what cannot run until the connector is connected. */
  consequence: string;
  runResult: (run: NonNullable<C["latestRun"]>, ruleId: string) => RunTestResult | null;
  failures: Record<string, RunFailureText>;
  /** The server setting that names the credential file, shown when a run could not read it. */
  secretSetting: string;
  /** Test parameters by their API name, as the test's Settings tab labels them. */
  parameterNames: Record<string, string>;
  /** What stays undecided while a required parameter is unset. */
  unsetParameterAdvice: string;
  /** What a refused credential means when the server recorded no reason and the latest run did not fail on it. */
  revoked?: RunFailureText;
  /** Checks the connector's own part of the payload; a false answer is a load failure, not a broken page. */
  isValid?: (payload: Record<string, unknown>) => boolean;
  /** What the Tests heading says beside it while no run is in progress, `11 tests`. */
  testsMeta?: (count: number) => string;
  /**
   * A standing caution about the connection itself: the page's notice when nothing more pressing is, and otherwise
   * the Access region's description, so it never leaves the page. Null when there is none.
   */
  advisory?: (connection: C) => RunFailureText | null;
  /** The regions under Tests that show what the latest run read; omitted when the tests are all the connector records. */
  /** `settingsNamedFor`: the tests whose unset settings the page's one notice names, so the details do not say it again. */
  Details?: (props: { connection: C; run: NonNullable<C["latestRun"]> | null; settingsNamedFor: ReadonlySet<string> }) => ReactNode;
};

const healthStates: ReadonlySet<string> = new Set(["not_configured", "configured", "verified", "degraded", "revoked"]);

function isSchedule(value: unknown): boolean {
  return value === null || (
    isRecord(value)
    && typeof value.enabled === "boolean"
    && typeof value.intervalHours === "number"
    && Number.isSafeInteger(value.intervalHours)
    && value.intervalHours > 0
  );
}

function isRun(value: unknown): boolean {
  return isRecord(value)
    && isTimestamp(value.startedAt)
    && isTimestamp(value.finishedAt)
    && (value.trigger === "manual" || value.trigger === "scheduled")
    && (value.failure === null || typeof value.failure === "string");
}

/**
 * Checks the part of a connection the shared screen acts on (state, schedule, run times); the connector's own
 * assessment is typed by the generated contract.
 */
function decodeConnection<C extends BaseConnection>(
  payload: unknown, label: string, isValid?: (payload: Record<string, unknown>) => boolean,
): C {
  if (
    !isRecord(payload)
    || typeof payload.configured !== "boolean"
    || typeof payload.health !== "string" || !healthStates.has(payload.health)
    || typeof payload.disconnected !== "boolean"
    || !isSchedule(payload.schedule)
    || !isNullableTimestamp(payload.nextRunAt)
    || typeof payload.running !== "boolean"
    || !(payload.parameters === undefined || isRecord(payload.parameters))
    || !(payload.latestRun === null || isRun(payload.latestRun))
    || (isValid !== undefined && !isValid(payload))
  ) {
    throw new Error(`Invalid ${label} connection`);
  }
  return payload as unknown as C;
}

function post(access: WorkspaceAccess, path: string, body: object) {
  return requestControlPayload(path, access, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ workspaceId: access.workspaceId, memberId: access.memberId, ...body }),
  });
}

/** The query keys of a connector screen: its connection and the test catalogue it shows. */
export function connectorQueryKeys(view: WorkspaceView, access: WorkspaceAccess) {
  return {
    connection: [`${view}-connection`, ...sessionScopeKey(access)] as const,
    tests: [`${view}-tests`, ...sessionScopeKey(access)] as const,
  };
}

export async function loadConnection<C extends BaseConnection>(
  access: WorkspaceAccess, path: string, label: string, signal: AbortSignal,
  isValid?: (payload: Record<string, unknown>) => boolean,
): Promise<C> {
  return decodeConnection<C>(await requestControlPayload(path, access, { signal }), label, isValid);
}

/** Starts a run; the connection it answers shows the run in progress. */
export async function startRun<C extends BaseConnection>(
  access: WorkspaceAccess, path: string, label: string, isValid?: (payload: Record<string, unknown>) => boolean,
): Promise<C> {
  return decodeConnection<C>(await post(access, `${path}/runs`, {}), label, isValid);
}

/** Saves the workspace's schedule: on at an interval of 1 to 168 hours, or off. */
export async function saveSchedule<C extends BaseConnection>(
  access: WorkspaceAccess, path: string, label: string, intervalHours: number, enabled: boolean,
  isValid?: (payload: Record<string, unknown>) => boolean,
): Promise<C> {
  return decodeConnection<C>(await post(access, `${path}/schedule`, { intervalHours, enabled }), label, isValid);
}
