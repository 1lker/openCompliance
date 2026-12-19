import { connectorText } from "../connectors/connectorText";
import type { ConnectorProvider } from "../connectors/transport";
import { isRecord } from "../shared/decoders";
import { MachineText } from "../ui/layout";
import type { CoverageReason } from "../test-catalog/transport";
import type { CheckResult } from "../ui/status/CheckResultBadge";
import type { WorkspaceView } from "../workspace-session/types";
import type { AccessGrant, BaseConnection, BaseRun, ConnectorScreenDefinition, RunFailureText } from "./definition";

/** A connection that reads one account with an API token and records a list of checks on each run. */
export type TokenChecksConnection = BaseConnection & {
  target: string | null;
  permissions: AccessGrant[];
  latestRun: (BaseRun & {
    checks: {
      ruleId: string;
      checkId: string;
      outcome: CheckResult;
      coverage: "complete" | "partial" | "unknown";
      coverageReasons: CoverageReason[];
    }[];
  }) | null;
};

function isGrant(value: unknown): boolean {
  return isRecord(value) && typeof value.permission === "string" && typeof value.purpose === "string"
    && (value.granted === null || typeof value.granted === "boolean");
}

function isCheck(value: unknown): boolean {
  return isRecord(value) && typeof value.ruleId === "string" && typeof value.checkId === "string"
    && typeof value.outcome === "string" && typeof value.coverage === "string" && Array.isArray(value.coverageReasons);
}

function isValid(payload: Record<string, unknown>): boolean {
  const run = payload.latestRun;
  return (payload.target === null || typeof payload.target === "string")
    && Array.isArray(payload.permissions) && payload.permissions.every(isGrant)
    && (run === null || (isRecord(run) && Array.isArray(run.checks) && run.checks.every(isCheck)));
}

/**
 * The definition of a token-and-checks connector. Every text is a key of the `evidence-connectors` namespace under
 * `providers`, so `vercel.vercelRefusedTheAPIToken` and `common.team`.
 */
export function tokenChecksScreen<C extends TokenChecksConnection>(options: {
  provider: ConnectorProvider;
  view: WorkspaceView;
  path: string;
  /** Each test's rule ID and the key of its title, in the order they are listed. */
  tests: readonly (readonly [ruleId: string, titleKey: string])[];
  /** What the connected account is called: `common.team`, `common.organization`. */
  accountLabel: string;
  accessDescription: string;
  refusedAdvice: string;
  consequence: string;
  tokenUnreadable: readonly [title: string, description: string];
  tokenRefused: readonly [title: string, description: string];
  /** What a refused token means when the latest run did not fail on it. */
  revoked?: readonly [title: string, description: string];
  secretSetting: string;
  advisory?: (connection: C) => RunFailureText | null;
  testsMeta?: (count: number) => string;
  isValid?: (payload: Record<string, unknown>) => boolean;
}): ConnectorScreenDefinition<C> {
  const text = (key: string) => connectorText(`providers.${key}`);
  const pair = ([title, description]: readonly [string, string]): RunFailureText => ({
    get title() { return text(title); },
    get description() { return text(description); },
  });
  return {
    tokenChecks: true,
    provider: options.provider,
    view: options.view,
    path: options.path,
    tests: options.tests.map(([ruleId, titleKey]) => ({ ruleId, titleKey: `evidence-connectors:providers.${titleKey}` })),
    targetId: (connection) => connection.target,
    exactTarget: true,
    accountFacts: (connection) => [{
      label: text(options.accountLabel),
      value: connection.target ? <MachineText>{connection.target}</MachineText> : text("common.notAvailable"),
    }],
    access: {
      grants: (connection) => connection.permissions,
      noun: "permission",
      get setupDescription() { return text(options.accessDescription); },
      get connectedDescription() { return text(options.accessDescription); },
      get refusedAdvice() { return text(options.refusedAdvice); },
    },
    get consequence() { return text(options.consequence); },
    runResult: (run, ruleId) => {
      const check = run.checks.find((item) => item.ruleId === ruleId);
      return check ? {
        outcome: check.outcome,
        coverage: check.coverage,
        coverageReasons: check.coverageReasons,
        missingParameters: [],
        checkId: check.checkId,
        summary: null,
      } : null;
    },
    failures: { token_unreadable: pair(options.tokenUnreadable), token_refused: pair(options.tokenRefused) },
    revoked: options.revoked && pair(options.revoked),
    advisory: options.advisory,
    testsMeta: options.testsMeta,
    isValid: (payload) => isValid(payload) && (options.isValid?.(payload) ?? true),
    secretSetting: options.secretSetting,
    parameterNames: {},
    unsetParameterAdvice: "",
  };
}
