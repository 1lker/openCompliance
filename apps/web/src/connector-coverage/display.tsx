import { connectorCount, connectorText } from "../connectors/connectorText";
import { Text } from "@astryxdesign/core/Text";
import { Fragment } from "react";
import { providerDisplay } from "../connectors/providerDisplay";
import { featureOffReason, partialReadReason, requirementsByFramework } from "../test-catalog/display";
import { MachineText, RequirementCode, TightStack } from "../ui/layout";
import { guide, type Guide } from "../ui/GuideLinks";
import { Mark } from "../ui/marks/Mark";
import { workspaceHref } from "../routes/paths";
import type {
  CoverageConnector,
  CoverageConnectorState,
  CoverageRequirement,
  CoverageScopeKind,
  CoverageTest,
  CoverageUnreadScope,
} from "./transport";

// Setup steps link below a connector's main heading.
const setupSections: Record<string, string> = {
  "install-the-app-and-set-the-connection": "github-app-setup",
  "set-up-with-the-script": "google-cloud-setup",
  "create-the-role": "aws-account-setup",
  "azure-devops-permissions-and-scopes": "azure-devops-services-setup",
  "mode-b--scoped-oauth-20-private-app-client_credentials": "pagerduty-setup",
  "datadog-permissions": "datadog-setup",
  "credentials-scopes-and-read-only-verification": "bamboohr-setup",
  "create-the-api-client": "crowdstrike-falcon-setup",
  "narrowest-read-only-role-and-permissions": "tenable-vulnerability-management-setup",
  "microsoft-entra-id-permissions": "microsoft-entra-id-setup",
  "microsoft-intune-permissions": "microsoft-intune-setup",
  "create-the-app-registration-1": "microsoft-defender-for-endpoint-setup",
  "create-the-api-service-app": "okta-setup",
};

export function connectorSetupGuide(anchor?: string | null): Guide {
  if (!anchor) return guide("connector-setup");
  const page = setupSections[anchor] ?? anchor;
  return guide(`connectors/${page}`, anchor === "create-the-app-registration-1" ? "create-the-app-registration" : anchor);
}

/** The guide opened on the connector's own section, or at its top while the guide has none for it. */
export function setupGuide(provider: CoverageConnector["provider"]): Guide {
  return connectorSetupGuide(providerDisplay[provider].setup.guideAnchor);
}

type ConnectorState = {
  /** Why the connection reads as it does, as supporting text. */
  detail?: string;
  /** Why none of the connector's tests counts here, whatever a run recorded; absent when they can. */
  notCounted?: string;
  /** What a test says when this connector has run nothing that was recorded for it. */
  notRun?: string;
};

export const CONNECTOR_STATES: Record<CoverageConnectorState, ConnectorState> = {
  not_set_up: { get notCounted() { return connectorText("connectors.notConnectedYet"); } },
  never_run: {
    get detail() { return connectorText("connectors.noCompleteRunYet"); },
    get notRun() { return connectorText("connectors.connectedNoRuns"); },
  },
  healthy: {},
  degraded: { get detail() { return connectorText("connectors.rateLimitedOrPartlyRead"); } },
  failing: {
    get detail() { return connectorText("connectors.accessRefusedOrUnreachable"); },
    get notCounted() { return connectorText("connectors.needsAttentionSoItsEarlierRunsAre"); },
  },
};

/** Only the setup label changes. A blocked test still has no complete run and covers nothing. */
export function settingsMissing(connector: CoverageConnector) {
  if (connector.state !== "never_run") return false;
  const reasons = connector.tests.flatMap((test) => test.partialReasons);
  return reasons.length > 0 && reasons.every((reason) => reason === "setting_not_set");
}

export function connectionStatus(connector: CoverageConnector) {
  if (settingsMissing(connector)) return { health: "settings_missing" as const, detail: undefined };
  return {
    health: connector.health === "revoked" ? "failing" as const : connector.health,
    detail: CONNECTOR_STATES[connector.state].detail,
  };
}

const PEEK_PREFIX = "connector:";

/** The link to the view, opened on one connector's side panel (legacy external callers). */
export function coverageHref(provider?: CoverageConnector["provider"]) {
  return workspaceHref("connector-coverage", provider ? { connector: provider } : undefined);
}

/** The `peek` URL parameter value naming one connector (`connector:<provider>`). */
export function connectorPeekParam(provider: CoverageConnector["provider"]) {
  return `${PEEK_PREFIX}${provider}`;
}

/** The link to Connector coverage with one connector open in its non-modal peek (`peek=connector:<provider>`). */
export function connectorPeekHref(provider: CoverageConnector["provider"]) {
  return workspaceHref("connector-coverage", { peek: connectorPeekParam(provider) });
}

/** The view-search string opening one connector in its peek (for in-screen navigation). */
export function connectorPeekSearch(provider: CoverageConnector["provider"]) {
  return `?view=connector-coverage&${new URLSearchParams({ peek: connectorPeekParam(provider) }).toString()}`;
}

/**
 * The connector named in the URL: prefers `peek=connector:<id>` (DESIGN.md 1.4, C-3) and stays
 * compatible with legacy `connector=<id>` links. Returns undefined when missing, malformed or
 * ambiguous (more than one connector named).
 */
export function openedConnectorFromSearch(search: string): string | undefined {
  const params = new URLSearchParams(search);
  const peeks = params.getAll("peek");
  const legacy = params.getAll("connector");
  if (peeks.length > 1 || legacy.length > 1) return undefined;
  if (peeks.length === 1) {
    const value = peeks[0]!;
    if (!value.startsWith(PEEK_PREFIX)) return undefined;
    const provider = value.slice(PEEK_PREFIX.length);
    if (!provider) return undefined;
    if (legacy.length === 1 && legacy[0] !== provider) return undefined;
    return provider;
  }
  return legacy.length === 1 ? legacy[0] : undefined;
}

/** `3 of 94`: a count with the total it is part of. */
export function countOf(count: number, total: number) {
  return connectorText("connectors.of", { countText: connectorCount(count), total: connectorCount(total) });
}

/**
 * Why a test does not count here now, or undefined when it does. A connector that needs attention
 * still counts each test whose latest run read its whole scope, and a connected connector whose
 * first run read only part of its scope says why, as any later partial run does.
 */
export function notCountedReason(connector: CoverageConnector, test: CoverageTest) {
  if (test.covers) return undefined;
  if (connector.provider === "people_joins" && connector.state === "not_set_up") {
    return connectorText("connectors.noImports");
  }
  const state = CONNECTOR_STATES[connector.state];
  if (state.notCounted) return state.notCounted;
  if (test.unreadScopes.length > 0) {
    return connectorText("connectors.itsLatestRunDidNotReadIts");
  }
  const reason = partialReadReason(test.partialRunReason, test.partialReasons);
  if (reason) {
    return connectorText("connectors.itsLatestRunDidNotReadItsDetail", { reason: reason });
  }
  if (test.lastCompleteRunAt) {
    const offReason = featureOffReason(test.ruleId);
    if (offReason) return `${offReason}.`;
    return connectorText("connectors.itsLatestRunDidNotReadIts");
  }
  return state.notRun ?? connectorText("connectors.thisTestHasNotCompletedARun");
}

function isMachineScopeName(kind: CoverageScopeKind) {
  return kind === "repository" || kind === "domain";
}

/** Why one configured scope did not read whole, in the product's words. */
export function unreadScopeReason(scope: CoverageUnreadScope): string {
  if (!scope.hasRun) return connectorText("connectors.notRunYet");
  const reason = partialReadReason(scope.runReason, scope.reasons, scope.unsetSettings, scope.overlappingSettings);
  return reason ?? connectorText("connectors.coverageIncomplete");
}

/** Configured scopes a test did not read whole, each named beside its reason. */
export function UnreadScopes({ scopes }: { scopes: readonly CoverageUnreadScope[] }) {
  return (
    <TightStack>
      {scopes.map((scope) => (
        <Text key={scope.targetId} type="supporting">
          {isMachineScopeName(scope.kind)
            ? <MachineText as="span" type="supporting">{scope.targetName}</MachineText>
            : scope.targetName}
          <Text as="span" type="supporting" color="secondary">{`: ${unreadScopeReason(scope)}`}</Text>
        </Text>
      ))}
    </TightStack>
  );
}

/** Requirement codes grouped under the framework that defines them, the codes in monospace. */
export function RequirementCodes({ requirements }: { requirements: CoverageRequirement[] }) {
  return (
    <TightStack>
      {requirementsByFramework(requirements).map((group) => (
        <Mark key={group.key} kind="framework" id={group.framework}>
          <Text>
            <Text as="span" type="supporting" color="secondary">{group.name}</Text>{" "}
            <Text as="span" type="supporting">
              {group.codes.map((requirement, index) => (
                <Fragment key={requirement.identifier}>
                  {index > 0 && ", "}
                  <RequirementCode>{requirement.identifier}</RequirementCode>
                </Fragment>
              ))}
            </Text>
          </Text>
        </Mark>
      ))}
    </TightStack>
  );
}
