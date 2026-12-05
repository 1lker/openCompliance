import { Code } from "@astryxdesign/core/Code";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { providerDisplay } from "../connectors/providerDisplay";
import { partialReadReason, requirementsByFramework } from "../test-catalog/display";
import { Mark } from "../ui/marks/Mark";
import type { ConnectionHealthState } from "../ui/status/ConnectorHealthText";
import { workspaceHref } from "../routes/paths";
import type { CoverageConnector, CoverageConnectorState, CoverageRequirement, CoverageTest } from "./transport";

/** The connector setup guide in the repository: the steps to connect each connector, step by step. */
export const CONNECTOR_SETUP_GUIDE_URL = "https://github.com/1lker/openCompliance/blob/main/docs/connector-setup.md";

/** The guide opened on the connector's own section, or at its top while the guide has none for it. */
export function setupGuideHref(provider: CoverageConnector["provider"]) {
  const anchor = providerDisplay[provider].setup.guideAnchor;
  return anchor ? `${CONNECTOR_SETUP_GUIDE_URL}#${anchor}` : CONNECTOR_SETUP_GUIDE_URL;
}

type ConnectorState = {
  /** The connection fact, drawn by the connection health family. */
  health: ConnectionHealthState;
  /** Why the connection reads as it does, as supporting text. */
  detail?: string;
  /** Why none of the connector's tests counts here, whatever a run recorded; absent when they can. */
  notCounted?: string;
  /** What a test says when this connector has run nothing that was recorded for it. */
  notRun?: string;
};

export const CONNECTOR_STATES: Record<CoverageConnectorState, ConnectorState> = {
  not_set_up: { health: "not_configured", notCounted: "Not connected, so none of its tests has run yet." },
  never_run: {
    health: "configured", detail: "No complete run yet",
    notRun: "Connected, and none of its tests has completed a run yet.",
  },
  healthy: { health: "verified" },
  degraded: { health: "degraded", detail: "Rate limited or partly read" },
  failing: {
    health: "failing", detail: "Access refused or unreachable",
    notCounted: "Needs attention, so its earlier runs are not counted.",
  },
};

/** The link to the view, opened on one connector's side panel. */
export function coverageHref(provider?: CoverageConnector["provider"]) {
  return workspaceHref("connector-coverage", provider ? { connector: provider } : undefined);
}

/** `3 of 94`: a count with the total it is part of. */
export function countOf(count: number, total: number) {
  return `${count} of ${total}`;
}

/**
 * Why a test does not count here now, or undefined when it does. A connector that needs attention
 * still counts each test whose latest run read its whole scope, and a connected connector whose
 * first run read only part of its scope says why, as any later partial run does.
 */
export function notCountedReason(connector: CoverageConnector, test: CoverageTest) {
  if (test.covers) return undefined;
  const state = CONNECTOR_STATES[connector.state];
  if (state.notCounted) return state.notCounted;
  const reason = partialReadReason(test.partialRunReason, test.partialReasons);
  if (reason || test.lastCompleteRunAt) {
    return `Its latest run did not read its whole scope${reason ? `: ${reason}` : "."}`;
  }
  return state.notRun ?? "This test has not completed a run yet.";
}

/** Requirement codes grouped under the framework that defines them, the codes in monospace. */
export function RequirementCodes({ requirements }: { requirements: CoverageRequirement[] }) {
  return (
    <VStack gap={1}>
      {requirementsByFramework(requirements).map((group) => (
        <Mark key={group.key} kind="framework" id={group.framework}>
          <Text>
            <Text as="span" type="supporting" color="secondary">{group.name}</Text>{" "}
            {group.codes.map((requirement, index) => (
              <span key={requirement.identifier}>
                {index > 0 && ", "}
                <Code size="inherit">{requirement.identifier}</Code>
              </span>
            ))}
          </Text>
        </Mark>
      ))}
    </VStack>
  );
}
