import { Code } from "@astryxdesign/core/Code";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { requirementsByFramework } from "../test-catalog/display";
import type { ConnectionHealthState } from "../ui/status/ConnectorHealthText";
import { workspaceHref } from "../routes/paths";
import type { CoverageConnector, CoverageConnectorState, CoverageRequirement } from "./transport";

/** The connector setup guide in the repository: the steps to connect each connector, step by step. */
export const CONNECTOR_SETUP_GUIDE_URL = "https://github.com/1lker/openCompliance/blob/main/docs/connector-setup.md";

type ConnectorState = {
  /** The connection fact, drawn by the connection health family. */
  health: ConnectionHealthState;
  /** Why the connection reads as it does, as supporting text. */
  detail?: string;
  /** Why none of the connector's tests counts as coverage yet; absent when they can. */
  notCounted?: string;
};

export const CONNECTOR_STATES: Record<CoverageConnectorState, ConnectorState> = {
  not_set_up: { health: "not_configured", notCounted: "Not connected, so nothing it would test is covered yet." },
  never_run: {
    health: "configured", detail: "No complete run yet",
    notCounted: "Connected, and none of its tests has completed a run yet.",
  },
  healthy: { health: "verified" },
  degraded: {
    health: "degraded", detail: "Rate limited or partly read",
    notCounted: "Needs attention, so its earlier runs are not counted.",
  },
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

/** Why a test does not count as coverage now, or undefined when it does. */
export function notCountedReason(connector: CoverageConnector, covers: boolean) {
  if (covers) return undefined;
  return CONNECTOR_STATES[connector.state].notCounted ?? "This test has not completed a run yet.";
}

/** Requirement codes grouped under the framework that defines them, the codes in monospace. */
export function RequirementCodes({ requirements }: { requirements: CoverageRequirement[] }) {
  return (
    <VStack gap={1}>
      {requirementsByFramework(requirements).map((group) => (
        <Text key={group.key}>
          <Text as="span" type="supporting" color="secondary">{group.name}</Text>{" "}
          {group.codes.map((requirement, index) => (
            <span key={requirement.identifier}>
              {index > 0 && ", "}
              <Code size="inherit">{requirement.identifier}</Code>
            </span>
          ))}
        </Text>
      ))}
    </VStack>
  );
}
