import { Link } from "@astryxdesign/core/Link";
import { Text } from "@astryxdesign/core/Text";
import { useCallback } from "react";
import type { WorkspaceAccess } from "../api";
import { providerDisplay } from "../connectors/providerDisplay";
import { ApiError } from "../shared/apiError";
import { DividerRows, Region, TightStack } from "../ui/layout";
import { Mark } from "../ui/marks/Mark";
import { CONNECTOR_HEALTH_FORMS, type ConnectionHealthState } from "../ui/status/ConnectorHealthText";
import { formOf, StatusMark } from "../ui/status/StatusMark";
import { NO_AUTOMATED_TEST } from "./counting";
import { CONNECTOR_STATES, coverageHref } from "./display";
import type { CoverageConnector, CoverageTest } from "./transport";
import { useConnectorCoverage } from "./useConnectorCoverage";

type Tester = { connector: CoverageConnector; test: CoverageTest };

/**
 * Connection health drawn at supporting size for a test entry's supporting line.
 * Reads forms and labels directly from `CONNECTOR_HEALTH_FORMS` so plain `Not connected` and
 * warning/error `Needs attention` stay in one vocabulary with `ConnectorHealthText`.
 */
function SupportingConnectionHealth({ state, reason }: { state: ConnectionHealthState; reason?: string }) {
  const { label, form } = formOf(CONNECTOR_HEALTH_FORMS, state);
  return <StatusMark form={form} label={label} detail={reason} size="supporting" />;
}

/**
 * The connectors whose tests map directly to one requirement of a shipped framework, each with its
 * connection, or the plain fact that the requirement has no automated test yet.
 */
export default function RequirementConnectors({ access, framework, edition, identifier, onAccessChange }: {
  access: WorkspaceAccess;
  framework: string;
  edition: string;
  identifier: string;
  onAccessChange: (error?: ApiError) => void;
}) {
  // Only a session that ended or lost its role is the workspace's business; a coverage that cannot be
  // read leaves the requirement without this section.
  const accessFailure = useCallback((failure: unknown) => {
    if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) onAccessChange(failure);
  }, [onAccessChange]);
  const { coverage } = useConnectorCoverage(access, accessFailure);
  if (!coverage) return null;
  const testers: Tester[] = coverage.connectors.flatMap((connector) => connector.tests
    .filter((test) => test.requirements.some((requirement) => requirement.framework === framework
      && requirement.edition === edition && requirement.identifier === identifier))
    .map((test) => ({ connector, test })));
  return (
    <Region title="Automated tests" level={3} headingId="framework-tested-by-heading">
      {testers.length === 0 ? (
        <Text color="secondary">{NO_AUTOMATED_TEST}, so it stays manual evidence.</Text>
      ) : (
        <DividerRows kind="log">
          {testers.map(({ connector, test }) => {
            const { health, detail } = CONNECTOR_STATES[connector.state];
            return (
              <TightStack key={test.ruleId}>
                <Mark kind="connector" id={connector.provider}>
                  <Text>
                    <Link href={coverageHref(connector.provider)} hasUnderline>{providerDisplay[connector.provider].label}</Link>
                    {" · "}{test.title}
                  </Text>
                </Mark>
                <SupportingConnectionHealth state={health} reason={detail} />
              </TightStack>
            );
          })}
        </DividerRows>
      )}
    </Region>
  );
}
