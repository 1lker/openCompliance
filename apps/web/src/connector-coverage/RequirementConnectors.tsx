import { Heading } from "@astryxdesign/core/Heading";
import { Link } from "@astryxdesign/core/Link";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { providerDisplay } from "../connectors/providerDisplay";
import { Mark } from "../ui/marks/Mark";
import { ConnectorHealthText } from "../ui/status/ConnectorHealthText";
import { NO_AUTOMATED_TEST } from "./counting";
import { CONNECTOR_STATES, coverageHref } from "./display";
import type { CoverageConnector, CoverageTest } from "./transport";
import { useConnectorCoverage } from "./useConnectorCoverage";

type Tester = { connector: CoverageConnector; test: CoverageTest };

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
    <VStack as="section" gap={2} aria-labelledby="framework-tested-by-heading">
      <Heading id="framework-tested-by-heading" level={4}>Automated tests</Heading>
      {testers.length === 0 ? (
        <Text type="supporting" color="secondary">{NO_AUTOMATED_TEST}, so it stays manual evidence.</Text>
      ) : (
        <VStack gap={3} as="ul">
          {testers.map(({ connector, test }) => {
            const { health, detail } = CONNECTOR_STATES[connector.state];
            return (
              <VStack gap={1} as="li" key={test.ruleId}>
                <Mark kind="connector" id={connector.provider}>
                  <Text>
                    <Link href={coverageHref(connector.provider)} hasUnderline>{providerDisplay[connector.provider].label}</Link>
                    {" · "}{test.title}
                  </Text>
                </Mark>
                <ConnectorHealthText state={health} reason={detail} />
              </VStack>
            );
          })}
        </VStack>
      )}
    </VStack>
  );
}
