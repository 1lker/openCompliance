import { Button } from "@astryxdesign/core/Button";
import { Divider } from "@astryxdesign/core/Divider";
import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import type { WorkspaceAccess } from "../api";
import { providerDisplay } from "../connectors/providerDisplay";
import { testHref } from "../test-catalog/display";
import { DateText } from "../ui/DateText";
import { InfoDrawer } from "../ui/overlay/InfoDrawer";
import { Region } from "../ui/Region";
import { ConnectorHealthText } from "../ui/status/ConnectorHealthText";
import { workspaceHref } from "../routes/paths";
import { lacksViewCapability } from "../workspace-session/capabilities";
import { controlHref } from "../controls/links";
import { COUNTED_TEST } from "./counting";
import { CONNECTOR_STATES, notCountedReason, RequirementCodes, setupGuideHref } from "./display";
import type { CoverageConnector, CoverageTest } from "./transport";

function Controls({ test }: { test: CoverageTest }) {
  if (test.intendedControls.length > 0) {
    return (
      <VStack gap={1} as="ul">
        {test.intendedControls.map((control) => (
          <li key={control.controlId}>
            <Link href={controlHref(control.controlId)} hasUnderline>{control.title}</Link>
          </li>
        ))}
      </VStack>
    );
  }
  if (test.starterControls.length === 0) return <Text color="secondary">No control names this test.</Text>;
  return (
    <Text color="secondary">
      No control names this test yet. Adopt {test.starterControls.map((control) => control.title).join(", ")} on{" "}
      <Link href={workspaceHref("frameworks")} hasUnderline>Frameworks</Link>.
    </Text>
  );
}

function TestCoverage({ connector, test }: { connector: CoverageConnector; test: CoverageTest }) {
  const reason = notCountedReason(connector, test);
  if (reason) return <Text type="supporting" color="secondary">{reason}</Text>;
  return (
    <Text type="supporting" color="secondary">
      {COUNTED_TEST} Last complete run {test.lastCompleteRunAt && <DateText value={test.lastCompleteRunAt} withTime />}.
    </Text>
  );
}

function Test({ connector, test, hasFrameworks }: {
  connector: CoverageConnector;
  test: CoverageTest;
  hasFrameworks: boolean;
}) {
  return (
    <VStack gap={2} as="li">
      <Link href={testHref(test.ruleId)} hasUnderline>{test.title}</Link>
      <Text>{test.checks}</Text>
      <TestCoverage connector={connector} test={test} />
      <MetadataList label={{ position: "top" }}>
        <MetadataListItem label="Supports">
          {test.requirements.length > 0
            ? <RequirementCodes requirements={test.requirements} />
            : <Text color="secondary">{hasFrameworks ? "No requirement of an active framework." : "No framework is active."}</Text>}
        </MetadataListItem>
        <MetadataListItem label="Controls"><Controls test={test} /></MetadataListItem>
      </MetadataList>
    </VStack>
  );
}

/**
 * One connector's tests, the controls that name each and the requirements each supports, and the
 * requirements that stay manual evidence if the connector is never connected.
 */
export default function ConnectorPeek({ access, connector, hasFrameworks, onClose }: {
  access: WorkspaceAccess;
  connector: CoverageConnector;
  hasFrameworks: boolean;
  onClose: () => void;
}) {
  const label = providerDisplay[connector.provider].label;
  const setup = providerDisplay[connector.provider].setup;
  const { health, detail } = CONNECTOR_STATES[connector.state];
  // Program management reads coverage too; only workspace administration opens a connector's
  // screen and Setup check, so only it is offered them.
  const administers = !lacksViewCapability(access, "connectors");
  return (
    <InfoDrawer title={label} mark={{ kind: "connector", id: connector.provider }} subtitle="Connector" isOpen onClose={onClose}
      footer={administers ? <Button label={setup.label} variant="primary" href={setup.href} /> : undefined}>
      <VStack gap={5}>
        <MetadataList label={{ position: "top" }}>
          <MetadataListItem label="Connection"><ConnectorHealthText state={health} reason={detail} /></MetadataListItem>
          <MetadataListItem label="Last complete run">
            {connector.lastCompleteRunAt
              ? <Text><DateText value={connector.lastCompleteRunAt} withTime /></Text>
              : <Text color="secondary">None yet</Text>}
          </MetadataListItem>
        </MetadataList>
        <HStack gap={4} wrap="wrap">
          <Link href={setupGuideHref(connector.provider)} isExternalLink hasUnderline>Setup guide</Link>
          {!lacksViewCapability(access, "setup-check") && <Link href={workspaceHref("setup-check")} hasUnderline>Open Setup check</Link>}
        </HStack>
        <Divider />
        <Region title="Tests" level={3} meta={connector.tests.length === 1 ? "1 test" : `${connector.tests.length} tests`}>
          <VStack gap={5} as="ul">
            {connector.tests.map((test) => (
              <Test key={test.ruleId} connector={connector} test={test} hasFrameworks={hasFrameworks} />
            ))}
          </VStack>
        </Region>
        {hasFrameworks && (
          <Region title="Stays manual without this connector" level={3}
            description="Requirements of your active frameworks that only this connector's tests could cover.">
            {connector.manualWithout.length > 0
              ? <RequirementCodes requirements={connector.manualWithout} />
              : <Text color="secondary">No requirement depends on this connector alone.</Text>}
          </Region>
        )}
      </VStack>
    </InfoDrawer>
  );
}
