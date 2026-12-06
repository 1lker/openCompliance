import { Divider } from "@astryxdesign/core/Divider";
import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { Fragment } from "react";
import type { WorkspaceAccess } from "../api";
import { providerDisplay } from "../connectors/providerDisplay";
import { controlHref } from "../controls/links";
import { workspaceHref } from "../routes/paths";
import { testHref } from "../test-catalog/display";
import { DateText } from "../ui/DateText";
import { Fact } from "../ui/Fact";
import { PeekPanel } from "../ui/overlay/PeekPanel";
import { Region } from "../ui/Region";
import { ConnectorHealthText } from "../ui/status/ConnectorHealthText";
import { lacksViewCapability } from "../workspace-session/capabilities";
import { COUNTED_TEST } from "./counting";
import { CONNECTOR_STATES, notCountedReason, RequirementCodes, setupGuideHref } from "./display";
import type { CoverageConnector, CoverageTest } from "./transport";

function TestControls({ test }: { test: CoverageTest }) {
  if (test.intendedControls.length > 0) {
    return (
      <>
        {test.intendedControls.map((control, index) => (
          <Fragment key={control.controlId}>
            {index > 0 && ", "}
            <Link href={controlHref(control.controlId)} type="inherit" hasUnderline>{control.title}</Link>
          </Fragment>
        ))}
      </>
    );
  }
  if (test.starterControls.length === 0) return <>No control names this test.</>;
  return (
    <>
      No control names this test yet. Adopt {test.starterControls.map((control) => control.title).join(", ")} on{" "}
      <Link href={workspaceHref("frameworks")} type="inherit" hasUnderline>Frameworks</Link>.
    </>
  );
}

function TestCoverage({ connector, test }: { connector: CoverageConnector; test: CoverageTest }) {
  const reason = notCountedReason(connector, test);
  if (reason) return <>{reason}</>;
  return (
    <>
      {COUNTED_TEST} Last complete run {test.lastCompleteRunAt && <DateText value={test.lastCompleteRunAt} withTime />}.
    </>
  );
}

/** One test summary in three layers: title link, supporting facts line (coverage and controls), then supported requirements. */
function Test({ connector, test, hasFrameworks }: {
  connector: CoverageConnector;
  test: CoverageTest;
  hasFrameworks: boolean;
}) {
  return (
    <VStack gap={1.5} as="li">
      <Link href={testHref(test.ruleId)} hasUnderline>{test.title}</Link>
      <Text type="supporting" color="secondary" className="oc-facts-line">
        <Fact><TestCoverage connector={connector} test={test} /></Fact>
        <Fact><TestControls test={test} /></Fact>
      </Text>
      {test.requirements.length > 0 ? (
        <RequirementCodes requirements={test.requirements} />
      ) : (
        <Text type="supporting" color="secondary">
          {hasFrameworks ? "No requirement of an active framework." : "No framework is active."}
        </Text>
      )}
    </VStack>
  );
}

/**
 * Non-modal peek for one connector: its health, what it reads, its setup links, its tests in three
 * layers each, and the requirements that stay manual without it. Footer link opens its connection page.
 */
export default function ConnectorPeek({ access, connector, hasFrameworks, isNarrow = false, onClose, onPrevious, onNext, hasNavigation }: {
  access: WorkspaceAccess;
  connector: CoverageConnector;
  hasFrameworks: boolean;
  isNarrow?: boolean;
  onClose: () => void;
  onPrevious?: () => void;
  onNext?: () => void;
  hasNavigation?: boolean;
}) {
  const { label, resources, setup } = providerDisplay[connector.provider];
  const { health, detail } = CONNECTOR_STATES[connector.state];
  // Program management reads coverage too; only workspace administration opens a connector's
  // screen and Setup check, so only it is offered them.
  const administers = !lacksViewCapability(access, "connectors");
  return (
    <PeekPanel
      title={label}
      mark={{ kind: "connector", id: connector.provider }}
      subtitle="Connector"
      isOpen
      onClose={onClose}
      onPrevious={onPrevious}
      onNext={onNext}
      hasNavigation={hasNavigation}
      footer={administers ? <Link href={setup.href} hasUnderline>Open connection</Link> : undefined}
    >
      <VStack gap={5}>
        <MetadataList orientation="vertical" label={{ position: isNarrow ? "top" : "start" }}>
          <MetadataListItem label="Connection">
            <ConnectorHealthText state={health} reason={detail} />
          </MetadataListItem>
          <MetadataListItem label="Reads">
            <Text>{resources}</Text>
          </MetadataListItem>
          <MetadataListItem label="Last complete run">
            {connector.lastCompleteRunAt
              ? <Text><DateText value={connector.lastCompleteRunAt} withTime /></Text>
              : <Text color="secondary">None yet</Text>}
          </MetadataListItem>
          <MetadataListItem label="Setup">
            <HStack gap={3} wrap="wrap">
              <Link href={setupGuideHref(connector.provider)} isExternalLink hasUnderline>Setup guide</Link>
              {!lacksViewCapability(access, "setup-check") && (
                <Link href={workspaceHref("setup-check")} hasUnderline>Open Setup check</Link>
              )}
            </HStack>
          </MetadataListItem>
        </MetadataList>
        <Divider />
        <Region title="Tests" level={3} meta={connector.tests.length === 1 ? "1 test" : `${connector.tests.length} tests`}>
          <VStack gap={4} as="ul">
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
    </PeekPanel>
  );
}
