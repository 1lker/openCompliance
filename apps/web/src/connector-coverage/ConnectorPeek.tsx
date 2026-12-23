import { Trans, useTranslation } from "react-i18next";
import { connectorCount, connectorText } from "../connectors/connectorText";
import { testTitle } from "../i18n/testTitles";
import { Button } from "@astryxdesign/core/Button";
import { Link } from "@astryxdesign/core/Link";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import type { ReactNode } from "react";
import type { WorkspaceAccess } from "../api";
import { providerDisplay } from "../connectors/providerDisplay";
import { controlHref } from "../controls/links";
import { workspaceHref } from "../routes/paths";
import { serverHealthHref } from "../settings/links";
import { testHref } from "../test-catalog/display";
import { titleWithoutProvider } from "../connectors/catalogueRow";
import { DateText } from "../ui/DateText";
import { CommaList, DividerRows, Facts, InlineFacts, InlineRow, ItemLines, TightStack } from "../ui/layout";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { PeekPanel } from "../ui/overlay/PeekPanel";
import { ConnectorHealthText } from "../ui/status/ConnectorHealthText";
import { lacksViewCapability } from "../workspace-session/capabilities";
import { countedTest } from "./counting";
import { CONNECTOR_STATES, connectionStatus, settingsMissing, notCountedReason, RequirementCodes, setupGuide, UnreadScopes } from "./display";
import type { CoverageConnector, CoverageTest } from "./transport";
import { TextLink } from "../ui/layout/TextLink";

function TestControls({ test }: { test: CoverageTest }) {
  const { t } = useTranslation("evidence-connectors");
  if (test.intendedControls.length > 0) {
    return (
      <CommaList>
        {test.intendedControls.map((control) => (
          <TextLink key={control.controlId} href={controlHref(control.controlId)} type="inherit">{control.title}</TextLink>
        ))}
      </CommaList>
    );
  }
  if (test.starterControls.length === 0) return <>{t("connectors.noControlNamesThisTest")}</>;
  return (
    <>
      <Trans ns="evidence-connectors" i18nKey="connectors.adoptControls"
        values={{ controls: test.starterControls.map((control) => control.title).join(", ") }}
        components={{ frameworks: <TextLink href={workspaceHref("frameworks")} type="inherit">{t("connectors.frameworks")}</TextLink> }} />
    </>
  );
}

function TestCoverage({ connector, test }: { connector: CoverageConnector; test: CoverageTest }) {
  const { t } = useTranslation("evidence-connectors");
  const reason = notCountedReason(connector, test);
  if (reason) return <>{reason}</>;
  return (
    <>
      {countedTest()} {t("connectors.lastCompleteRun")} {test.lastCompleteRunAt && <DateText value={test.lastCompleteRunAt} withTime />}.
    </>
  );
}

/** The requirements a test supports, or that it supports none, unless the panel says so once above because none does. */
function TestRequirements({ test, hasFrameworks, isSaidAbove }: { test: CoverageTest; hasFrameworks: boolean; isSaidAbove: boolean }) {
  const { t } = useTranslation("evidence-connectors");
  if (test.requirements.length > 0) return <RequirementCodes requirements={test.requirements} />;
  if (isSaidAbove) return null;
  return (
    <Text type="supporting" color="secondary">
      {hasFrameworks ? t("connectors.noRequirementOfAnActiveFramework") : t("connectors.noFrameworkIsActive")}
    </Text>
  );
}

/** Said once above the tests when none of them supports a requirement of an active framework (or no framework is active). */
function noRequirementSummary(connector: CoverageConnector, hasFrameworks: boolean): string | undefined {
  if (connector.tests.length === 0 || connector.tests.some((test) => test.requirements.length > 0)) return undefined;
  return hasFrameworks ? connectorText("connectors.noRequirementOfAnActiveFramework") : connectorText("connectors.noFrameworkIsActive");
}

/**
 * Why none of a connector's tests counts, when every test shares one reason (a connector that is not set up, needs
 * attention, or has not completed a run). The panel says it once above the tests, and the rows leave it out.
 */
function reasonForAllTests(connector: CoverageConnector): string | undefined {
  if (connector.tests.length < 2) return undefined;
  const reasons = new Set(connector.tests.map((test) => notCountedReason(connector, test)));
  const [only] = reasons;
  return reasons.size === 1 ? only : undefined;
}

/** Whether no control, and no starter control to adopt, names the test. */
function namedByNoControl(test: CoverageTest): boolean {
  return test.intendedControls.length === 0 && test.starterControls.length === 0;
}

/**
 * When two or more of a connector's tests are named by no control, the panel says so once above the tests
 * ("No control names 70 of these 78 tests.") and those rows leave the sentence out; a row with controls, or with
 * starter controls to adopt, still says so.
 */
function noControlSummary(connector: CoverageConnector): string | undefined {
  const count = connector.tests.filter(namedByNoControl).length;
  if (count < 2) return undefined;
  const total = connector.tests.length;
  return count === total
    ? connectorText("connectors.noControlNamesTheseTests")
    : connectorText("connectors.noControlNamesOfTheseTestsThe", { unmapped: connectorCount(count), total: connectorCount(total) });
}

/**
 * One test summary in three ItemLines layers: lead title link, supporting coverage (with unread
 * scopes directly under partial coverage), and body mapping (controls and supported requirements).
 */
function Test({ connector, test, hasFrameworks, reasonShownAbove, controlsShownAbove, requirementsShownAbove }: {
  connector: CoverageConnector;
  test: CoverageTest;
  hasFrameworks: boolean;
  /** The panel already says, once, that none of the tests supports a requirement. */
  requirementsShownAbove: boolean;
  /** The panel already says, once, why none of the connector's tests counts, so the row does not repeat it. */
  reasonShownAbove: boolean;
  /** The panel already says, once, which of the connector's tests no control names. */
  controlsShownAbove: boolean;
}) {
  const omitControls = controlsShownAbove && namedByNoControl(test);
  const controls = omitControls ? [] : [<TestControls test={test} />];
  const showUnreadScopes = !test.covers
    && !CONNECTOR_STATES[connector.state].notCounted
    && test.unreadScopes.length > 0;
  return (
    <ItemLines
      lead={<Link href={testHref(test.ruleId)}>{titleWithoutProvider(testTitle(test.title), providerDisplay[connector.provider].label)}</Link>}
      supporting={showUnreadScopes ? (
        <TightStack>
          {!reasonShownAbove && (
            <Text type="supporting" color="secondary">
              <TestCoverage connector={connector} test={test} />
            </Text>
          )}
          <UnreadScopes scopes={test.unreadScopes} ruleId={test.ruleId} />
        </TightStack>
      ) : (
        <InlineFacts
          items={reasonShownAbove
            ? controls
            : [<TestCoverage connector={connector} test={test} />, ...controls]}
        />
      )}
      body={showUnreadScopes ? (
        <TightStack>
          {!omitControls && (
            <Text type="supporting" color="secondary">
              <TestControls test={test} />
            </Text>
          )}
          <TestRequirements test={test} hasFrameworks={hasFrameworks} isSaidAbove={requirementsShownAbove} />
        </TightStack>
      ) : (
        <TestRequirements test={test} hasFrameworks={hasFrameworks} isSaidAbove={requirementsShownAbove} />
      )}
    />
  );
}

/**
 * Non-modal peek for one connector: its health, what it reads, its setup links, its tests in three
 * layers each, and the requirements that stay manual without it. The footer button opens its connection page.
 */
export default function ConnectorPeek({ access, connector, hasFrameworks, onClose, onPrevious, onNext, hasNavigation, runFacts }: {
  access: WorkspaceAccess;
  connector: CoverageConnector;
  hasFrameworks: boolean;
  onClose: () => void;
  onPrevious?: () => void;
  onNext?: () => void;
  hasNavigation?: boolean;
  /** Facts the opener knows besides coverage (Connectors: the next run and the secret reference), after the last complete run. */
  runFacts?: ReactNode;
}) {
  const { t } = useTranslation("evidence-connectors");
  const { t: shell } = useTranslation("shell-home");
  const { label, resources, setup } = providerDisplay[connector.provider];
  const { health, detail } = connectionStatus(connector);
  // Program management reads coverage too; only workspace administration opens a connector's
  // screen and Workspace settings, so only it is offered them.
  const administers = !lacksViewCapability(access, "connectors");
  const sharedReason = reasonForAllTests(connector);
  // A connector that has not completed a run says so in its Connection fact; the tests do not say it again.
  const reasonAbove = sharedReason === CONNECTOR_STATES[connector.state].notRun && detail !== undefined ? undefined : sharedReason;
  const noControl = noControlSummary(connector);
  const noRequirement = noRequirementSummary(connector, hasFrameworks);
  return (
    <PeekPanel
      title={label}
      mark={{ kind: "connector", id: connector.provider }}
      subtitle={t("connectors.connector")}
      isOpen
      onClose={onClose}
      onPrevious={onPrevious}
      onNext={onNext}
      hasNavigation={hasNavigation}
      focusKey={connector.provider}
      footer={administers && setup.href !== null ? <Button label={t("connectors.openConnection")} variant="secondary" href={setup.href} /> : undefined}
    >
      <Facts placement="peek">
        <MetadataListItem label={t("connectors.connection")}>
          <ConnectorHealthText state={health} reason={detail} settingsMissing={settingsMissing(connector)} />
        </MetadataListItem>
        <MetadataListItem label={t("connectors.reads")}>
          <Text>{resources}</Text>
        </MetadataListItem>
        {/* No complete run is already said by the Connection fact of a connector that has not run. */}
        {(connector.lastCompleteRunAt || connector.state !== "never_run") && (
          <MetadataListItem label={t("connectors.lastCompleteRun")}>
            {connector.lastCompleteRunAt
              ? <Text><DateText value={connector.lastCompleteRunAt} withTime /></Text>
              : <Text color="secondary">{t("connectors.noRuns")}</Text>}
          </MetadataListItem>
        )}
        {runFacts}
        <MetadataListItem label={t("connectors.setup")}>
          <InlineRow>
            <Link href={setupGuide(connector.provider).site} isExternalLink>{t("connectors.setupGuide")}</Link>
            <Link href={setupGuide(connector.provider).source} isExternalLink>{shell("states.guideOnGitHub")}</Link>
            {!lacksViewCapability(access, "setup-check") && (
              <Link href={serverHealthHref}>{t("connectors.openWorkspaceSettings")}</Link>
            )}
          </InlineRow>
        </MetadataListItem>
      </Facts>
      <PeekBlock
        title={t("connectors.testsDetail")}
        actions={(
          <Text type="supporting" color="secondary" hasTabularNumbers>
            {connectorCount(connector.tests.length)}
          </Text>
        )}
      >
        {reasonAbove && <Text color="secondary">{reasonAbove}</Text>}
        {noControl && <Text color="secondary">{noControl}</Text>}
        {noRequirement && <Text color="secondary">{noRequirement}</Text>}
        <DividerRows>
          {connector.tests.map((test) => (
            <Test
              key={test.ruleId}
              connector={connector}
              test={test}
              hasFrameworks={hasFrameworks}
              reasonShownAbove={sharedReason !== undefined}
              requirementsShownAbove={noRequirement !== undefined}
              controlsShownAbove={noControl !== undefined}
            />
          ))}
        </DividerRows>
      </PeekBlock>
      {hasFrameworks && (
        <PeekBlock title={t("connectors.staysManualWithoutThisConnector")}>
          {connector.manualWithout.length > 0
            ? <RequirementCodes requirements={connector.manualWithout} />
            : <Text color="secondary">{t("connectors.noRequirementDependsOnThisConnectorAlone")}</Text>}
        </PeekBlock>
      )}
    </PeekPanel>
  );
}
