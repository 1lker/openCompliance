import { connectorText } from "../connectors/connectorText";
import { useTranslation } from "react-i18next";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState as AstryxEmptyState } from "@astryxdesign/core/EmptyState";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { CONNECTOR_SETUP_GUIDE_URL } from "../connector-coverage/display";
import { useWorkspaceRoute } from "../routes/workspaceRouteContext";
import { featureOffReason } from "../test-catalog/display";
import { useIsNarrow } from "../ui/breakpoints";
import { DateText } from "../ui/DateText";
import { Actions, ContentStack, EmptyState, InlineRow, MachineText, PageFailure, Region, RegisterTable, TightStack } from "../ui/layout";
import { InfoDrawer } from "../ui/overlay/InfoDrawer";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { evidenceHref } from "../WorkspaceOverview";
import {
  installationUrl,
  permissionName,
  tally,
  type CoverageReason,
  type MissingPermission,
  type SettingsReport,
  type SettingsTest,
  type TestTarget,
} from "./testResults";
import type { SettingsTests as SettingsTestsHook } from "./useSettingsTests";
import { TextLink } from "../ui/layout/TextLink";
import { ActionLink } from "../ui/layout/ActionLink";

/** The setup guide section describing how to update a self-hosted GitHub App's permissions and accept the request. */
export const GITHUB_PERMISSIONS_GUIDE_URL = `${CONNECTOR_SETUP_GUIDE_URL}#install-the-app-and-set-the-connection`;

/** The search parameter that holds the repository whose tests are open in the side panel. */
const OPEN_TESTS_PARAM = "tests";

/** The screen's search with the side panel open on one repository, or closed. */
function withOpenTests(search: string, targetId: string | undefined): string {
  const params = new URLSearchParams(search);
  if (targetId) params.set(OPEN_TESTS_PARAM, targetId);
  else params.delete(OPEN_TESTS_PARAM);
  return `?${params.toString()}`;
}

const reasonText: Record<CoverageReason, string> = {
  get missing_permission() { return connectorText("providers.github.githubRefusedTheRead"); },
  get pagination_gap() { return connectorText("providers.github.githubDidNotReturnEveryPage"); },
  get rate_limit() { return connectorText("providers.github.githubLimitedRequests"); },
  get source_unavailable() { return connectorText("providers.github.githubCouldNotBeReadOrDidNot"); },
  get out_of_licence() { return connectorText("providers.github.theSettingIsNotAvailableOnThePlan"); },
  get unconfirmed_roster() { return connectorText("providers.github.aRosterDifferenceIsNotYetDecided"); },
  get setting_not_set() { return connectorText("providers.github.aTestSettingIsNotSetSetIt"); },
  get overlapping_settings() { return connectorText("providers.github.testSettingsOverlapMakeThemDisjointOnThis"); },
};

/** Why a result is insufficient, in the words the person acts on. */
function TestGap({ test }: { test: SettingsTest }) {
  if (test.missingPermissions.length > 0) {
    return (
      <Text color="secondary">
        {connectorText("providers.github.acceptPermissions", { permissions: test.missingPermissions.map(permissionName).join(connectorText("providers.github.andJoin")) })}
      </Text>
    );
  }
  // A refused read that names no permission (a 403 for a setting the plan lacks) still says why.
  const reason = test.coverageReasons.find((item) => item !== "missing_permission") ?? test.coverageReasons[0];
  if (reason) return <Text color="secondary">{reasonText[reason]}</Text>;
  const offReason = test.outcome === "insufficient_evidence" && test.coverage === "complete"
    ? featureOffReason(test.ruleId)
    : undefined;
  return offReason ? <Text color="secondary">{`${offReason}.`}</Text> : null;
}

function TestRow({ test }: { test: SettingsTest }) {
  const { t: tProvider } = useTranslation("evidence-connectors");
  return (
    <TightStack>
      <Text weight="semibold">{test.title}</Text>
      <InlineRow>
        <CheckResultBadge result={test.outcome} />
        <Text type="supporting">{tProvider("providers.common.checked")} <DateText value={test.checkedAt} withTime /></Text>
      </InlineRow>
      <TestGap test={test} />
      <InlineRow>
        <ActionLink isFlush href={evidenceHref(test.checkId)} label={tProvider("providers.common.openCheck2")} aria-label={tProvider("providers.github.openTheCheck", { v0: test.title })} />
      </InlineRow>
    </TightStack>
  );
}

/** The outcome counts of one repository, most urgent first; never a percentage. */
function Summary({ tests }: { tests: SettingsTest[] }) {
  const { t: tProvider } = useTranslation("evidence-connectors");
  if (tests.length === 0) return <Text type="supporting">{tProvider("providers.common.notRunYet")}</Text>;
  return (
    <InlineRow>
      {tally(tests).map(({ outcome, count }) => (
        <InlineRow key={outcome}>
          <CheckResultBadge result={outcome} />
          <Text hasTabularNumbers>{count}</Text>
        </InlineRow>
      ))}
    </InlineRow>
  );
}

function RepositoryTests({ repositories, onOpen }: { repositories: TestTarget[]; onOpen: (target: TestTarget) => void }) {
  const { t: tProvider } = useTranslation("evidence-connectors");
  const name = (target: TestTarget) => <MachineText>{target.name}</MachineText>;
  const open = (target: TestTarget) => (
    <Button label={tProvider("providers.github.viewTests")} aria-label={tProvider("providers.github.viewTestsFor", { v0: target.name })} variant="ghost"
      isDisabled={target.tests.length === 0} onClick={() => onOpen(target)} />
  );
  const latest = (target: TestTarget) => {
    const times = target.tests.map((test) => test.checkedAt).sort();
    const last = times[times.length - 1];
    return last ? <DateText value={last} withTime /> : <Text type="supporting">{tProvider("providers.common.notRunYet")}</Text>;
  };
  const narrowColumns: TableColumn<TestTarget>[] = [{
    key: "repository",
    header: tProvider("providers.common.repository"),
    width: proportional(1),
    renderCell: (target) => (
      <TightStack>
        {name(target)}
        <Summary tests={target.tests} />
        <Actions stretchBelow="narrow">{open(target)}</Actions>
      </TightStack>
    ),
  }];
  const columns: TableColumn<TestTarget>[] = [
    { key: "repository", header: tProvider("providers.common.repository"), width: proportional(1.2), renderCell: name },
    { key: "results", header: tProvider("providers.github.results"), width: proportional(1.5),
      renderCell: (target) => <Summary tests={target.tests} /> },
    { key: "checked", header: tProvider("providers.github.lastChecked"), width: proportional(1), renderCell: latest },
    { key: "actions", header: tProvider("providers.common.actions"), width: proportional(0.75), align: "end", renderCell: (target) => open(target) },
  ];
  return (
    <RegisterTable
      kind="log"
      aria-label={tProvider("providers.github.repositoryTests")}
      data={repositories}
      idKey="targetId"
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}

function PermissionsBanner({ report, missing }: { report: SettingsReport; missing: MissingPermission[] }) {
  const { t: tProvider } = useTranslation("evidence-connectors");
  // On a narrow screen the action goes under the text at full width, so the text keeps the banner's width.
  const isNarrow = useIsNarrow();
  const action = (
    <Button
      label={tProvider("providers.github.openGitHub")}
      variant="secondary"
      href={installationUrl(report)}
    />
  );
  return (
    <Banner
      status="warning"
      title={tProvider("providers.github.updateAndAcceptTheNewPermissionsInGitHub")}
      description={
        <TightStack>
          {missing.map((item) => (
            <Text key={item.permission} as="p">
              {connectorText("providers.github.permissionsNeeded", { permission: permissionName(item.permission), tests: item.tests.join(", ") })}
            </Text>
          ))}
          <Text as="p">
            {tProvider("providers.github.value1ForASelfHostedGitHubAppUpdate")}
          </Text>
          <Text as="p">
            {tProvider("providers.github.value2ThenHaveAnOrganizationOwnerOpenThe")}{" "}
            <TextLink href={GITHUB_PERMISSIONS_GUIDE_URL} isExternalLink color="inherit">
              {tProvider("providers.github.setupGuide")}
            </TextLink>
          </Text>
          {isNarrow && <Actions stretchBelow="narrow">{action}</Actions>}
        </TightStack>
      }
      endContent={isNarrow ? undefined : action}
    />
  );
}

/** The side panel for one repository's settings tests, mounted in the page's `overlays` slot. */
export function SettingsTestsDrawer({ tests }: { tests: SettingsTestsHook }) {
  const { t: tProvider } = useTranslation("evidence-connectors");
  const { search, onNavigateSearch } = useWorkspaceRoute();
  const open = new URLSearchParams(search).get(OPEN_TESTS_PARAM) ?? undefined;
  const setOpen = (targetId: string | undefined) => onNavigateSearch(withOpenTests(search, targetId));
  const report = tests.state.kind === "ready" ? tests.state.report : undefined;
  const target = report?.repositories.find((item) => item.targetId === open);
  if (!target) return null;
  return (
    <InfoDrawer title={target.name} subtitle={tProvider("providers.github.repositorySettingsTests")} isOpen onClose={() => setOpen(undefined)}>
      {target.tests.map((test) => <TestRow key={test.ruleId} test={test} />)}
    </InfoDrawer>
  );
}

/**
 * The settings tests of every selected repository (branch protection, reviews, status checks, code owners,
 * Dependabot alerts, secret scanning, code scanning) and of the organization, each with its latest result. A repository's
 * tests open in a side panel; a permission the installation has not accepted is named with the step to take.
 */
export default function SettingsTests({ tests, blocked = false }: { tests: SettingsTestsHook; blocked?: boolean }) {
  const { t: tProvider } = useTranslation("evidence-connectors");
  const { search, onNavigateSearch } = useWorkspaceRoute();
  const setOpen = (targetId: string | undefined) => onNavigateSearch(withOpenTests(search, targetId));
  const { state, running, reload, run } = tests;
  const report = state.kind === "ready" ? state.report : undefined;
  return (
    <>
      <Region
        title={tProvider("providers.github.repositorySettingsTests")}
        meta={report?.lastRunAt ? <>{tProvider("providers.github.lastRun")} <DateText value={report.lastRunAt} withTime /></> : undefined}
        description={tProvider("providers.github.branchProtectionRequiredReviewsAndStatusChecksCode")}
        actions={(
          <Button
            label={tProvider("providers.github.runTests")}
            variant="secondary"
            isLoading={running}
            isDisabled={blocked || state.kind !== "ready" || report?.repositories.length === 0}
            onClick={() => void run()}
          />
        )}
      >
        {state.kind === "loading" && <RegionSkeleton label={tProvider("providers.github.loadingRepositorySettingsTests")} />}
        {state.kind === "error" && (
          <PageFailure kind="load" title={tProvider("providers.github.couldNotLoadTheTestResults")} onRetry={reload} />
        )}
        {state.kind === "unavailable" && (
          <AstryxEmptyState isCompact headingLevel={3} title={tProvider("providers.github.githubConnectionRequired")}
            description={tProvider("providers.github.configureAGitHubAppInstallationOnThisServer2")} />
        )}
        {report && report.missingPermissions.length > 0 && (
          <PermissionsBanner report={report} missing={report.missingPermissions} />
        )}
        {report && (report.repositories.length > 0
          ? (
            <RepositoryTests repositories={report.repositories} onOpen={(item) => setOpen(item.targetId)} />
          )
          : (
            <EmptyState
              variant="first-use"
              placement="region"
              hint={tProvider("providers.github.selectRepositoriesAboveTheirSettingsAreTestedOn")}
            >
              {tProvider("providers.github.noRepositorySelected")}
            </EmptyState>
          ))}
      </Region>
      {report && (
        <Region
          title={tProvider("providers.github.organizationTests")}
          meta={report.organization ? <MachineText as="span" type="supporting" color="secondary">{report.organization.name}</MachineText> : undefined}
          description={tProvider("providers.github.settingsOfTheGitHubOrganizationTheAppIs")}
        >
          {report.organization && report.organization.tests.length > 0
            ? (
              <ContentStack>
                {report.organization.tests.map((test) => <TestRow key={test.ruleId} test={test} />)}
              </ContentStack>
            )
            : (
              <Text as="p" color="secondary">
                {tProvider("providers.github.notRunYetOrganizationTestsRunForAn")}
              </Text>
            )}
        </Region>
      )}
    </>
  );
}
