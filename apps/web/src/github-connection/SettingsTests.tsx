import { ConnectorTestsRegion } from "../connectors/ConnectorTestsRegion";
import { ConnectorTestList, rowReason } from "../connectors/ConnectorResults";
import { connectorText } from "../connectors/connectorText";
import { useTranslation } from "react-i18next";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState as AstryxEmptyState } from "@astryxdesign/core/EmptyState";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { connectorSetupGuide } from "../connector-coverage/display";
import { GuideTextLinks } from "../ui/GuideLinks";
import { useWorkspaceRoute } from "../routes/workspaceRouteContext";
import { useIsNarrow } from "../ui/breakpoints";
import { DateText } from "../ui/DateText";
import { Actions, EmptyState, InlineRow, MachineText, PageFailure, RegisterTable, TightStack } from "../ui/layout";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { InfoDrawer } from "../ui/overlay/InfoDrawer";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { CheckResultBadge, type CheckResult } from "../ui/status/CheckResultBadge";
import {
  installationUrl,
  permissionName,
  type MissingPermission,
  type SettingsReport,
} from "./testResults";
import type { RepositoryTestRow, TestedRepository } from "./testRows";
import type { SettingsTests as SettingsTestsHook } from "./useSettingsTests";

/** The setup guide section describing how to update a self-hosted GitHub App's permissions and accept the request. */
export const GITHUB_PERMISSIONS_GUIDE = connectorSetupGuide("install-the-app-and-set-the-connection");

/** The search parameter that holds the repository whose tests are open in the side panel. */
const OPEN_TESTS_PARAM = "tests";

/** The screen's search with the side panel open on one repository, or closed. */
function withOpenTests(search: string, targetId: string | undefined): string {
  const params = new URLSearchParams(search);
  if (targetId) params.set(OPEN_TESTS_PARAM, targetId);
  else params.delete(OPEN_TESTS_PARAM);
  return `?${params.toString()}`;
}

/** A selected repository with its settings tests; without rows while the results that count are not known. */
export type RepositoryResults = TestedRepository & { rows: readonly RepositoryTestRow[] | undefined };

const RESULT_ORDER: readonly CheckResult[] = ["failed", "insufficient_evidence", "not_run", "passed", "not_applicable"];

/** The outcome counts of one repository, most urgent first; never a percentage. */
function Summary({ rows }: { rows: RepositoryResults["rows"] }) {
  const { t } = useTranslation("evidence-connectors");
  if (!rows) return <Text type="supporting">{t("providers.common.notAvailable")}</Text>;
  if (rows.every((row) => row.checkedAt === null)) return <Text type="supporting">{t("providers.common.notRunYet")}</Text>;
  const counted = rows.filter((row) => !row.isUncounted);
  const lapsed = counted.filter((row) => row.isLapsed).length;
  return (
    <InlineRow>
      {RESULT_ORDER
        .map((result) => ({ result, count: counted.filter((row) => row.result === result && !row.isLapsed).length }))
        .filter(({ count }) => count > 0)
        .map(({ result, count }) => (
          <InlineRow key={result}>
            <CheckResultBadge result={result} />
            <Text hasTabularNumbers>{count}</Text>
          </InlineRow>
        ))}
      {lapsed > 0 && <Text>{t("providers.common.outOfDate", { v0: lapsed })}</Text>}
    </InlineRow>
  );
}

function RepositoryTests({ repositories, onOpen }: { repositories: RepositoryResults[]; onOpen: (target: RepositoryResults) => void }) {
  const { t } = useTranslation("evidence-connectors");
  const name = (target: RepositoryResults) => <MachineText>{target.name}</MachineText>;
  const open = (target: RepositoryResults) => (
    <Button label={t("providers.github.viewTests")} aria-label={t("providers.github.viewTestsFor", { v0: target.name })} variant="ghost"
      isDisabled={!target.rows?.length} onClick={() => onOpen(target)} />
  );
  const latest = (target: RepositoryResults) => {
    if (!target.rows) return <Text type="supporting">{t("providers.common.notAvailable")}</Text>;
    const last = target.rows.map((row) => row.checkedAt).filter((date) => date !== null).sort().at(-1);
    return last ? <DateText value={last} withTime /> : <Text type="supporting">{t("providers.common.notRunYet")}</Text>;
  };
  const narrowColumns: TableColumn<RepositoryResults>[] = [{
    key: "repository",
    header: t("providers.common.repository"),
    width: proportional(1),
    renderCell: (target) => (
      <TightStack>
        {name(target)}
        <Summary rows={target.rows} />
        <Actions stretchBelow="narrow">{open(target)}</Actions>
      </TightStack>
    ),
  }];
  const columns: TableColumn<RepositoryResults>[] = [
    { key: "repository", header: t("providers.common.repository"), width: proportional(1.1), renderCell: name },
    { key: "results", header: t("providers.github.results"), width: proportional(1.4),
      renderCell: (target) => <Summary rows={target.rows} /> },
    { key: "checked", header: t("providers.github.lastChecked"), width: proportional(1), renderCell: latest },
    { key: "actions", header: t("providers.common.actions"), width: proportional(1), align: "end", renderCell: (target) => open(target) },
  ];
  return (
    <RegisterTable
      kind="log"
      aria-label={t("providers.github.repositoryTests")}
      data={repositories}
      idKey="targetId"
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}

function PermissionsBanner({ report, missing }: { report: SettingsReport; missing: MissingPermission[] }) {
  const { t } = useTranslation("evidence-connectors");
  // On a narrow screen the action goes under the text at full width, so the text keeps the banner's width.
  const isNarrow = useIsNarrow();
  const action = (
    <Button
      label={t("providers.github.openGitHub")}
      variant="secondary"
      href={installationUrl(report)}
    />
  );
  return (
    <Banner
      status="warning"
      title={t("providers.github.updateAndAcceptTheNewPermissionsInGitHub")}
      description={
        <TightStack>
          {missing.map((item) => (
            <Text key={item.permission} as="p">
              {connectorText("providers.github.permissionsNeeded", { permission: permissionName(item.permission), tests: item.tests.join(", ") })}
            </Text>
          ))}
          <Text as="p">
            {t("providers.github.value1ForASelfHostedGitHubAppUpdate")}
          </Text>
          <Text as="p">
            {t("providers.github.value2ThenHaveAnOrganizationOwnerOpenThe")}{" "}
            <GuideTextLinks guide={GITHUB_PERMISSIONS_GUIDE} label={t("providers.github.setupGuide")} />
          </Text>
          {isNarrow && <Actions stretchBelow="narrow">{action}</Actions>}
        </TightStack>
      }
      endContent={isNarrow ? undefined : action}
    />
  );
}

/** The side panel for one repository's settings tests, mounted in the page's `overlays` slot. */
export function SettingsTestsDrawer({ repositories }: { repositories: readonly RepositoryResults[] }) {
  const { t } = useTranslation("evidence-connectors");
  const { search, onNavigateSearch } = useWorkspaceRoute();
  const open = new URLSearchParams(search).get(OPEN_TESTS_PARAM) ?? undefined;
  const setOpen = (targetId: string | undefined) => onNavigateSearch(withOpenTests(search, targetId));
  const target = repositories.find((item) => item.targetId === open);
  if (!target?.rows) return null;
  return (
    <InfoDrawer title={target.name} subtitle={t("providers.github.repositorySettingsTests")} isOpen onClose={() => setOpen(undefined)}>
      <PeekBlock title={t("providers.common.tests")}>
        <ConnectorTestList label={t("providers.github.repositorySettingsTests")} rows={target.rows} reasonOf={rowReason} withTime />
      </PeekBlock>
    </InfoDrawer>
  );
}

/**
 * The settings tests of every selected repository (branch protection, reviews, status checks, code owners,
 * Dependabot alerts, secret scanning, code scanning) and of the organization, each with its latest result. A repository's
 * tests open in a side panel; a permission the installation has not accepted is named with the step to take.
 */
export default function SettingsTests({ tests, repositories, isReadingResults, blocked = false }: {
  tests: SettingsTestsHook;
  repositories: RepositoryResults[];
  /** Which results count is still being read, so the repositories can't say theirs yet. */
  isReadingResults: boolean;
  blocked?: boolean;
}) {
  const { t } = useTranslation("evidence-connectors");
  const { search, onNavigateSearch } = useWorkspaceRoute();
  const setOpen = (targetId: string | undefined) => onNavigateSearch(withOpenTests(search, targetId));
  const { state, running, reload, run } = tests;
  const report = state.kind === "ready" ? state.report : undefined;
  return (
    <>
      <ConnectorTestsRegion
        title={t("providers.github.repositorySettingsTests")}
        meta={report?.lastRunAt ? <>{t("providers.github.lastRun")} <DateText value={report.lastRunAt} withTime /></> : undefined}
        description={t("providers.github.branchProtectionRequiredReviewsAndStatusChecksCode")}
        actions={(
          <Button
            label={t("providers.github.runTests")}
            variant="secondary"
            isLoading={running}
            isDisabled={blocked || state.kind !== "ready" || repositories.length === 0}
            onClick={() => void run()}
          />
        )}
      >
        {(state.kind === "loading" || (report && isReadingResults && repositories.length > 0)) && <RegionSkeleton label={t("providers.github.loadingRepositorySettingsTests")} />}
        {state.kind === "error" && (
          <PageFailure kind="load" title={t("providers.github.couldNotLoadTheTestResults")} onRetry={reload} />
        )}
        {state.kind === "unavailable" && (
          <AstryxEmptyState isCompact headingLevel={3} title={t("providers.github.githubConnectionRequired")}
            description={t("providers.github.configureAGitHubAppInstallationOnThisServer2")} />
        )}
        {report && report.missingPermissions.length > 0 && (
          <PermissionsBanner report={report} missing={report.missingPermissions} />
        )}
        {report && (repositories.length > 0
          ? !isReadingResults && (
            <RepositoryTests repositories={repositories} onOpen={(item) => setOpen(item.targetId)} />
          )
          : (
            <EmptyState
              variant="first-use"
              placement="region"
              hint={t("providers.github.selectRepositoriesAboveTheirSettingsAreTestedOn")}
            >
              {t("providers.github.noRepositorySelected")}
            </EmptyState>
          ))}
      </ConnectorTestsRegion>
      {/* With results, the organization's tests stand among the page's other tests. */}
      {report && !report.organization?.tests.length && (
        <ConnectorTestsRegion
          title={t("providers.github.organizationTests")}
          meta={report.organization ? <MachineText as="span" type="supporting" color="secondary">{report.organization.name}</MachineText> : undefined}
        >
          <Text as="p" color="secondary">
            {t("providers.github.notRunYetOrganizationTestsRunForAn")}
          </Text>
        </ConnectorTestsRegion>
      )}
    </>
  );
}
