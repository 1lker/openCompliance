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
  missing_permission: "GitHub refused the read.",
  pagination_gap: "GitHub did not return every page.",
  rate_limit: "GitHub limited requests.",
  source_unavailable: "GitHub could not be read, or did not show this setting.",
  out_of_licence: "The setting is not available on the plan.",
  unconfirmed_roster: "A roster difference is not yet decided.",
  setting_not_set: "A test setting is not set. Set it on this test's Settings page.",
  overlapping_settings: "Test settings overlap. Make them disjoint on this test's Settings page.",
};

/** Why a result is insufficient, in the words the person acts on. */
function TestGap({ test }: { test: SettingsTest }) {
  if (test.missingPermissions.length > 0) {
    return (
      <Text color="secondary">
        Accept {test.missingPermissions.map(permissionName).join(" and ")} for the GitHub App.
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
  return (
    <TightStack>
      <Text weight="semibold">{test.title}</Text>
      <InlineRow>
        <CheckResultBadge result={test.outcome} />
        <Text type="supporting">Checked <DateText value={test.checkedAt} withTime /></Text>
      </InlineRow>
      <TestGap test={test} />
      <InlineRow>
        <ActionLink isFlush href={evidenceHref(test.checkId)} label="Open check" aria-label={`Open the ${test.title} check`} />
      </InlineRow>
    </TightStack>
  );
}

/** The outcome counts of one repository, most urgent first; never a percentage. */
function Summary({ tests }: { tests: SettingsTest[] }) {
  if (tests.length === 0) return <Text type="supporting">Not run yet</Text>;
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
  const name = (target: TestTarget) => <MachineText>{target.name}</MachineText>;
  const open = (target: TestTarget) => (
    <Button label="View tests" aria-label={`View tests for ${target.name}`} variant="ghost"
      isDisabled={target.tests.length === 0} onClick={() => onOpen(target)} />
  );
  const latest = (target: TestTarget) => {
    const times = target.tests.map((test) => test.checkedAt).sort();
    const last = times[times.length - 1];
    return last ? <DateText value={last} withTime /> : <Text type="supporting">Not run yet</Text>;
  };
  const narrowColumns: TableColumn<TestTarget>[] = [{
    key: "repository",
    header: "Repository",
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
    { key: "repository", header: "Repository", width: proportional(1.2), renderCell: name },
    { key: "results", header: "Results", width: proportional(1.5),
      renderCell: (target) => <Summary tests={target.tests} /> },
    { key: "checked", header: "Last checked", width: proportional(1), renderCell: latest },
    { key: "actions", header: "Actions", width: proportional(0.75), align: "end", renderCell: (target) => open(target) },
  ];
  return (
    <RegisterTable
      kind="log"
      aria-label="Repository tests"
      data={repositories}
      idKey="targetId"
      columns={columns}
      narrowColumns={narrowColumns}
    />
  );
}

function PermissionsBanner({ report, missing }: { report: SettingsReport; missing: MissingPermission[] }) {
  // On a narrow screen the action goes under the text at full width, so the text keeps the banner's width.
  const isNarrow = useIsNarrow();
  const action = (
    <Button
      label="Open GitHub"
      variant="secondary"
      href={installationUrl(report)}
    />
  );
  return (
    <Banner
      status="warning"
      title="Update and accept the new permissions in GitHub"
      description={
        <TightStack>
          {missing.map((item) => (
            <Text key={item.permission} as="p">
              {permissionName(item.permission)} for {item.tests.join(", ")}.
            </Text>
          ))}
          <Text as="p">
            1. For a self-hosted GitHub App, update the App&apos;s permissions in GitHub (Permissions &amp; events) to Read-only and save changes.
          </Text>
          <Text as="p">
            2. Then have an organization owner open the installation in GitHub, review the request and accept it, and run the tests again.{" "}
            <TextLink href={GITHUB_PERMISSIONS_GUIDE_URL} isExternalLink color="inherit">
              Setup guide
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
  const { search, onNavigateSearch } = useWorkspaceRoute();
  const open = new URLSearchParams(search).get(OPEN_TESTS_PARAM) ?? undefined;
  const setOpen = (targetId: string | undefined) => onNavigateSearch(withOpenTests(search, targetId));
  const report = tests.state.kind === "ready" ? tests.state.report : undefined;
  const target = report?.repositories.find((item) => item.targetId === open);
  if (!target) return null;
  return (
    <InfoDrawer title={target.name} subtitle="Repository settings tests" isOpen onClose={() => setOpen(undefined)}>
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
  const { search, onNavigateSearch } = useWorkspaceRoute();
  const setOpen = (targetId: string | undefined) => onNavigateSearch(withOpenTests(search, targetId));
  const { state, running, reload, run } = tests;
  const report = state.kind === "ready" ? state.report : undefined;
  return (
    <>
      <Region
        title="Repository settings tests"
        meta={report?.lastRunAt ? <>Last run <DateText value={report.lastRunAt} withTime /></> : undefined}
        description="Branch protection, required reviews and status checks, code owners, Dependabot alerts, secret scanning and code scanning of each selected repository. They run with every scheduled collection."
        actions={(
          <Button
            label="Run tests"
            variant="secondary"
            isLoading={running}
            isDisabled={blocked || state.kind !== "ready" || report?.repositories.length === 0}
            onClick={() => void run()}
          />
        )}
      >
        {state.kind === "loading" && <RegionSkeleton label="Loading repository settings tests" />}
        {state.kind === "error" && (
          <PageFailure kind="load" title="Could not load the test results" onRetry={reload} />
        )}
        {state.kind === "unavailable" && (
          <AstryxEmptyState isCompact headingLevel={3} title="GitHub connection required"
            description="Configure a GitHub App installation on this server to test its repositories." />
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
              hint="Select repositories above. Their settings are tested on the next scheduled collection or when you run the tests."
            >
              No repository selected
            </EmptyState>
          ))}
      </Region>
      {report && (
        <Region
          title="Organization tests"
          meta={report.organization ? <MachineText as="span" type="supporting" color="secondary">{report.organization.name}</MachineText> : undefined}
          description="Settings of the GitHub organization the App is installed on."
        >
          {report.organization && report.organization.tests.length > 0
            ? (
              <ContentStack>
                {report.organization.tests.map((test) => <TestRow key={test.ruleId} test={test} />)}
              </ContentStack>
            )
            : (
              <Text as="p" color="secondary">
                Not run yet. Organization tests run for an App installed on an organization, with the repository tests.
              </Text>
            )}
        </Region>
      )}
    </>
  );
}
