import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Code } from "@astryxdesign/core/Code";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { proportional, Table, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { CONNECTOR_SETUP_GUIDE_URL } from "../connector-coverage/display";
import { useIsNarrow } from "../my-work/useIsNarrow";
import { useWorkspaceRoute } from "../routes/workspaceRouteContext";
import { ActionRegion } from "../ui/ActionRegion";
import { DateText } from "../ui/DateText";
import { InfoDrawer } from "../ui/overlay/InfoDrawer";
import { Panel } from "../ui/Panel";
import { Region } from "../ui/Region";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { evidenceHref } from "../WorkspaceOverview";
import {
  installationUrl,
  permissionName,
  tally,
  type MissingPermission,
  type SettingsReport,
  type SettingsTest,
  type TestTarget,
} from "./testResults";
import type { SettingsTests as SettingsTestsHook } from "./useSettingsTests";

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

const reasonText: Record<string, string> = {
  missing_permission: "GitHub refused the read.",
  pagination_gap: "GitHub did not return every page.",
  rate_limit: "GitHub limited requests.",
  source_unavailable: "GitHub could not be read, or did not show this setting.",
  out_of_licence: "The setting is not available on the plan.",
};

/** Why a result is insufficient, in the words the person acts on. */
function TestGap({ test }: { test: SettingsTest }) {
  if (test.missingPermissions.length > 0) {
    return (
      <Text type="supporting">
        Accept {test.missingPermissions.map(permissionName).join(" and ")} for the GitHub App.
      </Text>
    );
  }
  // A refused read that names no permission (a 403 for a setting the plan lacks) still says why.
  const reason = test.coverageReasons.find((item) => item !== "missing_permission") ?? test.coverageReasons[0];
  return reason ? <Text type="supporting">{reasonText[reason]}</Text> : null;
}

function TestRow({ test }: { test: SettingsTest }) {
  return (
    <VStack gap={1} hAlign="start">
      <Text weight="semibold">{test.title}</Text>
      <HStack gap={2} vAlign="center" wrap="wrap">
        <CheckResultBadge result={test.outcome} />
        <Text type="supporting">Checked <DateText value={test.checkedAt} withTime /></Text>
      </HStack>
      <TestGap test={test} />
      <Link href={evidenceHref(test.checkId)} hasUnderline aria-label={`Open the ${test.title} check`}>
        Open check
      </Link>
    </VStack>
  );
}

/** The outcome counts of one repository, most urgent first; never a percentage. */
function Summary({ tests }: { tests: SettingsTest[] }) {
  if (tests.length === 0) return <Text type="supporting">Not run yet</Text>;
  return (
    <HStack gap={2} wrap="wrap" vAlign="center">
      {tally(tests).map(({ outcome, count }) => (
        <HStack key={outcome} gap={1} vAlign="center">
          <CheckResultBadge result={outcome} />
          <Text hasTabularNumbers>{count}</Text>
        </HStack>
      ))}
    </HStack>
  );
}

function RepositoryTests({ repositories, onOpen }: { repositories: TestTarget[]; onOpen: (target: TestTarget) => void }) {
  const isNarrow = useIsNarrow();
  const name = (target: TestTarget) => <Text><Code size="inherit">{target.name}</Code></Text>;
  const open = (target: TestTarget, isFull?: boolean) => (
    <Button label="View tests" aria-label={`View tests for ${target.name}`} variant="ghost" size="sm"
      width={isFull ? "100%" : undefined} isDisabled={target.tests.length === 0} onClick={() => onOpen(target)} />
  );
  const latest = (target: TestTarget) => {
    const times = target.tests.map((test) => test.checkedAt).sort();
    const last = times[times.length - 1];
    return last ? <DateText value={last} withTime /> : <Text type="supporting">Not run yet</Text>;
  };
  const columns: TableColumn<TestTarget>[] = isNarrow
    ? [{
      key: "repository",
      header: "Repository",
      width: proportional(1),
      renderCell: (target) => (
        <VStack gap={1.5}>
          {name(target)}
          <Summary tests={target.tests} />
          {open(target, true)}
        </VStack>
      ),
    }]
    : [
      { key: "repository", header: "Repository", width: proportional(1.2), renderCell: name },
      { key: "results", header: "Results", width: proportional(1.5),
        renderCell: (target) => <Summary tests={target.tests} /> },
      { key: "checked", header: "Last checked", width: proportional(1), renderCell: latest },
      { key: "actions", header: "Actions", width: proportional(0.75), align: "end", renderCell: (target) => open(target) },
    ];
  return (
    <VStack className="oc-whole-times">
      <Table aria-label="Repository tests" data={repositories} idKey="targetId" density="compact" dividers="rows"
        hasHover verticalAlign="middle" columns={columns} />
    </VStack>
  );
}

function PermissionsBanner({ report, missing }: { report: SettingsReport; missing: MissingPermission[] }) {
  // On a narrow screen the action goes under the text at full width, so the text keeps the banner's width.
  const isNarrow = useIsNarrow();
  const action = (
    <Button
      label="Open GitHub"
      variant="secondary"
      width={isNarrow ? "100%" : undefined}
      href={installationUrl(report)}
    />
  );
  return (
    <Banner
      status="warning"
      title="Update and accept the new permissions in GitHub"
      description={
        <VStack gap={1.5}>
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
            <Link href={GITHUB_PERMISSIONS_GUIDE_URL} isExternalLink color="inherit" hasUnderline>
              Setup guide
            </Link>
          </Text>
          {isNarrow && <VStack>{action}</VStack>}
        </VStack>
      }
      endContent={isNarrow ? undefined : action}
    />
  );
}

/**
 * The settings tests of every selected repository (branch protection, reviews, status checks, code owners,
 * Dependabot alerts, secret scanning, code scanning) and of the organization, each with its latest result. A repository's
 * tests open in a side panel; a permission the installation has not accepted is named with the step to take.
 */
export default function SettingsTests({ tests }: { tests: SettingsTestsHook }) {
  const { search, onNavigateSearch } = useWorkspaceRoute();
  const isNarrow = useIsNarrow();
  const open = new URLSearchParams(search).get(OPEN_TESTS_PARAM) ?? undefined;
  const setOpen = (targetId: string | undefined) => onNavigateSearch(withOpenTests(search, targetId));
  const { state, running, reload, run } = tests;
  const report = state.kind === "ready" ? state.report : undefined;
  const target = report?.repositories.find((item) => item.targetId === open);
  return (
    <>
      <ActionRegion
        title="Repository settings tests"
        meta={report?.lastRunAt ? <>Last run <DateText value={report.lastRunAt} withTime /></> : undefined}
        description="Branch protection, required reviews and status checks, code owners, Dependabot alerts, secret scanning and code scanning of each selected repository. They run with every scheduled collection."
        actions={(
          <Button
            label="Run tests"
            variant="secondary"
            width={isNarrow ? "100%" : undefined}
            isLoading={running}
            isDisabled={state.kind !== "ready" || report?.repositories.length === 0}
            onClick={() => void run()}
          />
        )}
      >
        {state.kind === "loading" && <Skeleton height="6rem" />}
        {state.kind === "error" && (
          <Banner status="error" role="alert" title="Could not load the test results"
            endContent={<Button label="Retry" onClick={reload} />} />
        )}
        {state.kind === "unavailable" && (
          <EmptyState isCompact headingLevel={3} title="GitHub connection required"
            description="Configure a GitHub App installation in your deployment to test its repositories." />
        )}
        {report && report.missingPermissions.length > 0 && (
          <PermissionsBanner report={report} missing={report.missingPermissions} />
        )}
        {report && (report.repositories.length > 0
          ? (
            <RepositoryTests repositories={report.repositories} onOpen={(item) => setOpen(item.targetId)} />
          )
          : (
            <EmptyState isCompact headingLevel={3} title="No repository selected"
              description="Select repositories above. Their settings are tested on the next scheduled collection or when you run the tests." />
          ))}
      </ActionRegion>
      {report && (
        <Region
          title="Organization tests"
          meta={report.organization ? <Code size="inherit">{report.organization.name}</Code> : undefined}
          description="Settings of the GitHub organization the App is installed on."
        >
          {report.organization && report.organization.tests.length > 0
            ? (
              <Panel as="ul" layout="rows" aria-label="Organization tests">
                {report.organization.tests.map((test) => (
                  <li key={test.ruleId}><TestRow test={test} /></li>
                ))}
              </Panel>
            )
            : (
              <Text as="p" color="secondary">
                Not run yet. Organization tests run for an App installed on an organization, with the repository tests.
              </Text>
            )}
        </Region>
      )}
      {target && (
        <InfoDrawer title={target.name} subtitle="Repository settings tests" isOpen onClose={() => setOpen(undefined)}>
          <VStack gap={4}>
            {target.tests.map((test) => <TestRow key={test.ruleId} test={test} />)}
          </VStack>
        </InfoDrawer>
      )}
    </>
  );
}
