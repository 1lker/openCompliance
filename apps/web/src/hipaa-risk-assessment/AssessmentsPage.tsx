import { Button } from "@astryxdesign/core/Button";
import { Link } from "@astryxdesign/core/Link";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { useState } from "react";
import type { WorkspaceAccess } from "../api";
import type { ApiError } from "../shared/apiError";
import { DateText } from "../ui/DateText";
import {
  ContentStack,
  EmptyState,
  InlineFacts,
  Page,
  PageFailure,
  RegisterTable,
  RowSummary,
} from "../ui/layout";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { StatusMark } from "../ui/status/StatusMark";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import { countText, versionText } from "./labels";
import { NewAssessmentDrawer } from "./NewAssessmentDrawer";
import { useAssessmentList, useCatalogue } from "./queries";
import { buildRecordSearch, recordHref } from "./route";
import type { AssessmentSummary, VersionSummary } from "./transport";

/** The state of an assessment's newest version and the day it reached it: `Open · 3 Dec 2026`, `Completed · 12 Dec 2026`. */
export function VersionStateWithDate({ version }: { version: VersionSummary }) {
  return version.state === "completed" && version.completedAt
    ? <StatusMark form="done" label="Completed" detail={<DateText value={version.completedAt} />} />
    : <StatusMark form="progress" label="Open" detail={<DateText value={version.openedAt} />} />;
}

function Count({ done, total }: { done: number; total: number | undefined }) {
  return (
    <Text hasTabularNumbers color={done === 0 ? "secondary" : undefined}>
      {total === undefined ? String(done) : countText(done, total)}
    </Text>
  );
}

/**
 * The HIPAA risk assessments (DESIGN.md pattern 1's register, layouts.md template 1): one row per assessment with its
 * newest version, how far it got, and New assessment as the page's one primary action.
 */
export function AssessmentsPage({ access, onNavigateSearch, onAccessChange }: {
  access: WorkspaceAccess;
  onNavigateSearch: (nextSearch: string, options?: NavigateSearchOptions) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const list = useAssessmentList(access, onAccessChange);
  // The catalogue holds how many threats there are to rate; each version counts the ones rated.
  const threatsTotal = useCatalogue(access, onAccessChange).data?.threats.length;
  const [creating, setCreating] = useState(false);
  const assessments = list.data ?? [];

  const columns: TableColumn<AssessmentSummary>[] = [
    {
      key: "title",
      header: "Assessment",
      width: proportional(2.4, { minWidth: 0 }),
      renderCell: (assessment) => <Link href={recordHref(assessment.id)}>{assessment.title}</Link>,
    },
    {
      key: "version",
      header: "Version",
      width: proportional(0.8, { minWidth: 0 }),
      renderCell: (assessment) => <Text hasTabularNumbers>{versionText(assessment.currentVersion.version)}</Text>,
    },
    {
      key: "state",
      header: "State",
      width: proportional(1.4, { minWidth: 0 }),
      renderCell: (assessment) => <VersionStateWithDate version={assessment.currentVersion} />,
    },
    {
      key: "safeguards",
      header: "Safeguards answered",
      width: proportional(1, { minWidth: 0 }),
      renderCell: ({ currentVersion }) => <Count done={currentVersion.safeguardsAnswered} total={currentVersion.safeguardsTotal} />,
    },
    {
      key: "threats",
      header: "Threats rated",
      width: proportional(1, { minWidth: 0 }),
      renderCell: ({ currentVersion }) => <Count done={currentVersion.threatsRated} total={threatsTotal} />,
    },
  ];

  const narrowColumns: TableColumn<AssessmentSummary>[] = [{
    key: "title",
    header: "Assessment",
    renderCell: (assessment) => (
      <RowSummary
        title={<Link href={recordHref(assessment.id)}>{assessment.title}</Link>}
        status={<VersionStateWithDate version={assessment.currentVersion} />}
        meta={(
          <InlineFacts
            items={[
              versionText(assessment.currentVersion.version),
              `${countText(assessment.currentVersion.safeguardsAnswered, assessment.currentVersion.safeguardsTotal)} safeguards answered`,
            ]}
          />
        )}
      />
    ),
  }];

  const notice = list.isError ? (
    <PageFailure
      kind={list.data ? "refresh" : "load"}
      announcement="alert"
      title={list.data ? "Assessments could not be refreshed." : "Assessments could not be loaded."}
      description={list.data ? "Showing the last loaded list." : undefined}
      onRetry={list.retry}
    />
  ) : undefined;

  return (
    <Page
      type="register"
      primaryAction={<Button label="New assessment" variant="primary" onClick={() => setCreating(true)} />}
      notice={notice}
      overlays={(
        <NewAssessmentDrawer
          access={access}
          isOpen={creating}
          onClose={() => setCreating(false)}
          onCreated={(assessment) => {
            setCreating(false);
            onNavigateSearch(buildRecordSearch(assessment.id), { replace: false });
          }}
          onAccessChange={onAccessChange}
        />
      )}
    >
      <ContentStack>
        {list.isLoading ? (
          <RegionSkeleton label="Loading assessments" rows={3} />
        ) : assessments.length > 0 ? (
          <RegisterTable
            kind="records"
            aria-label="HIPAA risk assessments"
            aria-busy={list.isFetching}
            data={assessments}
            idKey="id"
            columns={columns}
            narrowColumns={narrowColumns}
          />
        ) : list.data && (
          <EmptyState variant="first-use" headingLevel={2}>No assessments yet</EmptyState>
        )}
      </ContentStack>
    </Page>
  );
}

export default AssessmentsPage;
