import { Button } from "@astryxdesign/core/Button";
import { Link } from "@astryxdesign/core/Link";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { useState } from "react";
import type { WorkspaceAccess } from "../api";
import type { ApiError } from "../shared/apiError";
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
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import { versionFacts, VersionStateText, versionText } from "./labels";
import { NewAssessmentDialog } from "./NewAssessmentDialog";
import { useAssessmentList } from "./queries";
import { buildRecordSearch, recordHref } from "./route";
import type { AssessmentSummary } from "./transport";

/**
 * The HIPAA risk assessments, the Risk assessment tab of the HIPAA Security Rule page (DESIGN.md pattern 1's register):
 * one two-line row per assessment, its title and newest version's state over that version's number and progress and
 * when it was opened or completed, and New assessment as the page's one primary action.
 */
export function AssessmentsPage({ access, onNavigateSearch, onAccessChange }: {
  access: WorkspaceAccess;
  onNavigateSearch: (nextSearch: string, options?: NavigateSearchOptions) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const list = useAssessmentList(access, onAccessChange);
  const [creating, setCreating] = useState(false);
  const assessments = list.data ?? [];

  const columns: TableColumn<AssessmentSummary>[] = [{
    key: "title",
    header: "Assessment",
    width: proportional(1, { minWidth: 0 }),
    renderCell: (assessment) => (
      <RowSummary
        title={<Link href={recordHref(assessment.id)}>{assessment.title}</Link>}
        status={<VersionStateText state={assessment.currentVersion.state} />}
        meta={<InlineFacts items={[versionText(assessment.currentVersion.version), ...versionFacts(assessment.currentVersion)]} />}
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
        <NewAssessmentDialog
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
            isOneColumnList
          />
        ) : list.data && (
          <EmptyState variant="first-use" headingLevel={2}>No assessments yet</EmptyState>
        )}
      </ContentStack>
    </Page>
  );
}

export default AssessmentsPage;
