import { Button } from "@astryxdesign/core/Button";
import { Link } from "@astryxdesign/core/Link";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { useState } from "react";
import { useTranslation } from "react-i18next";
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
import { formatCount } from "../ui/format";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import { progressFacts, VersionStateText, versionText } from "./labels";
import { NewAssessmentDialog } from "./NewAssessmentDialog";
import { useAssessmentList } from "./queries";
import { buildRecordSearch, recordHref } from "./route";
import type { AssessmentSummary } from "./transport";

/**
 * The HIPAA risk assessments, the Risk assessment tab of the HIPAA Security Rule page (DESIGN.md pattern 1's register):
 * one two-line row per assessment, its title and newest version's state over that version's number and progress, and
 * New assessment as the page's one primary action.
 */
function AssessmentsPage({ access, onNavigateSearch, onAccessChange }: {
  access: WorkspaceAccess;
  onNavigateSearch: (nextSearch: string, options?: NavigateSearchOptions) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("privacy");
  const list = useAssessmentList(access, onAccessChange);
  const [creating, setCreating] = useState(false);
  const assessments = list.data ?? [];

  const columns: TableColumn<AssessmentSummary>[] = [{
    key: "title",
    header: t("hipaa.assessment"),
    width: proportional(1, { minWidth: 0 }),
    renderCell: (assessment) => (
      <RowSummary
        title={<Link href={recordHref(assessment.id)}>{assessment.title}</Link>}
        status={<VersionStateText state={assessment.currentVersion.state} />}
        meta={<InlineFacts items={[versionText(assessment.currentVersion.version), ...progressFacts(assessment.currentVersion)]} />}
        columns={[
          { key: "version", size: "short", content: formatCount(assessment.currentVersion.version) },
          { key: "progress", size: "time", content: <InlineFacts items={progressFacts(assessment.currentVersion)} /> },
        ]}
      />
    ),
  }];

  const notice = list.isError ? (
    <PageFailure
      kind={list.data ? "refresh" : "load"}
      announcement="alert"
      title={list.data ? t("hipaa.list.refreshFailed") : t("hipaa.list.loadFailed")}
      description={list.data ? t("hipaa.list.lastLoaded") : undefined}
      action={<Button label={t("actions.retry")} variant="secondary" onClick={list.retry} />}
    />
  ) : undefined;

  return (
    <Page
      type="register"
      primaryAction={<Button data-create-action="true" label={t("hipaa.newAssessment")} variant="primary" onClick={() => setCreating(true)} />}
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
          <RegionSkeleton label={t("hipaa.list.loading")} rows={3} />
        ) : assessments.length > 0 ? (
          <RegisterTable
            kind="records"
            aria-label={t("hipaa.list.title")}
            aria-busy={list.isFetching}
            data={assessments}
            idKey="id"
            columns={columns}
            factHeaders={[
              { key: "version", label: t("hipaa.version") },
              { key: "progress", label: t("questionnaires.progress") },
              { key: "status", label: t("processing.statusLabel") },
            ]}
            isOneColumnList
          />
        ) : list.data && (
          <EmptyState variant="first-use" headingLevel={2}>{t("hipaa.list.empty")}</EmptyState>
        )}
      </ContentStack>
    </Page>
  );
}

export default AssessmentsPage;
