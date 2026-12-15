import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { useQueryClient } from "@tanstack/react-query";
import { useCallback, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { usePagedRecordsQuery } from "../data/usePagedRecordsQuery";
import { ScopePageActions } from "../program-scope/ScopeRecords";
import { ApiError } from "../shared/apiError";
import { DateText } from "../ui/DateText";
import { ContentStack, InlineFacts, Page, RecordPages, RegisterTable, RowSummary, ViewTabs } from "../ui/layout";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { isPlainLinkClick } from "../ui/plainLinkClick";
import { LifecycleText } from "../ui/status/LifecycleText";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import AnswerLibrary from "./AnswerLibrary";
import LibraryAnswerDrawer from "./LibraryAnswerDrawer";
import { questionnaireKeys, refreshAnswers, rememberQuestionnaire } from "./queries";
import { questionnairesHref, questionnairesSearch, type QuestionnaireRoute, type QuestionnaireTab } from "./route";
import { listQuestionnaires, type SecurityQuestionnaire } from "./transport";
import UploadQuestionnaireDrawer from "./UploadQuestionnaireDrawer";

const TABS: readonly { id: QuestionnaireTab; label: string }[] = [
  { id: "open", label: "Open" },
  { id: "completed", label: "Completed" },
  { id: "library", label: "Answer library" },
];

export function questionnaireState(questionnaire: SecurityQuestionnaire): "open" | "overdue" | "completed" {
  if (questionnaire.status === "completed") return "completed";
  return questionnaire.overdue ? "overdue" : "open";
}

export function questionnaireProgress(questionnaire: SecurityQuestionnaire): string {
  return `${questionnaire.approvedCount} of ${questionnaire.questionCount} approved`;
}

function tabOf(id: string): QuestionnaireTab {
  return id === "completed" || id === "library" ? id : "open";
}

/**
 * DESIGN.md pattern 1 (register list): inbound security questionnaires as one-column list rows (title, requester ·
 * progress, the due or completed date, the state at the end), Open, Completed and Answer library tabs synced to
 * the URL, and Upload questionnaire (or Add answer on the library) as the page's one primary action.
 */
export default function QuestionnaireList({
  access,
  route,
  onNavigateSearch,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  route: QuestionnaireRoute;
  onNavigateSearch: (search: string, options?: NavigateSearchOptions) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const queryClient = useQueryClient();
  const [uploading, setUploading] = useState(false);
  const [adding, setAdding] = useState(false);
  const library = route.status === "library";
  const status = route.status === "completed" ? "completed" : "open";
  const toPage = useCallback((page: number) => {
    onNavigateSearch(questionnairesSearch({ status, page }), { replace: true, settled: true });
  }, [onNavigateSearch, status]);

  const open = (id: string) => onNavigateSearch(questionnairesSearch({ questionnaireId: id }), { settled: true });

  return (
    <Page
      type="register"
      title="Security questionnaires"
      primaryAction={library
        ? <Button label="Add answer" variant="primary" onClick={() => setAdding(true)} />
        : <Button label="Upload questionnaire" variant="primary" onClick={() => setUploading(true)} />}
      toolbar={(
        <ViewTabs
          label="Questionnaire views"
          level="secondary"
          tabs={TABS.map((tab) => ({ ...tab, href: questionnairesHref({ status: tab.id }) }))}
          currentId={route.status}
          onSelect={(id) => onNavigateSearch(questionnairesSearch({ status: tabOf(id) }), { replace: true, settled: true })}
        />
      )}
      overlays={(
        <>
          <OverlayPresence value={uploading}>
            <UploadQuestionnaireDrawer
              access={access}
              onClose={() => setUploading(false)}
              onAuthFailure={onAccessChange}
              onUploaded={(detail) => {
                rememberQuestionnaire(queryClient, access, detail);
                setUploading(false);
                open(detail.questionnaire.id);
              }}
            />
          </OverlayPresence>
          <OverlayPresence value={adding}>
            <LibraryAnswerDrawer
              access={access}
              onClose={() => setAdding(false)}
              onAuthFailure={onAccessChange}
              onSaved={() => {
                refreshAnswers(queryClient, access);
                setAdding(false);
              }}
            />
          </OverlayPresence>
        </>
      )}
    >
      {library ? (
        <AnswerLibrary access={access} route={route} onNavigateSearch={onNavigateSearch} onAccessChange={onAccessChange} />
      ) : (
        <QuestionnaireRows key={status} access={access} status={status} page={route.page} toPage={toPage}
          onOpen={open} onAccessChange={onAccessChange} />
      )}
    </Page>
  );
}

function QuestionnaireRows({ access, status, page, toPage, onOpen, onAccessChange }: {
  access: WorkspaceAccess;
  status: "open" | "completed";
  page: number;
  toPage: (page: number) => void;
  onOpen: (id: string) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const records = usePagedRecordsQuery(
    questionnaireKeys.list(access, status),
    (before, signal) => listQuestionnaires(access, status, before, signal),
    (failure) => onAccessChange(failure instanceof ApiError ? failure : undefined),
    { numbered: true, page, onPageChange: toPage },
  );
  const items = records.page?.items ?? [];

  const columns: TableColumn<SecurityQuestionnaire>[] = [{
    key: "questionnaire",
    header: "Questionnaire",
    width: proportional(1, { minWidth: 0 }),
    renderCell: (questionnaire) => (
      <RowSummary
        title={(
          <Link
            href={questionnairesHref({ questionnaireId: questionnaire.id })}
            onClick={(event) => {
              if (!isPlainLinkClick(event)) return;
              event.preventDefault();
              onOpen(questionnaire.id);
            }}
          >
            <bdi>{questionnaire.title}</bdi>
          </Link>
        )}
        status={<LifecycleText kind="questionnaire" state={questionnaireState(questionnaire)} />}
        meta={<InlineFacts items={[<bdi key="requester">{questionnaire.requester}</bdi>, questionnaireProgress(questionnaire)]} />}
        metaTitle={questionnaire.requester}
        date={questionnaire.status === "completed" && questionnaire.completedAt
          ? <>Completed <DateText value={questionnaire.completedAt} /></>
          : questionnaire.dueOn ? <>Due <DateText value={questionnaire.dueOn} /></> : <>Received <DateText value={questionnaire.createdAt} /></>}
      />
    ),
  }];

  return (
    <ContentStack>
      {records.page && items.length === 0 ? (
        <EmptyState
          headingLevel={2}
          title={status === "completed" ? "No completed questionnaires yet" : "No open questionnaires"}
          description={status === "completed"
            ? "A questionnaire appears here once every answer is approved and it is marked complete."
            : "Upload a questionnaire a customer sent you. Its questions are split out and answered from your answer library and published policies."}
        />
      ) : items.length > 0 ? (
        <RegisterTable
          kind="records"
          aria-label="Security questionnaires"
          data={items}
          idKey="id"
          columns={columns}
          isOneColumnList
          pagination={(
            <RecordPages label="Questionnaire pages" page={records.pageNumber} hasMore={records.hasNext}
              isDisabled={records.busy} onChange={records.goTo}
              failure={records.pageFailed
                ? { title: "Could not load this page of questionnaires.", onRetry: records.retryPage, isRetrying: records.busy }
                : undefined} />
          )}
        />
      ) : null}
      <ScopePageActions label="questionnaires" status={records.status} hasOlder={false} load={() => records.load()} />
    </ContentStack>
  );
}
