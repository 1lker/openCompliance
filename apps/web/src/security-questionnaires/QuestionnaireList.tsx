import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { useQueryClient } from "@tanstack/react-query";
import { useCallback, useState } from "react";
import { Trans, useTranslation } from "react-i18next";
import { formatInlineCount, translate } from "../i18n/privacy";
import type { WorkspaceAccess } from "../api";
import { usePagedRecordsQuery } from "../data/usePagedRecordsQuery";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { ApiError } from "../shared/apiError";
import { DateText } from "../ui/DateText";
import { ContentStack, InlineFacts, Page, PageFailure, RecordPages, RegisterTable, RowSummary, ViewTabs } from "../ui/layout";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { isPlainLinkClick } from "../ui/plainLinkClick";
import { LifecycleText } from "../ui/status/LifecycleText";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import AnswerImportDrawer from "./AnswerImportDrawer";
import AnswerLibrary, { AnswerLibrarySearch } from "./AnswerLibrary";
import LibraryAnswerDrawer from "./LibraryAnswerDrawer";
import { TRUST_CENTER_ACTOR } from "../trust-center/privacyActor";
import { questionnaireKeys, refreshAnswers, rememberQuestionnaire } from "./queries";
import { questionnairesHref, questionnairesSearch, type QuestionnaireRoute, type QuestionnaireTab } from "./route";
import { listQuestionnaires, type SecurityQuestionnaire } from "./transport";
import UploadQuestionnaireDrawer from "./UploadQuestionnaireDrawer";

export function questionnaireState(questionnaire: SecurityQuestionnaire): "open" | "overdue" | "completed" {
  if (questionnaire.status === "completed") return "completed";
  return questionnaire.overdue ? "overdue" : "open";
}

export function questionnaireProgress(questionnaire: SecurityQuestionnaire): string {
  return translate("questionnaires.approvedProgress", {
    approved: formatInlineCount(questionnaire.approvedCount),
    total: formatInlineCount(questionnaire.questionCount),
  });
}

function tabOf(id: string): QuestionnaireTab {
  return id === "completed" || id === "library" ? id : "open";
}

/**
 * DESIGN.md pattern 1 (register list): inbound security questionnaires as one-column list rows (title, requester ·
 * progress, the due or completed date, the state at the end), Open, Completed and Answer library tabs synced to
 * the URL, and Upload questionnaire (or Add answer on the library, beside Import answers) as the page's one primary action.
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
  const { t } = useTranslation("privacy");
  const queryClient = useQueryClient();
  const [uploading, setUploading] = useState(false);
  const [adding, setAdding] = useState(false);
  const [importing, setImporting] = useState(false);
  const library = route.status === "library";
  const status = route.status === "completed" ? "completed" : "open";
  const toPage = useCallback((page: number) => {
    onNavigateSearch(questionnairesSearch({ status, page }), { replace: true, settled: true });
  }, [onNavigateSearch, status]);

  const open = (id: string) => onNavigateSearch(questionnairesSearch({ questionnaireId: id }), { settled: true });

  return (
    <Page
      type="register"
      title={t("questionnaires.title")}
      primaryAction={library
        ? <Button data-create-action="true" label={t("questionnaires.addAnswer")} variant="primary" onClick={() => setAdding(true)} />
        : <Button label={t("questionnaires.uploadQuestionnaire")} variant="primary" onClick={() => setUploading(true)} />}
      secondaryActions={library && <Button label={t("questionnaires.import.open")} variant="secondary" onClick={() => setImporting(true)} />}
      toolbar={(
        <ViewTabs
          level="secondary"
          label={t("questionnaires.views")}
          tabs={[
            { id: "open", label: t("questionnaires.state.open"), href: questionnairesHref({ status: "open" }) },
            { id: "completed", label: t("questionnaires.state.completed"), href: questionnairesHref({ status: "completed" }) },
            { id: "library", label: t("questionnaires.library"), href: questionnairesHref({ status: "library" }) },
          ]}
          currentId={route.status}
          onSelect={(id) => onNavigateSearch(questionnairesSearch({ status: tabOf(id) }), { replace: true, settled: true })}
          end={library ? <AnswerLibrarySearch route={route} onNavigateSearch={onNavigateSearch} /> : undefined}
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
          <OverlayPresence value={importing}>
            <AnswerImportDrawer
              access={access}
              onClose={() => setImporting(false)}
              onAuthFailure={onAccessChange}
              onChanged={() => refreshAnswers(queryClient, access)}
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
  const { t } = useTranslation("privacy");
  const records = usePagedRecordsQuery(
    questionnaireKeys.list(access, status),
    (before, signal) => listQuestionnaires(access, status, before, signal),
    (failure) => onAccessChange(failure instanceof ApiError ? failure : undefined),
    { numbered: true, page, onPageChange: toPage },
  );
  const items = records.page?.items ?? [];

  const sender = (item: SecurityQuestionnaire) => item.createdBy.id === TRUST_CENTER_ACTOR && !item.requesterEmail
    ? t("questionnaires.removed") : item.requester;
  const isCompletedTab = status === "completed";
  const hasDueDates = items.some((item) => item.dueOn);
  const factHeaders = [
    { key: "requester", label: t("questionnaires.sender") },
    { key: "progress", label: t("questionnaires.progress") },
    ...(isCompletedTab
      ? [{ key: "completed", label: t("questionnaires.completedDate") }]
      : [
        { key: "received", label: t("questionnaires.receivedDate") },
        ...(hasDueDates ? [{ key: "due", label: t("questionnaires.due") }] : []),
      ]),
    { key: "status", label: t("processing.statusLabel") },
  ];
  const columns: TableColumn<SecurityQuestionnaire>[] = [{
    key: "questionnaire",
    header: t("questionnaires.questionnaire"),
    width: proportional(1, { minWidth: 0 }),
    renderCell: (questionnaire) => {
      const date = questionnaire.status === "completed" && questionnaire.completedAt
        ? <Trans ns="privacy" i18nKey="questionnaires.completedAt" components={{ date: <DateText value={questionnaire.completedAt} /> }} />
        : questionnaire.dueOn
          ? <Trans ns="privacy" i18nKey="questionnaires.dueOn" components={{ date: <DateText value={questionnaire.dueOn} /> }} />
          : <Trans ns="privacy" i18nKey="questionnaires.receivedAt" components={{ date: <DateText value={questionnaire.createdAt} /> }} />;
      return (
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
          columns={[
            { key: "requester", size: "text", content: <bdi>{sender(questionnaire)}</bdi> },
            { key: "progress", size: "text", content: questionnaireProgress(questionnaire) },
            ...(isCompletedTab
              ? [{ key: "completed", size: "date" as const, content: questionnaire.completedAt ? <DateText value={questionnaire.completedAt} /> : null }]
              : [
                { key: "received", size: "date" as const, content: <DateText value={questionnaire.createdAt} /> },
                ...(hasDueDates ? [{ key: "due", size: "date" as const, content: questionnaire.dueOn ? <DateText value={questionnaire.dueOn} /> : null }] : []),
              ]),
          ]}
          meta={<InlineFacts items={[<bdi key="requester">{sender(questionnaire)}</bdi>, questionnaireProgress(questionnaire)]} />}
          metaTitle={sender(questionnaire)}
          date={date}
        />
      );
    },
  }];

  return (
    <ContentStack>
      {records.page && items.length === 0 ? (
        <EmptyState
          headingLevel={2}
          title={status === "completed" ? t("questionnaires.noCompleted") : t("questionnaires.noOpen")}
          description={status === "completed"
            ? t("questionnaires.noCompletedHint")
            : t("questionnaires.noOpenHint")}
        />
      ) : items.length > 0 ? (
        <RegisterTable
          kind="records"
          aria-label={t("questionnaires.title")}
          data={items}
          idKey="id"
          columns={columns}
          factHeaders={factHeaders}
          isOneColumnList
          pagination={(
            <RecordPages label={t("questionnaires.pages")} page={records.pageNumber} hasMore={records.hasNext}
              isDisabled={records.busy} onChange={records.goTo}
              failure={records.pageFailed
                ? { title: t("questionnaires.pageFailed"), onRetry: records.retryPage, isRetrying: records.busy }
                : undefined} />
          )}
        />
      ) : null}
      {records.status === "loading" && <RegionSkeleton label={t("questionnaires.listLoading")} rows={2} />}
      {records.status === "error" && (
        <PageFailure
          kind="load"
          title={t("questionnaires.listFailed")}
          action={<Button type="button" label={t("actions.retry")} variant="secondary" onClick={() => records.load()} />}
        />
      )}
    </ContentStack>
  );
}
