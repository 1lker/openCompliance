import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { EmptyState as OcEmptyState } from "../ui/states/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useQueryClient } from "@tanstack/react-query";
import { useCallback, useState } from "react";
import { Trans, useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { usePagedRecordsQuery } from "../data/usePagedRecordsQuery";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { ApiError, apiErrorCode } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { useDebouncedSearch } from "../ui/forms/useDebouncedSearch";
import { ContentStack, FilterBar, InlineFacts, PageFailure, RecordPages, RegisterTable, RowSummary } from "../ui/layout";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { isPlainLinkClick } from "../ui/plainLinkClick";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import ImportDetailsDrawer from "./ImportDetailsDrawer";
import LibraryAnswerDrawer from "./LibraryAnswerDrawer";
import { OriginName } from "./AnswerSource";
import UndoImportDialog from "./UndoImportDialog";
import { questionnaireKeys, refreshAnswers } from "./queries";
import { questionnairesHref, questionnairesSearch, type QuestionnaireRoute } from "./route";
import { archiveAnswer, listAnswers, type QuestionnaireAnswer } from "./transport";

/** When an answer was last known to be right: the day an imported one was given, until someone edits it. */
function AnswerAge({ entry }: { entry: QuestionnaireAnswer }) {
  return entry.origin && !entry.origin.isEdited
    ? <Trans ns="privacy" i18nKey="questionnaires.answeredAt" components={{ date: <DateText value={entry.origin.answeredOn} /> }} />
    : <Trans ns="privacy" i18nKey="questionnaires.updatedAt" components={{ date: <DateText value={entry.updatedAt} /> }} />;
}

/**
 * DESIGN.md pattern 1 (register list) with pattern 11 (confirm): the answer library, one row per approved answer
 * (the question, the answer as the muted line, who an imported one was given to, when it was given or last changed), searched by words in either. A row opens the
 * answer to edit; its menu also archives it, after a confirmation. On an imported answer the menu corrects the import's
 * customer and date, and undoes the whole import.
 */
export default function AnswerLibrary({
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
  const toast = useActionToast();
  const [editing, setEditing] = useState<QuestionnaireAnswer | null>(null);
  const [correcting, setCorrecting] = useState<QuestionnaireAnswer | null>(null);
  const [undoing, setUndoing] = useState<QuestionnaireAnswer | null>(null);
  const [archiving, setArchiving] = useState<QuestionnaireAnswer | null>(null);
  const [archiveBusy, setArchiveBusy] = useState(false);
  const [archiveError, setArchiveError] = useState("");
  const { q } = route;
  const navigate = useCallback((next: { q?: string; page?: number }) => {
    onNavigateSearch(questionnairesSearch({ status: "library", q, ...next }), { replace: true, settled: true });
  }, [onNavigateSearch, q]);
  const records = usePagedRecordsQuery(
    questionnaireKeys.answerSearch(access, q),
    (before, signal) => listAnswers(access, q, before, signal),
    (failure) => onAccessChange(failure instanceof ApiError ? failure : undefined),
    { numbered: true, page: route.page, onPageChange: (page) => navigate({ page }) },
  );
  const answers = records.page?.items ?? [];
  const hasOrigins = answers.some((entry) => entry.origin);

  function archive() {
    if (!archiving || archiveBusy) return;
    setArchiveBusy(true);
    setArchiveError("");
    void archiveAnswer(access, archiving.id, archiving.revision, withRequestTimeout()).then(
      () => {
        refreshAnswers(queryClient, access);
        setArchiving(null);
        toast.done(t("questionnaires.archiveDone"));
      },
      (failure: unknown) => {
        if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) onAccessChange(failure);
        else if (failure instanceof ControlScopeError) onAccessChange();
        else if (apiErrorCode(failure) === "stale_revision" || (failure instanceof ApiError && failure.status === 404)) {
          refreshAnswers(queryClient, access);
          setArchiving(null);
          toast.failed(t("questionnaires.archiveStale"));
        } else setArchiveError("questionnaires.archiveFailed");
      },
    ).finally(() => setArchiveBusy(false));
  }

  const factHeaders = [
    ...(hasOrigins ? [
      { key: "origin", label: t("questionnaires.import.givenTo") },
      { key: "answered", label: t("questionnaires.import.answeredOn") },
    ] : []),
    { key: "updated", label: t("questionnaires.updated") },
  ];
  const columns: TableColumn<QuestionnaireAnswer>[] = [{
    key: "answer",
    header: t("questionnaires.question"),
    width: proportional(1, { minWidth: 0 }),
    renderCell: (entry) => (
      <RowSummary
        title={(
          <Link
            href={questionnairesHref({ status: "library", q })}
            onClick={(event) => {
              if (!isPlainLinkClick(event)) return;
              event.preventDefault();
              setEditing(entry);
            }}
          >
            <bdi>{entry.question}</bdi>
          </Link>
        )}
        columns={[
          ...(hasOrigins ? [
            { key: "origin", size: "text" as const, content: entry.origin && <bdi>{entry.origin.givenTo}</bdi> },
            { key: "answered", size: "date" as const, content: entry.origin && <DateText value={entry.origin.answeredOn} /> },
          ] : []),
          { key: "updated", size: "date", content: <DateText value={entry.updatedAt} /> },
        ]}
        columnsDetail={<Text type="supporting" color="secondary" maxLines={1}><bdi>{entry.answer}</bdi></Text>}
        meta={<InlineFacts items={[<bdi key="answer">{entry.answer}</bdi>, entry.origin && <OriginName key="origin" origin={entry.origin} />]} />}
        metaTitle={entry.answer}
        date={<AnswerAge entry={entry} />}
        menu={(
          <MoreMenu
            alignment="end"
            label={t("questionnaires.actions")}
            items={[
              { label: t("questionnaires.edit"), onClick: () => setEditing(entry) },
              ...(entry.origin?.importId ? [{ label: t("questionnaires.import.editDetails"), onClick: () => setCorrecting(entry) }] : []),
              { label: t("questionnaires.archive"), variant: "destructive", onClick: () => { setArchiveError(""); setArchiving(entry); } },
              ...(entry.origin?.importId
                ? [{ label: t("questionnaires.import.undo"), variant: "destructive" as const, onClick: () => setUndoing(entry) }] : []),
            ]}
          />
        )}
      />
    ),
  }];

  return (
    <ContentStack>
      {records.page && answers.length === 0 ? (
        q ? (
          <OcEmptyState variant="no-results" headingLevel={2} hint={t("questionnaires.tryOtherWords")}>
            {t("questionnaires.noMatches")}
          </OcEmptyState>
        ) : (
          <EmptyState headingLevel={2} title={t("questionnaires.emptyLibrary")} description={t("questionnaires.emptyLibraryHint")} />
        )
      ) : answers.length > 0 ? (
        <RegisterTable
          kind="records"
          aria-label={t("questionnaires.library")}
          data={answers}
          idKey="id"
          columns={columns}
          factHeaders={factHeaders}
          isOneColumnList
          pagination={(
            <RecordPages label={t("questionnaires.libraryPages")} page={records.pageNumber} hasMore={records.hasNext}
              isDisabled={records.busy} onChange={records.goTo}
              failure={records.pageFailed
                ? { title: t("questionnaires.libraryPageFailed"), onRetry: records.retryPage, isRetrying: records.busy }
                : undefined} />
          )}
        />
      ) : null}
      {records.status === "loading" && <RegionSkeleton label={t("questionnaires.libraryLoading")} rows={2} />}
      {records.status === "error" && (
        <PageFailure
          kind="load"
          title={t("questionnaires.libraryFailed")}
          action={<Button type="button" label={t("actions.retry")} variant="secondary" onClick={() => records.load()} />}
        />
      )}
      <OverlayPresence value={editing}>
        {(entry) => (
          <LibraryAnswerDrawer
            access={access}
            entry={entry}
            onClose={() => setEditing(null)}
            onAuthFailure={onAccessChange}
            onSaved={() => {
              refreshAnswers(queryClient, access);
              setEditing(null);
            }}
          />
        )}
      </OverlayPresence>
      <OverlayPresence value={correcting}>
        {({ origin }) => origin?.importId && (
          <ImportDetailsDrawer access={access} importId={origin.importId} origin={origin} onClose={() => setCorrecting(null)}
            onAuthFailure={onAccessChange} />
        )}
      </OverlayPresence>
      <UndoImportDialog access={access} entry={undoing} onClose={() => setUndoing(null)} onAuthFailure={onAccessChange} />
      <ConfirmDialog
        isOpen={archiving !== null}
        title={t("questionnaires.archiveConfirm")}
        description={t("questionnaires.archiveHint")}
        cancelLabel={t("actions.cancel")}
        actionLabel={t("questionnaires.archive")}
        actionVariant="destructive"
        isBusy={archiveBusy}
        error={archiveError && t(archiveError)}
        onClose={() => { if (!archiveBusy) setArchiving(null); }}
        onConfirm={archive}
      />
    </ContentStack>
  );
}

/** The library's search, at the end of the tabs row (toolbar.md). */
export function AnswerLibrarySearch({ route, onNavigateSearch }: {
  route: QuestionnaireRoute;
  onNavigateSearch: (search: string, options?: NavigateSearchOptions) => void;
}) {
  const { t } = useTranslation("privacy");
  const searchBox = useDebouncedSearch(route.q, (committed) => onNavigateSearch(
    questionnairesSearch({ status: "library", q: committed, page: 1 }), { replace: true, settled: true },
  ), { discardOn: String(route.page) });
  return (
    <FilterBar label={t("questionnaires.searchLibrary")}>
      <TextInput
        label={t("questionnaires.searchAnswers")}
        isLabelHidden
        placeholder={t("questionnaires.searchPlaceholder")}
        type="search"
        startIcon="search"
        enterKeyHint="search"
        value={searchBox.draft}
        onChange={searchBox.onChange}
        onKeyDown={searchBox.onKeyDown}
      />
    </FilterBar>
  );
}
