import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useQueryClient } from "@tanstack/react-query";
import { useCallback, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { usePagedRecordsQuery } from "../data/usePagedRecordsQuery";
import { ScopePageActions } from "../program-scope/ScopeRecords";
import { ApiError, apiErrorCode } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { useDebouncedSearch } from "../ui/forms/useDebouncedSearch";
import { ContentStack, FilterBar, InlineFacts, RecordPages, RegisterTable, RowSummary } from "../ui/layout";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { isPlainLinkClick } from "../ui/plainLinkClick";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import LibraryAnswerDrawer from "./LibraryAnswerDrawer";
import { questionnaireKeys, refreshAnswers } from "./queries";
import { questionnairesHref, questionnairesSearch, type QuestionnaireRoute } from "./route";
import { archiveAnswer, listAnswers, type QuestionnaireAnswer } from "./transport";

/**
 * DESIGN.md pattern 1 (register list) with pattern 11 (confirm): the answer library, one row per approved answer
 * (the question, the answer as the muted line, when it last changed), searched by words in either. A row opens the
 * answer to edit; its menu also archives it, after a confirmation.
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
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const [editing, setEditing] = useState<QuestionnaireAnswer | null>(null);
  const [archiving, setArchiving] = useState<QuestionnaireAnswer | null>(null);
  const [archiveBusy, setArchiveBusy] = useState(false);
  const [archiveError, setArchiveError] = useState("");
  const { q } = route;
  const navigate = useCallback((next: { q?: string; page?: number }) => {
    onNavigateSearch(questionnairesSearch({ status: "library", q, ...next }), { replace: true, settled: true });
  }, [onNavigateSearch, q]);
  const searchBox = useDebouncedSearch(q, (committed) => navigate({ q: committed, page: 1 }), {
    discardOn: String(route.page),
  });
  const records = usePagedRecordsQuery(
    questionnaireKeys.answerSearch(access, q),
    (before, signal) => listAnswers(access, q, before, signal),
    (failure) => onAccessChange(failure instanceof ApiError ? failure : undefined),
    { numbered: true, page: route.page, onPageChange: (page) => navigate({ page }) },
  );
  const answers = records.page?.items ?? [];

  function archive() {
    if (!archiving || archiveBusy) return;
    setArchiveBusy(true);
    setArchiveError("");
    void archiveAnswer(access, archiving.id, archiving.revision, withRequestTimeout()).then(
      () => {
        refreshAnswers(queryClient, access);
        setArchiving(null);
        toast.done("Answer archived. Questionnaires that used it keep their answers.");
      },
      (failure: unknown) => {
        if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) onAccessChange(failure);
        else if (failure instanceof ControlScopeError) onAccessChange();
        else if (apiErrorCode(failure) === "stale_revision" || (failure instanceof ApiError && failure.status === 404)) {
          refreshAnswers(queryClient, access);
          setArchiving(null);
          toast.failed("This answer changed. The library now shows its latest state.");
        } else setArchiveError("Could not archive the answer. Try again.");
      },
    ).finally(() => setArchiveBusy(false));
  }

  const columns: TableColumn<QuestionnaireAnswer>[] = [{
    key: "answer",
    header: "Answer",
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
        meta={<InlineFacts items={[<bdi key="answer">{entry.answer}</bdi>]} />}
        metaTitle={entry.answer}
        date={<>Updated <DateText value={entry.updatedAt} /></>}
        menu={(
          <MoreMenu
            alignment="end"
            label="Answer actions"
            items={[
              { label: "Edit", onClick: () => setEditing(entry) },
              { label: "Archive", variant: "destructive", onClick: () => { setArchiveError(""); setArchiving(entry); } },
            ]}
          />
        )}
      />
    ),
  }];

  return (
    <ContentStack>
      <FilterBar label="Search the answer library">
        <TextInput
          label="Search answers"
          isLabelHidden
          placeholder="Search questions and answers"
          type="search"
          enterKeyHint="search"
          value={searchBox.draft}
          onChange={searchBox.onChange}
          onKeyDown={searchBox.onKeyDown}
        />
      </FilterBar>
      {records.page && answers.length === 0 ? (
        <EmptyState
          headingLevel={2}
          title={q ? "No answers match" : "No answers in the library yet"}
          description={q
            ? "Try other words from the question or the answer."
            : "Add the answers you give often, or save an approved answer to the library from a questionnaire. Later questionnaires are filled from it."}
        />
      ) : answers.length > 0 ? (
        <RegisterTable
          kind="records"
          aria-label="Answer library"
          data={answers}
          idKey="id"
          columns={columns}
          isOneColumnList
          pagination={(
            <RecordPages label="Answer library pages" page={records.pageNumber} hasMore={records.hasNext}
              isDisabled={records.busy} onChange={records.goTo}
              failure={records.pageFailed
                ? { title: "Could not load this page of answers.", onRetry: records.retryPage, isRetrying: records.busy }
                : undefined} />
          )}
        />
      ) : null}
      <ScopePageActions label="answers" status={records.status} hasOlder={false} load={() => records.load()} />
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
      <ConfirmDialog
        isOpen={archiving !== null}
        title="Archive this answer?"
        description="It is no longer suggested for new questions. Questionnaires that already used it keep their answers."
        actionLabel="Archive"
        actionVariant="destructive"
        isBusy={archiveBusy}
        error={archiveError}
        onClose={() => { if (!archiveBusy) setArchiving(null); }}
        onConfirm={archive}
      />
    </ContentStack>
  );
}
