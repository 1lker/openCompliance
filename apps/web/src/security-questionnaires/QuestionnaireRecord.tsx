import { TabCount } from "../ui/layout/TabCount";
import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useLayoutEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { triggerBlobDownload } from "../policies/transport";
import { useOwnPageHeader } from "../routes/workspaceRouteContext";
import { ApiError, apiErrorCode } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { DateText } from "../ui/DateText";
import { useRecordTitle } from "../ui/documentTitle";
import { useActionToast } from "../ui/feedback";
import { ContentStack, Facts, InlineFacts, Page, PageFailure, RegisterTable, RowSummary, ViewTabs } from "../ui/layout";
import { ActionLink } from "../ui/layout/ActionLink";
import { usePageHostContext } from "../ui/layout/PageHostContext";
import { WayfindingBreadcrumbs } from "../ui/layout/WayfindingBreadcrumbs";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { Person } from "../ui/Person";
import { PageSkeleton } from "../ui/states/PageSkeleton";
import { LifecycleText } from "../ui/status/LifecycleText";
import AnswerQuestionDrawer from "./AnswerQuestionDrawer";
import { questionnaireProgress, questionnaireState } from "./QuestionnaireList";
import { questionnaireKeys, questionnaireQuery, refreshAnswers, rememberQuestionnaire } from "./queries";
import { questionnairesHref } from "./route";
import {
  completeQuestionnaire, exportQuestionnaire, suggestAnswers, type QuestionnaireDetail, type SecurityQuestion,
} from "./transport";

type QuestionTab = "to_review" | "unanswered" | "approved";
/** A question as a table row, keyed by its place in the file. */
type QuestionRow = SecurityQuestion & { id: string };

function inTab(question: SecurityQuestion, tab: QuestionTab): boolean {
  if (tab === "unanswered") return question.state === "open";
  if (tab === "approved") return question.state === "approved";
  return question.state === "suggested" || question.state === "drafted";
}

function emptyTab(tab: QuestionTab, open: boolean): { title: string; description: string } {
  if (tab === "to_review") {
    return {
      title: "Nothing to review",
      description: "Suggested and edited answers wait here until someone approves them.",
    };
  }
  if (tab === "unanswered") {
    return {
      title: "Every question has an answer",
      description: open ? "Review the answers, approve them, then mark the questionnaire complete." : "Every answer was approved before it was completed.",
    };
  }
  return { title: "No approved answers yet", description: "Open a question to write or check its answer, then approve it." };
}

/**
 * DESIGN.md pattern 1 (record detail) with pattern 11 (confirm): one questionnaire with the facts the person
 * answering needs (who sent it, when it is due, progress), its questions as list rows under To review, Unanswered
 * and Approved tabs, a row click to answer, Suggest answers and Export CSV as header actions, and Complete as the one
 * primary action once every answer is approved.
 */
export default function QuestionnaireRecord({
  access,
  questionnaireId,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  questionnaireId: string;
  onAccessChange: (error?: ApiError) => void;
}) {
  useOwnPageHeader(true);
  const host = usePageHostContext();
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const query = useQuery(questionnaireQuery(access, questionnaireId));
  const heading = useRef<HTMLHeadingElement>(null);
  const [chosenTab, setTab] = useState<QuestionTab | null>(null);
  const [answering, setAnswering] = useState<SecurityQuestion | null>(null);
  const [completing, setCompleting] = useState(false);
  const [completeBusy, setCompleteBusy] = useState(false);
  const [completeError, setCompleteError] = useState("");
  const [suggesting, setSuggesting] = useState(false);
  const [exporting, setExporting] = useState(false);
  const detail = query.data;
  useRecordTitle(detail?.questionnaire.title);

  useLayoutEffect(() => {
    if (detail) heading.current?.focus();
  }, [detail?.questionnaire.id]);

  const failure = query.error;
  const refused = failure instanceof ControlScopeError
    || (failure instanceof ApiError && (failure.status === 401 || failure.status === 403));
  useLayoutEffect(() => {
    if (refused) onAccessChange(failure instanceof ApiError ? failure : undefined);
  }, [refused]);

  const crumbs = (title: string) => (
    <Breadcrumbs label="Questionnaire navigation">
      <BreadcrumbItem href={questionnairesHref()}>Security questionnaires</BreadcrumbItem>
      <BreadcrumbItem isCurrent>{title}</BreadcrumbItem>
    </Breadcrumbs>
  );

  if (!detail) {
    if (failure instanceof ApiError && failure.status === 404) {
      return (
        <Page type="record" title="Questionnaire" breadcrumbs={crumbs("Questionnaire")}>
          <EmptyState
            headingLevel={2}
            title="Questionnaire unavailable"
            description="It does not exist in this workspace."
            actions={<ActionLink href={questionnairesHref()} label="Back to questionnaires" />}
          />
        </Page>
      );
    }
    if (failure && !refused) {
      return (
        <Page type="record" title="Questionnaire" breadcrumbs={crumbs("Questionnaire")}>
          <PageFailure kind="load" title="Could not load this questionnaire." onRetry={() => void query.refetch()} />
        </Page>
      );
    }
    return (
      <Page type="record" hideHeader>
        <ContentStack>
          <WayfindingBreadcrumbs areaBreadcrumbs={host?.areaBreadcrumbs} screenBreadcrumbs={crumbs("Questionnaire")} />
          <PageSkeleton kind="record" label="Loading questionnaire" />
        </ContentStack>
      </Page>
    );
  }

  const { questionnaire, questions } = detail;
  const open = questionnaire.status === "open";
  const ready = questionnaire.questionCount > 0 && questionnaire.approvedCount === questionnaire.questionCount;
  const counts = {
    to_review: questions.filter((question) => inTab(question, "to_review")).length,
    unanswered: questions.filter((question) => inTab(question, "unanswered")).length,
    approved: questions.filter((question) => inTab(question, "approved")).length,
  };
  const tab: QuestionTab = chosenTab
    ?? (!open ? "approved" : counts.to_review > 0 ? "to_review" : counts.unanswered > 0 ? "unanswered" : "approved");
  const shown = questions.filter((question) => inTab(question, tab));

  const refuse = (error: unknown) => {
    if (error instanceof ApiError && (error.status === 401 || error.status === 403)) onAccessChange(error);
    else if (error instanceof ControlScopeError) onAccessChange();
    else return false;
    return true;
  };
  const stale = () => {
    setAnswering(null);
    toast.failed("This questionnaire changed. It now shows its latest state.");
    void queryClient.invalidateQueries({ queryKey: questionnaireKeys.detail(access, questionnaireId), exact: true });
  };
  const saved = (next: QuestionnaireDetail) => rememberQuestionnaire(queryClient, access, next);

  function suggest() {
    if (suggesting) return;
    setSuggesting(true);
    void suggestAnswers(access, questionnaireId, withRequestTimeout()).then(
      (next) => {
        saved(next);
        if (next.filled > 0) setTab("to_review");
        toast.done(next.filled === 0
          ? "No new suggestions. Add answers to the library or publish policies that cover these questions."
          : next.filled === 1 ? "1 answer suggested. Review it before approving." : `${next.filled} answers suggested. Review them before approving.`);
      },
      (error: unknown) => {
        if (refuse(error)) return;
        if (apiErrorCode(error) === "questionnaire_completed") stale();
        else toast.failed("Could not suggest answers. Try again.");
      },
    ).finally(() => setSuggesting(false));
  }

  function download() {
    if (exporting) return;
    setExporting(true);
    void exportQuestionnaire(access, questionnaireId, withRequestTimeout()).then(
      ({ blob, filename }) => {
        triggerBlobDownload(blob, filename);
        toast.done("Approved answers exported as CSV.");
      },
      (error: unknown) => {
        if (!refuse(error)) toast.failed("Could not export the answers.");
      },
    ).finally(() => setExporting(false));
  }

  function complete() {
    if (completeBusy) return;
    setCompleteBusy(true);
    setCompleteError("");
    void completeQuestionnaire(access, questionnaireId, withRequestTimeout()).then(
      (next) => {
        saved(next);
        setCompleting(false);
        toast.done("Questionnaire completed. Its answers can no longer change.");
      },
      (error: unknown) => {
        if (refuse(error)) return;
        const code = apiErrorCode(error);
        if (code === "questionnaire_not_ready" || code === "questionnaire_completed") {
          setCompleting(false);
          stale();
        } else setCompleteError("Could not complete the questionnaire. Try again.");
      },
    ).finally(() => setCompleteBusy(false));
  }

  const columns: TableColumn<QuestionRow>[] = [{
    key: "question",
    header: "Question",
    width: proportional(1, { minWidth: 0 }),
    renderCell: (question) => {
      const facts = [question.answer ? <bdi key="answer">{question.answer}</bdi> : question.section && <bdi key="section">{question.section}</bdi>];
      return (
        <RowSummary
          title={open ? (
            <Link
              href={questionnairesHref({ questionnaireId })}
              onClick={(event) => {
                event.preventDefault();
                setAnswering(question);
              }}
            >
              <bdi>{question.question}</bdi>
            </Link>
          ) : <Text><bdi>{question.question}</bdi></Text>}
          status={<LifecycleText kind="questionnaire_question" state={question.state} />}
          meta={<InlineFacts items={facts} />}
          metaTitle={question.answer ?? undefined}
        />
      );
    },
  }];

  return (
    <Page
      type="record"
      breadcrumbs={crumbs(questionnaire.title)}
      title={questionnaire.title}
      status={<LifecycleText kind="questionnaire" state={questionnaireState(questionnaire)} />}
      headingRef={heading}
      primaryAction={open ? (
        <Button
          label="Complete"
          variant="primary"
          isDisabled={!ready}
          tooltip={ready ? undefined : "Approve every answer first."}
          onClick={() => { setCompleteError(""); setCompleting(true); }}
        />
      ) : undefined}
      secondaryActions={(
        <>
          {open && <Button label="Suggest answers" variant="secondary" isLoading={suggesting} onClick={suggest} />}
          <Button
            label="Export CSV"
            variant="secondary"
            isLoading={exporting}
            isDisabled={questionnaire.approvedCount === 0}
            tooltip={questionnaire.approvedCount === 0 ? "Approve an answer first." : undefined}
            onClick={download}
          />
        </>
      )}
      notice={query.isRefetchError ? (
        <PageFailure kind="refresh" title="Could not refresh this questionnaire." onRetry={() => void query.refetch()} />
      ) : undefined}
      facts={(
        <Facts placement="page">
          <MetadataListItem label="Sent by"><bdi>{questionnaire.requester}</bdi></MetadataListItem>
          {questionnaire.dueOn && <MetadataListItem label="Due"><DateText value={questionnaire.dueOn} /></MetadataListItem>}
          <MetadataListItem label="Uploaded">
            <Person person={questionnaire.createdBy} secondary={<DateText value={questionnaire.createdAt} />} inline />
          </MetadataListItem>
          <MetadataListItem label="Progress">{questionnaireProgress(questionnaire)}</MetadataListItem>
          {questionnaire.completedBy && questionnaire.completedAt && (
            <MetadataListItem label="Completed">
              <Person person={questionnaire.completedBy} secondary={<DateText value={questionnaire.completedAt} />} inline />
            </MetadataListItem>
          )}
        </Facts>
      )}
      overlays={(
        <>
          <OverlayPresence value={answering}>
            {(question) => (
              <AnswerQuestionDrawer
                access={access}
                questionnaireId={questionnaireId}
                question={question}
                onClose={() => setAnswering(null)}
                onStale={stale}
                onAuthFailure={onAccessChange}
                onSaved={(next, addedToLibrary) => {
                  saved(next);
                  if (addedToLibrary) refreshAnswers(queryClient, access);
                  setAnswering(null);
                  toast.done(addedToLibrary ? "Answer saved and added to the library." : "Answer saved.");
                }}
              />
            )}
          </OverlayPresence>
          <ConfirmDialog
            isOpen={completing}
            title="Complete this questionnaire?"
            description="Its answers are fixed as sent and can no longer change. You can still export them."
            actionLabel="Complete"
            isBusy={completeBusy}
            error={completeError}
            onClose={() => { if (!completeBusy) setCompleting(false); }}
            onConfirm={complete}
          />
        </>
      )}
    >
      <ContentStack>
        <ViewTabs
          label="Questions"
          tabs={[
            ...(open ? [
              { id: "to_review", label: "To review", endContent: <TabCount value={counts.to_review} />, href: questionnairesHref({ questionnaireId }) },
              { id: "unanswered", label: "Unanswered", endContent: <TabCount value={counts.unanswered} />, href: questionnairesHref({ questionnaireId }) },
            ] : []),
            { id: "approved", label: "Approved", endContent: <TabCount value={counts.approved} />, href: questionnairesHref({ questionnaireId }) },
          ]}
          currentId={tab}
          onSelect={(id) => setTab(id === "unanswered" ? "unanswered" : id === "approved" ? "approved" : "to_review")}
          end={(
            <Text type="supporting" color="secondary" hasTabularNumbers>
              {questionnaire.questionCount === 1 ? "1 question" : `${questionnaire.questionCount} questions`}
            </Text>
          )}
        />
        {shown.length === 0 ? (
          <EmptyState isCompact headingLevel={2} title={emptyTab(tab, open).title} description={emptyTab(tab, open).description} />
        ) : (
          <RegisterTable
            kind="records"
            aria-label="Questions"
            data={shown.map((question) => ({ ...question, id: String(question.position) }))}
            idKey="id"
            columns={columns}
            isOneColumnList
          />
        )}
      </ContentStack>
    </Page>
  );
}
