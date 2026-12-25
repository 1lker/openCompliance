import { useDraftingAction } from "../ai-drafting/DraftAction";
import { useTranslation } from "react-i18next";
import { formatNumber } from "../i18n";
import { formatInlineCount, translate } from "../i18n/privacy";
import { TabCount } from "../ui/layout/TabCount";
import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useLayoutEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { inboxKeys } from "../inbox/transport";
import { ControlScopeError } from "../controls/transport";
import { useOwnPageHeader } from "../routes/workspaceRouteContext";
import { ApiError, apiErrorCode } from "../shared/apiError";
import { EXPORT_TIMEOUT_MS, withRequestTimeout } from "../shared/timeouts";
import { DateText } from "../ui/DateText";
import { useRecordTitle } from "../ui/documentTitle";
import { useActionToast } from "../ui/feedback";
import { Actions, ContentStack, Facts, InlineFacts, Notice, Page, PageFailure, PageHeaderMenu, RegisterTable, RowSummary, ViewTabs } from "../ui/layout";
import { usePageHostContext } from "../ui/layout/PageHostContext";
import { WayfindingBreadcrumbs } from "../ui/layout/WayfindingBreadcrumbs";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { Person } from "../ui/Person";
import { RecordNotFound } from "../ui/states";
import { PageSkeleton } from "../ui/states/PageSkeleton";
import { LifecycleText } from "../ui/status/LifecycleText";
import AnswerQuestionDrawer from "./AnswerQuestionDrawer";
import { languageName } from "./AnswerSource";
import { opensWith } from "./choice";
import { questionnaireProgress, questionnaireState } from "./QuestionnaireList";
import { questionnaireKeys, questionnaireQuery, refreshAnswers, rememberQuestionnaire } from "./queries";
import { TRUST_CENTER_ACTOR, trustCenterActor } from "../trust-center/privacyActor";
import { QuestionnaireOutcome } from "./QuestionnaireOutcome";
import { replyDraft } from "./reply";
import { questionnairesHref } from "./route";
import {
  completeQuestionnaire, exportQuestionnaire, hasCommentPlace, manageVisitorQuestionnaire, suggestAnswers, type QuestionnaireDetail, type SecurityQuestion,
} from "./transport";
import { csvSeparator, saveBlob } from "../shared/download";
import { useBulkDraft } from "./useBulkDraft";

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
      title: translate("questionnaires.nothingToReview"),
      description: translate("questionnaires.reviewHint"),
    };
  }
  if (tab === "unanswered") {
    return {
      title: translate("questionnaires.allAnswered"),
      description: open ? translate("questionnaires.allAnsweredHint") : translate("questionnaires.allApproved"),
    };
  }
  return { title: translate("questionnaires.noApproved"), description: translate("questionnaires.noApprovedHint") };
}

/** Whether the customer's file takes only the choice of an answer, as it has no place for the text beside it. */
function isTextLeftOut({ answerPlace, choice, answer }: SecurityQuestion): boolean {
  return Boolean(answerPlace && !hasCommentPlace(answerPlace) && choice && answer && choice !== answer);
}

/**
 * DESIGN.md pattern 1 (record detail) with pattern 11 (confirm): one questionnaire with the facts the person
 * answering needs (who sent it, when it is due, progress), its questions as list rows under To review, Unanswered
 * and Approved tabs, a row click to answer, Suggest answers (and Draft with AI, when drafting is on) over the unanswered questions, Download answered file (the customer's own file with the approved answers in it, the primary action once complete)
 * and Download CSV as header actions, and Complete as the one
 * primary action once every answer is approved.
 */
export default function QuestionnaireRecord({
  access,
  questionnaireId,
  onDeclined,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  questionnaireId: string;
  onDeclined: () => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("privacy");
  useOwnPageHeader(true);
  const host = usePageHostContext();
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const query = useQuery(questionnaireQuery(access, questionnaireId));
  const heading = useRef<HTMLHeadingElement>(null);
  const [chosenTab, setTab] = useState<QuestionTab | null>(null);
  const questionsTable = useRef<HTMLTableElement>(null);
  const [answering, setAnswering] = useState<SecurityQuestion | null>(null);
  const [completing, setCompleting] = useState(false);
  const [completeBusy, setCompleteBusy] = useState(false);
  const [completeError, setCompleteError] = useState("");
  const [suggesting, setSuggesting] = useState(false);
  const [exporting, setExporting] = useState<"csv" | "file" | null>(null);
  const drafting = useDraftingAction(access);
  const [confirmingDraft, setConfirmingDraft] = useState(false);
  const answeringPosition = useRef<number | null>(null);
  answeringPosition.current = answering?.position ?? null;
  const bulk = useBulkDraft(access, questionnaireId, answeringPosition, (next) => rememberQuestionnaire(queryClient, access, next));
  const [action, setAction] = useState<"decline" | "erase_contact" | null>(null);
  const manage = useMutation({
    mutationFn: (choice: "decline" | "erase_contact") =>
      manageVisitorQuestionnaire(access, questionnaireId, choice, withRequestTimeout()),
    onSuccess: async (updated) => {
      const key = questionnaireKeys.detail(access, questionnaireId);
      await queryClient.cancelQueries({ queryKey: key, exact: true });
      // Drop cached pages containing the visitor's name, even if a subsequent read fails.
      for (const status of ["open", "completed"] as const) {
        queryClient.removeQueries({ queryKey: questionnaireKeys.list(access, status), exact: true });
      }
      setAction(null);
      if (updated) {
        queryClient.setQueryData<QuestionnaireDetail>(key, (previous) =>
          previous ? { ...previous, questionnaire: updated } : undefined);
        toast.done(t("questionnaires.erased"));
      } else {
        queryClient.removeQueries({ queryKey: key, exact: true });
        void queryClient.invalidateQueries({ queryKey: inboxKeys.page(access, null), exact: true });
        void queryClient.invalidateQueries({ queryKey: inboxKeys.unread(access), exact: true });
        onDeclined();
        toast.done(t("questionnaires.declined"));
      }
    },
    onError: (error) => {
      if (error instanceof ControlScopeError || (error instanceof ApiError && [401, 403].includes(error.status))) {
        onAccessChange(error instanceof ApiError ? error : undefined);
      }
    },
  });
  const detail = query.data;
  useRecordTitle(detail?.questionnaire.title);

  useLayoutEffect(() => {
    if (detail) heading.current?.focus();
  }, [detail?.questionnaire.id]);

  // Filling the answers opens another tab, and the button that did it leaves the page: the list takes its focus.
  useLayoutEffect(() => {
    if (chosenTab && document.activeElement === document.body) questionsTable.current?.focus({ preventScroll: true });
  }, [chosenTab]);

  const failure = query.error;
  const refused = failure instanceof ControlScopeError
    || (failure instanceof ApiError && (failure.status === 401 || failure.status === 403));
  useLayoutEffect(() => {
    if (refused) onAccessChange(failure instanceof ApiError ? failure : undefined);
  }, [refused]);

  const retry = <Button label={t("actions.retry")} variant="secondary" onClick={() => void query.refetch()} />;
  const crumbs = (title: string) => (
    <Breadcrumbs label={t("questionnaires.navigation")}>
      <BreadcrumbItem href={questionnairesHref()}>{t("questionnaires.title")}</BreadcrumbItem>
      <BreadcrumbItem isCurrent>{title}</BreadcrumbItem>
    </Breadcrumbs>
  );

  if (!detail) {
    if (failure instanceof ApiError && failure.status === 404) {
      return (
        <Page type="record" title={t("questionnaires.questionnaire")} breadcrumbs={crumbs(t("questionnaires.questionnaire"))}>
          <RecordNotFound
            title={t("questionnaires.unavailable")}
            description={t("questionnaires.missing")}
            back={{ href: questionnairesHref(), label: t("questionnaires.back") }}
          />
        </Page>
      );
    }
    if (failure && !refused) {
      return (
        <Page type="record" title={t("questionnaires.questionnaire")} breadcrumbs={crumbs(t("questionnaires.questionnaire"))}>
          <PageFailure kind="load" title={t("questionnaires.loadFailed")} action={retry} />
        </Page>
      );
    }
    return (
      <Page type="record" hideHeader>
        <ContentStack>
          <WayfindingBreadcrumbs areaBreadcrumbs={host?.areaBreadcrumbs} screenBreadcrumbs={crumbs(t("questionnaires.questionnaire"))} />
          <PageSkeleton kind="record" label={t("questionnaires.loading")} hasOutcome />
        </ContentStack>
      </Page>
    );
  }

  const { questionnaire, questions } = detail;
  const hasFile = questionnaire.originalName !== null;
  /** Answers the customer's file gets, whole: approved, with a place for the choice and for the text beside it. */
  const placed = questions.filter((question) => question.state === "approved" && question.answerPlace);
  const written = placed.filter((question) => !isTextLeftOut(question)).length;
  /** Questions whose answer has no sure place in the customer's file. */
  const withoutCell = hasFile ? questions.filter((question) => !question.answerPlace).length : 0;
  const withoutText = questions.filter(isTextLeftOut).length;
  const open = questionnaire.status === "open";
  const visitor = questionnaire.createdBy.id === TRUST_CENTER_ACTOR;
  const ready = questionnaire.questionCount > 0 && questionnaire.approvedCount === questionnaire.questionCount;
  const counts = {
    to_review: questions.filter((question) => inTab(question, "to_review")).length,
    unanswered: questions.filter((question) => inTab(question, "unanswered")).length,
    approved: questions.filter((question) => inTab(question, "approved")).length,
  };
  const tab: QuestionTab = chosenTab
    ?? (!open ? "approved" : counts.to_review > 0 ? "to_review" : counts.unanswered > 0 ? "unanswered" : "approved");
  const shown = questions.filter((question) => inTab(question, tab));

  // Over the questions it fills while they are on screen, else with the page's other actions.
  const onUnanswered = open && tab === "unanswered" && counts.unanswered > 0;
  const suggestButton = (
    <Button label={t("questionnaires.suggest")} variant="secondary" isLoading={suggesting} isDisabled={bulk.progress !== null} onClick={suggest} />
  );

  const fileButton = (variant: "primary" | "secondary") => (
    <Button
      label={t("questionnaires.downloadFile")}
      variant={variant}
      isLoading={exporting === "file"}
      isDisabled={placed.length === 0 || exporting === "csv"}
      tooltip={placed.length === 0 ? t("questionnaires.approveOne") : undefined}
      onClick={() => void download("file")}
    />
  );

  const refuse = (error: unknown) => {
    if (error instanceof ApiError && (error.status === 401 || error.status === 403)) onAccessChange(error);
    else if (error instanceof ControlScopeError) onAccessChange();
    else return false;
    return true;
  };
  const readAgain = () => queryClient.invalidateQueries({ queryKey: questionnaireKeys.detail(access, questionnaireId), exact: true });
  const stale = () => {
    toast.failed(t("questionnaires.stale"));
    void readAgain();
  };
  /** Gives the open panel the question as it stands now; what the person wrote there stays. */
  const refreshAnswering = async (position: number) => {
    const latest = await query.refetch();
    const question = latest.data?.questions.find((entry) => entry.position === position);
    if (question) setAnswering((current) => current?.position === position ? question : current);
  };
  const saved = (next: QuestionnaireDetail) => rememberQuestionnaire(queryClient, access, next);

  function suggest() {
    if (suggesting) return;
    setSuggesting(true);
    void suggestAnswers(access, questionnaireId, withRequestTimeout()).then(
      (next) => {
        saved(next);
        if (next.filled > 0) setTab("to_review");
        toast.done(t("questionnaires.suggestions", { count: next.filled, value: formatInlineCount(next.filled) }));
      },
      (error: unknown) => {
        if (refuse(error)) return;
        if (apiErrorCode(error) === "questionnaire_completed") stale();
        else toast.failed(t("questionnaires.suggestFailed"));
      },
    ).finally(() => setSuggesting(false));
  }

  function draftAll() {
    setConfirmingDraft(false);
    void bulk.start(counts.unanswered).then((end) => {
      if (!end) return;
      if (end.kind === "stopped") {
        // The server may have stored the draft it was asked for last.
        void readAgain();
      } else if (end.kind === "done") {
        if (end.filled > 0) setTab("to_review");
        if (end.failed > 0) toast.failed(t("questionnaires.draftsFailed", { count: end.failed, value: formatInlineCount(end.failed) }));
        else toast.done(t("questionnaires.drafted", { count: end.filled, value: formatInlineCount(end.filled) }));
      } else if (end.kind === "off") toast.failed(t("questionnaires.draftAllOff"));
      else if (end.kind === "paused") toast.failed(t("aiDraft.paused"));
      else if (!refuse(end.error)) {
        if (apiErrorCode(end.error) === "questionnaire_completed") stale();
        else toast.failed(t("questionnaires.draftAllFailed"));
      }
    });
  }

  async function download(format: "csv" | "file", reply = false) {
    if (exporting) return;
    setExporting(format);
    try {
      // Writing the answers into a file takes longer than a read, and each file has its own time.
      const exported = (kind: "csv" | "file") => exportQuestionnaire(access, questionnaireId, kind, withRequestTimeout(undefined, EXPORT_TIMEOUT_MS),
        reply ? undefined : csvSeparator());
      const { blob, filename, sent } = await exported(format).then(
        (file) => ({ ...file, sent: format }),
        // An email can always go with the answers as rows.
        async (error: unknown) => {
          if (!reply || format === "csv" || !(error instanceof ApiError) || error.status !== 503) throw error;
          return { ...await exported("csv"), sent: "csv" as const };
        },
      );
      if (reply && !open && questionnaire.requesterEmail) {
        const attachments: Parameters<typeof replyDraft>[3] = [{ format: sent, answers: blob }];
        // What the customer's file has no place for goes along as CSV.
        const partly = sent === "file" && written < questions.length;
        if (partly) attachments.push({ format: "csv", answers: (await exported("csv")).blob });
        const message = sent === "csv" ? "questionnaires.message" : partly ? "questionnaires.messageBoth" : "questionnaires.messageFile";
        const draft = await replyDraft(questionnaire.requesterEmail, t("questionnaires.subject"), t(message), attachments);
        saveBlob(draft, t("questionnaires.draftName"));
        toast.done(t("questionnaires.verifyRecipient"));
      } else {
        saveBlob(blob, filename);
        toast.done(format === "csv" ? t("questionnaires.exported") : written === questions.length
          ? t("questionnaires.fileFilled")
          : t("questionnaires.filePartlyFilled", { written: formatNumber(written), total: formatNumber(questions.length) }));
      }
    } catch (error) {
      if (!refuse(error)) toast.failed(t(format === "file" ? "questionnaires.fillFailed" : "questionnaires.exportFailed"));
    } finally {
      setExporting(null);
    }
  }

  function complete() {
    if (completeBusy) return;
    setCompleteBusy(true);
    setCompleteError("");
    void completeQuestionnaire(access, questionnaireId, withRequestTimeout()).then(
      (next) => {
        saved(next);
        setCompleting(false);
        toast.done(t("questionnaires.completed"));
      },
      (error: unknown) => {
        if (refuse(error)) return;
        const code = apiErrorCode(error);
        if (code === "questionnaire_not_ready" || code === "questionnaire_completed") {
          setCompleting(false);
          stale();
        } else setCompleteError("questionnaires.completeFailed");
      },
    ).finally(() => setCompleteBusy(false));
  }

  const columns: TableColumn<QuestionRow>[] = [{
    key: "question",
    header: t("questionnaires.question"),
    width: proportional(1, { minWidth: 0 }),
    renderCell: (question) => {
      const facts = [hasFile && !question.answerPlace && t("questionnaires.onlyCsv"), isTextLeftOut(question) && t("questionnaires.textOnlyCsv"),
      question.answerLanguage && question.state !== "approved"
        && t("questionnaires.answerLanguage", { language: languageName(question.answerLanguage) }),
      question.choice && !opensWith(question.answer ?? "", question.choice) && <bdi key="choice">{question.choice}</bdi>,
      question.answer ? <bdi key="answer">{question.answer}</bdi> : question.section && <bdi key="section">{question.section}</bdi>];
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
          columns={[
            { key: "answer", size: "time", content: <InlineFacts items={facts} /> },
          ]}
          meta={<InlineFacts items={facts} />}
          metaTitle={question.answer ?? undefined}
        />
      );
    },
  }];

  // An open question shows its section, an answered one its answer. A column no row fills has no name.
  const factHeaders = shown.some((question) => question.answer) ? [{ key: "answer", label: t("questionnaires.answer") }]
    : shown.some((question) => question.section) ? [{ key: "answer", label: t("questionnaires.section") }]
    : undefined;

  return (
    <Page
      type="record"
      breadcrumbs={crumbs(questionnaire.title)}
      title={questionnaire.title}
      status={<LifecycleText kind="questionnaire" state={questionnaireState(questionnaire)} />}
      headingRef={heading}
      primaryAction={open ? (
        <Button
          label={t("questionnaires.complete")}
          variant="primary"
          isDisabled={!ready}
          tooltip={ready ? undefined : t("questionnaires.approveAll")}
          onClick={() => { setCompleteError(""); setCompleting(true); }}
        />
      ) : questionnaire.requesterEmail ? (
        <Button label={t("questionnaires.draft")} variant="primary" isDisabled={exporting !== null}
          onClick={() => void download(hasFile ? "file" : "csv", true)} />
      ) : hasFile ? fileButton("primary") : undefined}
      secondaryActions={(
        <>
          {open && !onUnanswered && suggestButton}
          {hasFile && (open || questionnaire.requesterEmail) && fileButton("secondary")}
          <Button
            label={t("questionnaires.export")}
            variant="secondary"
            isLoading={exporting === "csv"}
            isDisabled={questionnaire.approvedCount === 0 || exporting === "file"}
            tooltip={questionnaire.approvedCount === 0 ? t("questionnaires.approveOne") : undefined}
            onClick={() => void download("csv")}
          />
          {visitor && questionnaire.requesterEmail && (
            <PageHeaderMenu label={t("questionnaires.more")} items={[{
              label: t(open ? "questionnaires.decline" : "questionnaires.erase"),
              variant: "destructive",
              isDisabled: suggesting || exporting !== null || completeBusy || manage.isPending,
              onClick: () => {
                manage.reset();
                setAction(open ? "decline" : "erase_contact");
              },
            }]} />
          )}
        </>
      )}
      notice={query.isRefetchError ? (
        <PageFailure kind="refresh" title={t("questionnaires.refreshFailed")} action={retry} />
      ) : bulk.progress ? (
        <Notice
          status="info"
          title={t("questionnaires.draftingProgress", { done: formatNumber(bulk.progress.done), total: formatNumber(bulk.progress.total) })}
          description={t("questionnaires.draftingKeepOpen")}
          action={<Button label={t("questionnaires.draftStop")} variant="secondary" onClick={bulk.stop} />}
        />
      ) : undefined}
      plainFacts
      leadFacts={[t("questionnaires.due"), t("questionnaires.progress")]}
      facts={(
        <Facts placement="page">
          <MetadataListItem label={t("questionnaires.sender")}><bdi>{visitor && !questionnaire.requesterEmail ? t("questionnaires.removed") : questionnaire.requester}</bdi></MetadataListItem>
          {questionnaire.requesterEmail && (
            <MetadataListItem label={t("questionnaires.replyTo")}><bdi>{questionnaire.requesterEmail}</bdi></MetadataListItem>
          )}
          {questionnaire.dueOn && <MetadataListItem label={t("questionnaires.due")}><DateText value={questionnaire.dueOn} /></MetadataListItem>}
          <MetadataListItem label={t("questionnaires.uploaded")}>
            <Person person={visitor ? trustCenterActor() : questionnaire.createdBy} secondary={<DateText value={questionnaire.createdAt} />} inline />
          </MetadataListItem>
          {(questionnaire.originalName ?? questionnaire.originalProblem) && (
            <MetadataListItem label={t("questionnaires.originalFile")}>
              {questionnaire.originalProblem ? t(`questionnaires.fileProblem.${questionnaire.originalProblem}`) : (
                <InlineFacts tone="body" items={[
                  <bdi key="name">{questionnaire.originalName}</bdi>,
                  withoutCell > 0 && t("questionnaires.onlyCsvCount", { count: withoutCell, value: formatInlineCount(withoutCell) }),
                  withoutText > 0 && t("questionnaires.textOnlyCsvCount", { count: withoutText, value: formatInlineCount(withoutText) }),
                ]} />
              )}
            </MetadataListItem>
          )}
          <MetadataListItem label={t("questionnaires.progress")}>{questionnaireProgress(questionnaire)}</MetadataListItem>
          {questionnaire.completedBy && questionnaire.completedAt && (
            <MetadataListItem label={t("questionnaires.completedBy")}>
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
                visitor={visitor}
                hasFile={hasFile}
                access={access}
                questionnaireId={questionnaireId}
                question={question}
                onClose={() => setAnswering(null)}
                returnFocusFallbackRef={questionsTable}
                onStale={() => refreshAnswering(question.position)}
                onAuthFailure={onAccessChange}
                onSaved={(next, addedToLibrary) => {
                  saved(next);
                  if (addedToLibrary) refreshAnswers(queryClient, access);
                  setAnswering(null);
                  toast.done(addedToLibrary ? t("questionnaires.savedAndAdded") : t("questionnaires.saved"));
                }}
              />
            )}
          </OverlayPresence>
          <ConfirmDialog
            isOpen={action !== null}
            title={t(action === "decline" ? "questionnaires.declineTitle" : "questionnaires.eraseTitle")}
            description={t(action === "decline" ? "questionnaires.declineHint" : "questionnaires.eraseHint")}
            cancelLabel={t("actions.cancel")}
            actionLabel={t(action === "decline" ? "questionnaires.decline" : "questionnaires.erase")}
            actionVariant="destructive"
            isBusy={manage.isPending}
            error={manage.isError ? t("questionnaires.actionFailed") : undefined}
            onClose={() => { if (!manage.isPending) setAction(null); }}
            onConfirm={() => { if (action && !manage.isPending) manage.mutate(action); }}
          />
          <ConfirmDialog
            isOpen={confirmingDraft}
            title={t("questionnaires.draftAllTitle", { count: counts.unanswered, value: formatInlineCount(counts.unanswered) })}
            description={t("questionnaires.draftAllHint")}
            cancelLabel={t("actions.cancel")}
            actionLabel={t("questionnaires.draftAll")}
            actionVariant="primary"
            onClose={() => setConfirmingDraft(false)}
            onConfirm={draftAll}
          />
          <ConfirmDialog
            isOpen={completing}
            title={t("questionnaires.confirm")}
            description={t("questionnaires.confirmHint")}
            cancelLabel={t("actions.cancel")}
            actionLabel={t("questionnaires.complete")}
            actionVariant="primary"
            isBusy={completeBusy}
            error={completeError && t(completeError)}
            onClose={() => { if (!completeBusy) setCompleting(false); }}
            onConfirm={complete}
          />
        </>
      )}
    >
      <ContentStack>
        <QuestionnaireOutcome questionnaire={questionnaire} toReview={counts.to_review} unanswered={counts.unanswered} />
        <ViewTabs
          label={t("questionnaires.questions")}
          tabs={[
            ...(open ? [
              { id: "to_review", label: t("questionnaires.toReview"), endContent: <TabCount value={formatNumber(counts.to_review)} />, href: questionnairesHref({ questionnaireId }) },
              { id: "unanswered", label: t("questionnaires.unanswered"), endContent: <TabCount value={formatNumber(counts.unanswered)} />, href: questionnairesHref({ questionnaireId }) },
            ] : []),
            { id: "approved", label: t("questionnaires.approved"), endContent: <TabCount value={formatNumber(counts.approved)} />, href: questionnairesHref({ questionnaireId }) },
          ]}
          currentId={tab}
          onSelect={(id) => setTab(id === "unanswered" ? "unanswered" : id === "approved" ? "approved" : "to_review")}
          end={(
            <Text type="supporting" color="secondary" hasTabularNumbers>
              {t("questionnaires.questionCount", { count: questionnaire.questionCount, value: formatInlineCount(questionnaire.questionCount) })}
            </Text>
          )}
        />
        {onUnanswered && (
          <Actions sharePair>
            {suggestButton}
            {drafting.available && (
              <Button label={t("questionnaires.draftAll")} variant="secondary" isDisabled={suggesting || bulk.progress !== null}
                onClick={() => setConfirmingDraft(true)} />
            )}
          </Actions>
        )}
        {shown.length === 0 ? (
          <EmptyState isCompact headingLevel={2} title={emptyTab(tab, open).title} description={emptyTab(tab, open).description} />
        ) : (
          <RegisterTable
            kind="records"
            tableRef={questionsTable}
            aria-label={t("questionnaires.questions")}
            data={shown.map((question) => ({ ...question, id: String(question.position) }))}
            idKey="id"
            columns={columns}
            factHeaders={factHeaders}
            isOneColumnList
          />
        )}
      </ContentStack>
    </Page>
  );
}
