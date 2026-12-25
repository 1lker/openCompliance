import type { ISODateString } from "@astryxdesign/core/Calendar";
import { Button } from "@astryxdesign/core/Button";
import { FileInput } from "@astryxdesign/core/FileInput";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useMutation } from "@tanstack/react-query";
import { useEffect, useRef, useState, type ReactNode } from "react";
import { Trans, useTranslation } from "react-i18next";
import type { ApiError, WorkspaceAccess } from "../api";
import { ControlScopeError, isControlDate } from "../controls/transport";
import { formatInlineCount, translate } from "../i18n/privacy";
import { apiErrorCode, isAuthError } from "../shared/apiError";
import { base64Of } from "../shared/base64";
import { isValidText, trimProgramText } from "../shared/decoders";
import { IMPORTED_ANSWERS_MAX, TITLE_MAX } from "../shared/limits";
import { createRequestId } from "../shared/requestId";
import { ENGAGEMENT_RECORDS_TIMEOUT_MS, withRequestTimeout } from "../shared/timeouts";
import { DateField } from "../ui/DateField";
import { useActionToast, useServerError } from "../ui/feedback";
import { CheckLines, KeptLines } from "../ui/forms/CheckLines";
import { FormSection } from "../ui/forms/FormSection";
import { DividerRows, FoldedRows, InlineFacts, ItemLines, TightStack } from "../ui/layout";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { stopUnlessDeferred } from "../ui/overlay/formAuthGuard";
import { Notice } from "../ui/states/Notice";
import { OriginText } from "./AnswerSource";
import { asFound, choiceOf, fileProblem, SheetSection, type Sheet } from "./QuestionnaireSheets";
import {
  importAnswers, previewAnswers, previewQuestionnaire, tableNumber, type AnsweredFile, type AnswersPreview, type LeftOutQuestion, type QuestionnaireAnswer,
  type ReadAnswer,
} from "./transport";

type Field = "file" | "givenTo" | "answeredOn";
/** An answer that is one of several to the same question, with the answer picked: a position, or none of the file's. */
type Picks = Readonly<Record<number, number | null>>;

/** Longest reading a file and comparing it with the library may take: a long questionnaire has some 2,000 answers. */
const IMPORT_TIMEOUT_MS = ENGAGEMENT_RECORDS_TIMEOUT_MS;
/** The first day an answer may be from, as the server checks it. */
const FIRST_DAY = "2000-01-01";
/** The value of the choice that takes none of the file's answers. */
const NONE = "none";
const ACCEPTED_FILES = ".csv,text/csv,.xlsx,application/vnd.openxmlformats-officedocument.spreadsheetml.sheet,.docx,application/vnd.openxmlformats-officedocument.wordprocessingml.document";

/** The latest day that has begun anywhere (UTC+14). */
function latestDay(): string {
  return new Date(Date.now() + 14 * 60 * 60 * 1000).toISOString().slice(0, 10);
}

/** The answers of a preview in the groups a person decides on. */
type Review = {
  /** The same question with different answers, in the library or within the file: at most one is taken. */
  conflicts: { key: number; library: ReadAnswer["library"]; answers: ReadAnswer[] }[];
  /** A row that may be no question, a similar question in the library, or an answer someone archived. */
  toCheck: ReadAnswer[];
  added: ReadAnswer[];
  same: ReadAnswer[];
  repeated: ReadAnswer[];
};

function groupsOf(answers: readonly ReadAnswer[]): Review {
  const review: Review = { conflicts: [], toCheck: [], added: [], same: [], repeated: [] };
  const byQuestion = new Map<number, Review["conflicts"][number]>();
  for (const item of answers) {
    if (item.library?.kind === "same_answer") review.same.push(item);
    else if (item.repeats !== null) review.repeated.push(item);
    else if (item.library?.kind === "other_answer" || item.otherAnswers.length > 0) {
      const key = Math.min(item.position, ...item.otherAnswers);
      const conflict = byQuestion.get(key);
      if (conflict) conflict.answers.push(item);
      else {
        const first = { key, library: item.library, answers: [item] };
        byQuestion.set(key, first);
        review.conflicts.push(first);
      }
    } else if (item.isUnsure || item.isNumberUnsure || item.library !== null) review.toCheck.push(item);
    else review.added.push(item);
  }
  return review;
}

/** Where a question stands in the file, in the file's own words. */
function placeOf({ sheet, row }: Pick<ReadAnswer, "sheet" | "row">): string | undefined {
  const number = tableNumber(sheet);
  const name = number ? translate("questionnaires.tableNumber", { number }) : sheet;
  if (row === null) return name || undefined;
  const values = { sheet: name, row: formatInlineCount(row) };
  return name ? translate("questionnaires.import.place", values) : translate("questionnaires.import.row", values);
}

/** Why the person has to look at an answer before taking it. */
function CheckReasons({ item }: { item: ReadAnswer }) {
  const { t } = useTranslation("privacy");
  return (
    <>
      {item.isUnsure && <Text>{t("questionnaires.import.unsure")}</Text>}
      {item.isNumberUnsure && <Text>{t("questionnaires.import.numberUnsure")}</Text>}
      {item.library?.kind === "archived" && <Text>{t("questionnaires.import.archived")}</Text>}
    </>
  );
}

function Facts({ item }: { item: ReadAnswer }) {
  return <InlineFacts items={[item.section && item.section !== item.sheet && <bdi key="section">{item.section}</bdi>, placeOf(item)]} />;
}

/** Answers to take or leave one by one. */
function AnswerChecks({ title, hasSelectAll = false, items, ticked, isDisabled, onTick }: {
  title: string;
  /** Left out where each answer has to be judged on its own. */
  hasSelectAll?: boolean;
  items: readonly ReadAnswer[];
  ticked: ReadonlySet<number>;
  isDisabled: boolean;
  onTick: (positions: readonly number[], isTicked: boolean) => void;
}) {
  const { t } = useTranslation("privacy");
  if (items.length === 0) return null;
  const isAllTicked = items.every((item) => ticked.has(item.position));
  return (
    <FormSection
      title={title}
      count={items.length}
      actions={hasSelectAll && items.length > 1 && (
        <Button type="button" variant="secondary" isDisabled={isDisabled}
          label={t(isAllTicked ? "questionnaires.import.clearAll" : "questionnaires.import.selectAll")}
          onClick={() => onTick(items.map((item) => item.position), !isAllTicked)} />
      )}
    >
      <DividerRows kind="log" aria-label={title}>
        {items.map((item) => item.library?.kind === "similar" && item.library.entry ? (
          <SimilarChoice key={item.position} item={item} entry={item.library.entry} isTaken={ticked.has(item.position)} isDisabled={isDisabled}
            onTake={(isTaken) => onTick([item.position], isTaken)} />
        ) : (
          <CheckLines
            key={item.position}
            label={item.question}
            value={ticked.has(item.position)}
            isDisabled={isDisabled}
            onChange={(isTicked) => onTick([item.position], isTicked)}
          >
            <KeptLines>{item.answer}</KeptLines>
            <Facts item={item} />
            <CheckReasons item={item} />
          </CheckLines>
        ))}
      </DividerRows>
    </FormSection>
  );
}

/** The question over the answers to choose from, drawn like the name of a `CheckLines`. */
function AnswerChoice({ question, value, isDisabled, onChange, children }: {
  question: string;
  value: string;
  isDisabled: boolean;
  onChange: (value: string) => void;
  children: ReactNode;
}) {
  return (
    <TightStack>
      <Text weight="medium" dir="auto">{question}</Text>
      <RadioList label={question} isLabelHidden value={value} isDisabled={isDisabled} onChange={onChange}>{children}</RadioList>
    </TightStack>
  );
}

/** A question the library has in other words: its answer there beside the file's, which is added only when it is picked. */
function SimilarChoice({ item, entry, isTaken, isDisabled, onTake }: {
  item: ReadAnswer;
  entry: QuestionnaireAnswer;
  isTaken: boolean;
  isDisabled: boolean;
  onTake: (isTaken: boolean) => void;
}) {
  const { t } = useTranslation("privacy");
  return (
    <AnswerChoice question={item.question} value={isTaken ? item.position.toString() : NONE} isDisabled={isDisabled}
      onChange={(value) => onTake(value !== NONE)}>
      <RadioListItem value={NONE} label={<KeptLines>{entry.answer}</KeptLines>}
        description={<Trans ns="privacy" i18nKey="questionnaires.import.similarTo" values={{ question: entry.question }} components={{ question: <bdi /> }} />} />
      <RadioListItem value={item.position.toString()} label={<KeptLines>{item.answer}</KeptLines>}
        description={(
          <TightStack>
            <InlineFacts items={[t("questionnaires.import.addBeside"), placeOf(item)]} />
            <CheckReasons item={item} />
          </TightStack>
        )} />
    </AnswerChoice>
  );
}

/** One question with more than one answer: the library's, or one of the file's. */
function ConflictChoice({ conflict, picked, isDisabled, onPick }: {
  conflict: Review["conflicts"][number];
  picked: number | null;
  isDisabled: boolean;
  onPick: (position: number | null) => void;
}) {
  const { t } = useTranslation("privacy");
  const [first] = conflict.answers;
  if (!first) return null;
  const entry = conflict.library?.kind === "other_answer" ? conflict.library.entry : null;
  return (
    <AnswerChoice question={first.question} value={picked?.toString() ?? NONE} isDisabled={isDisabled}
      onChange={(value) => onPick(value === NONE ? null : Number(value))}>
      {entry ? (
        <RadioListItem value={NONE} label={<KeptLines>{entry.answer}</KeptLines>}
          description={<InlineFacts items={[t("questionnaires.import.keep"), entry.origin && <OriginText key="origin" origin={entry.origin} />]} />} />
      ) : <RadioListItem value={NONE} label={t("questionnaires.import.takeNone")} />}
      {conflict.answers.map((item) => (
        <RadioListItem key={item.position} value={item.position.toString()} label={<KeptLines>{item.answer}</KeptLines>}
          description={(
            <TightStack>
              <InlineFacts items={[t(entry ? "questionnaires.import.replace" : "questionnaires.import.take"), placeOf(item)]} />
              <CheckReasons item={item} />
            </TightStack>
          )} />
      ))}
    </AnswerChoice>
  );
}

/** Questions that need no decision, folded. */
function FoldedQuestions({ label, children }: { label: string; children: ReactNode[] }) {
  if (children.length === 0) return null;
  return (
    <FoldedRows label={label} isIndented>
      <DividerRows kind="log" aria-label={label}>{children}</DividerRows>
    </FoldedRows>
  );
}

/**
 * DESIGN.md pattern 2 (create form, in two steps like `RegisterImportDrawer`): fills the answer library from a
 * questionnaire the company answered before. The first step takes the file, who the answers were given to and when, and
 * the columns of each sheet. The second shows every answer that was read: only what the person leaves ticked is added,
 * an answer the library contradicts is replaced only when they pick the file's, and a row that may be no question, a number the cell may show differently, or one that
 * resembles a library entry starts unticked.
 */
export default function AnswerImportDrawer({ access, onClose, onChanged, onAuthFailure }: {
  access: WorkspaceAccess;
  onClose: () => void;
  /** Answers were added, or may have been when the reply was lost: the library is read again. */
  onChanged: () => void;
  onAuthFailure: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("privacy");
  const toast = useActionToast();
  const [file, setFile] = useState<File | null>(null);
  const [givenTo, setGivenTo] = useState("");
  const [answeredOn, setAnsweredOn] = useState<ISODateString>();
  const [sheets, setSheets] = useState<Sheet[] | null>(null);
  const [previewing, setPreviewing] = useState(false);
  const [problems, setProblems] = useState<Partial<Record<Field, string>>>({});
  const [sheetProblems, setSheetProblems] = useState<Record<number, "question" | "answer">>({});
  const [error, setError] = useState("");
  const [review, setReview] = useState<{ input: AnsweredFile; preview: AnswersPreview; groups: Review; hasChanged: boolean } | null>(null);
  const [ticked, setTicked] = useState<ReadonlySet<number>>(new Set());
  const [picks, setPicks] = useState<Picks>({});
  const requestKey = useRef<{ key: string; id: string } | undefined>(undefined);
  const reading = useRef<AbortController | null>(null);
  const serverError = useServerError(error && t(error), problems);

  useEffect(() => () => reading.current?.abort(), []);

  /** Shows the failure; true when the request may still have reached the library. */
  function failed(failure: unknown, message: string): boolean {
    const problem = importFileProblem(failure);
    if (isAuthError(failure)) {
      onAuthFailure(failure);
      stopUnlessDeferred(onClose);
    } else if (failure instanceof ControlScopeError) {
      onAuthFailure();
      onClose();
    } else if (problem) {
      setReview(null);
      setProblems({ file: problem });
    } else {
      setError(message);
      return true;
    }
    return false;
  }

  async function readSheets(chosen: File) {
    reading.current?.abort();
    const controller = new AbortController();
    reading.current = controller;
    setPreviewing(true);
    try {
      const found = await previewQuestionnaire(access, await base64Of(chosen), withRequestTimeout(controller.signal, IMPORT_TIMEOUT_MS), true);
      if (!controller.signal.aborted) setSheets(found.sheets.map(asFound));
    } catch (failure) {
      if (!controller.signal.aborted) failed(failure, "questionnaires.import.checkFailed");
    } finally {
      if (reading.current === controller) {
        reading.current = null;
        setPreviewing(false);
      }
    }
  }

  function chooseFile(value: File | File[] | null) {
    const chosen = Array.isArray(value) ? value[0] ?? null : value;
    reading.current?.abort();
    reading.current = null;
    setPreviewing(false);
    setFile(chosen);
    setSheets(null);
    setError("");
    setSheetProblems({});
    setProblems(({ file: _replaced, ...rest }) => rest);
    if (chosen) void readSheets(chosen);
  }

  const check = useMutation({
    mutationFn: ({ input }: { input: AnsweredFile; hasChanged: boolean }) => (
      previewAnswers(access, input, withRequestTimeout(undefined, IMPORT_TIMEOUT_MS))
    ),
    onSuccess: (preview, { input, hasChanged }) => {
      const groups = groupsOf(preview.answers);
      setTicked(new Set(groups.added.map((item) => item.position)));
      setPicks({});
      setReview({ input, preview, groups, hasChanged });
    },
    onError: (failure) => failed(failure, "questionnaires.import.checkFailed"),
  });

  const add = useMutation({
    mutationFn: ({ input, preview, accepted }: { input: AnsweredFile; preview: AnswersPreview; accepted: number[] }) => {
      const given = { givenTo: trimProgramText(givenTo), answeredOn: answeredOn ?? "", previewDigest: preview.digest, accepted };
      // One ID for the same choices, so a retry after a lost reply adds nothing twice.
      const key = JSON.stringify(given);
      if (requestKey.current?.key !== key) requestKey.current = { key, id: createRequestId() };
      return importAnswers(access, input, { ...given, requestId: requestKey.current.id }, withRequestTimeout(undefined, IMPORT_TIMEOUT_MS));
    },
    onSuccess: (count) => {
      toast.done(t("questionnaires.import.done", { count, value: formatInlineCount(count) }));
      onChanged();
      onClose();
    },
    onError: (failure, { input }) => {
      // The library changed since the check: show what the import would do now.
      if (apiErrorCode(failure) === "import_preview_changed") check.mutate({ input, hasChanged: true });
      else if (failed(failure, "questionnaires.import.addFailed")) onChanged();
    },
  });
  const busy = check.isPending || add.isPending;

  const accepted = review ? [
    ...review.groups.conflicts.flatMap(({ key }) => picks[key] ?? []),
    ...ticked,
  ].sort((a, b) => a - b) : [];

  async function submit() {
    if (busy || previewing) return;
    setError("");
    serverError.submitted();
    if (review) {
      add.mutate({ ...review, accepted });
      return;
    }
    const next: Partial<Record<Field, string>> = {};
    const name = trimProgramText(givenTo);
    if (!file) next.file = "questionnaires.chooseFile";
    // The file was refused, or could not be read at all: there is nothing to check yet.
    else if (!sheets) next.file = problems.file ?? "questionnaires.import.readAgain";
    if (!isValidText(name, TITLE_MAX) || name.includes("\n")) next.givenTo = "questionnaires.import.nameCustomer";
    if (!answeredOn || !isControlDate(answeredOn)) next.answeredOn = "questionnaires.import.chooseDate";
    else if (answeredOn < FIRST_DAY || answeredOn > latestDay()) next.answeredOn = "questionnaires.import.pastDate";
    const chosen = sheets?.filter((sheet) => sheet.read) ?? [];
    if (sheets && !chosen.length) next.file = "questionnaires.chooseSheet";
    const missing: Record<number, "question" | "answer"> = {};
    sheets?.forEach((sheet, index) => {
      if (!sheet.read) return;
      if (sheet.questionColumn === undefined) missing[index] = "question";
      else if (sheet.answerColumn === null) missing[index] = "answer";
    });
    setProblems(next);
    setSheetProblems(missing);
    if (!file || Object.keys(next).length || Object.keys(missing).length) return;
    const bytes = await base64Of(file).catch(() => null);
    if (bytes === null) return setProblems({ file: "questionnaires.import.readAgain" });
    check.mutate({ input: { file: bytes, fileName: file.name, sheets: chosen.map(choiceOf) }, hasChanged: false });
  }

  function tick(positions: readonly number[], isTicked: boolean) {
    setTicked((current) => {
      const next = new Set(current);
      for (const position of positions) {
        if (isTicked) next.add(position);
        else next.delete(position);
      }
      return next;
    });
  }

  const status = (field: Field) => problems[field] ? { type: "error" as const, message: t(problems[field], { limit: formatInlineCount(IMPORTED_ANSWERS_MAX) }) } : undefined;
  const count = { count: accepted.length, value: formatInlineCount(accepted.length) };
  const hasChoice = review !== null && review.groups.conflicts.length + review.groups.toCheck.length + review.groups.added.length > 0;
  return (
    <FormDrawer
      title={t("questionnaires.import.title")}
      subtitle={review ? <bdi>{review.input.fileName}</bdi> : undefined}
      size="wide"
      stepKey={review ? "review" : "file"}
      onClose={() => { if (!busy) onClose(); }}
      onSubmit={() => void submit()}
      cancelLabel={t("actions.cancel")}
      submitLabel={review ? t("questionnaires.import.add", count) : t("questionnaires.import.check")}
      isSubmitting={busy}
      isSubmitDisabled={previewing || (review !== null && accepted.length === 0)}
      disabledReason={review && accepted.length === 0
        ? t(hasChoice ? "questionnaires.import.chooseAnswer"
          : review.preview.answers.length === 0 ? "questionnaires.import.noAnswers" : "questionnaires.import.nothingNew") : undefined}
      isDirty={Boolean(file || givenTo || answeredOn)}
      error={serverError.shown || undefined}
      onFormChange={serverError.edited}
      onBack={review ? () => {
        setReview(null);
        setError("");
      } : undefined}
      isBackDisabled={review ? busy : undefined}
    >
      {review ? (
        <ReviewStep review={review.groups} leftOut={review.preview.leftOut} hasChanged={review.hasChanged} ticked={ticked} picks={picks}
          isDisabled={busy} onTick={tick} onPick={(key, position) => setPicks((current) => ({ ...current, [key]: position }))} />
      ) : (
        <>
          <FormSection title={t("questionnaires.details")}>
            <FileInput
              label={t("questionnaires.file")}
              labelTooltip={t("questionnaires.import.fileHint")}
              accept={ACCEPTED_FILES}
              value={file}
              status={status("file")}
              isDisabled={busy}
              onChange={chooseFile}
            />
            <TextInput label={t("questionnaires.import.givenTo")} labelTooltip={t("questionnaires.import.givenToHint")} value={givenTo}
              onChange={setGivenTo} status={status("givenTo")} isDisabled={busy} />
            <DateField label={t("questionnaires.import.answeredOn")} labelTooltip={t("questionnaires.import.answeredOnHint")} utcSuffix={false}
              value={answeredOn} onChange={setAnsweredOn} status={status("answeredOn")} isDisabled={busy} />
          </FormSection>
          {sheets?.map((sheet, index) => (
            <SheetSection
              key={`${index}:${sheet.preview.name}`}
              sheet={sheet}
              fileName={file?.name}
              answers="read"
              problem={sheetProblems[index] === "question" ? "questionnaires.chooseQuestionColumn" : undefined}
              answerProblem={sheetProblems[index] === "answer" ? "questionnaires.import.chooseAnswerColumn" : undefined}
              isDisabled={busy}
              onChange={(change) => {
                setSheets((current) => current && current.map((other, at) => at === index ? { ...other, ...change } : other));
                setSheetProblems(({ [index]: _changed, ...rest }) => rest);
              }}
            />
          ))}
        </>
      )}
    </FormDrawer>
  );
}

/** What the file field says about a file the server refused, as a translation key. */
function importFileProblem(failure: unknown): string | undefined {
  const code = apiErrorCode(failure) ?? "";
  if (code === "too_many_answers") return "questionnaires.import.tooMany";
  // The upload's own message offers a PDF form, which holds no answers to read.
  return code === "questionnaire_file_unreadable" ? "questionnaires.import.fileUnreadable" : fileProblem(code);
}

function ReviewStep({ review, leftOut, hasChanged, ticked, picks, isDisabled, onTick, onPick }: {
  review: Review;
  leftOut: readonly LeftOutQuestion[];
  hasChanged: boolean;
  ticked: ReadonlySet<number>;
  picks: Picks;
  isDisabled: boolean;
  onTick: (positions: readonly number[], isTicked: boolean) => void;
  onPick: (key: number, position: number | null) => void;
}) {
  const { t } = useTranslation("privacy");
  const counted = (key: string, count: number) => t(key, { count, value: formatInlineCount(count) });
  const leftOutCount = review.repeated.length + leftOut.length;
  return (
    <>
      {hasChanged && <Notice status="warning" title={t("questionnaires.import.changed")} description={t("questionnaires.import.changedHint")} />}
      {review.conflicts.length > 0 && (
        <FormSection title={t("questionnaires.import.conflicts")} count={review.conflicts.length}>
          <DividerRows kind="log" aria-label={t("questionnaires.import.conflicts")}>
            {review.conflicts.map((conflict) => (
              <ConflictChoice key={conflict.key} conflict={conflict} picked={picks[conflict.key] ?? null} isDisabled={isDisabled}
                onPick={(position) => onPick(conflict.key, position)} />
            ))}
          </DividerRows>
        </FormSection>
      )}
      <AnswerChecks title={t("questionnaires.import.toCheck")} items={review.toCheck} ticked={ticked} isDisabled={isDisabled} onTick={onTick} />
      <AnswerChecks title={t("questionnaires.import.new")} hasSelectAll items={review.added} ticked={ticked} isDisabled={isDisabled} onTick={onTick} />
      {review.same.length + leftOutCount > 0 && (
        <FormSection title={t("questionnaires.import.notAdded")}>
          <FoldedQuestions label={counted("questionnaires.import.same", review.same.length)}>
            {review.same.map((item) => <ItemLines key={item.position} lead={item.question} supporting={<Facts item={item} />} body={<KeptLines>{item.answer}</KeptLines>} />)}
          </FoldedQuestions>
          <FoldedQuestions label={counted("questionnaires.import.leftOut", leftOutCount)}>
            {[
              ...review.repeated.map((item) => (
                <ItemLines key={`repeated:${item.position}`} lead={item.question}
                  supporting={<InlineFacts items={[t("questionnaires.import.reason.repeated"), placeOf(item)]} />} />
              )),
              ...leftOut.map((item, index) => (
                <ItemLines key={`left:${index}`} lead={item.question}
                  supporting={<InlineFacts items={[t(`questionnaires.import.reason.${item.reason}`), placeOf(item)]} />} />
              )),
            ]}
          </FoldedQuestions>
        </FormSection>
      )}
    </>
  );
}
