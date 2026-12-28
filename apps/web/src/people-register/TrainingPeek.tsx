import { useTranslation } from "react-i18next";
import { inlineCount, translate } from "../i18n/people";
import { Button } from "@astryxdesign/core/Button";
import { FileInput } from "@astryxdesign/core/FileInput";
import { Link } from "@astryxdesign/core/Link";
import type { ISODateString } from "@astryxdesign/core/Calendar";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Fragment, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { canUploadDocuments } from "../controls/DocumentVersionPicker";
import { ControlScopeError } from "../controls/transport";
import { documentSearch } from "../evidence-documents/route";
import { acceptedFiles, formatBytes, listDocuments, uploadDocument } from "../evidence-documents/transport";
import { hrefForViewSearch } from "../routes/paths";
import { apiErrorCode, isAuthError, isNotFoundError } from "../shared/apiError";
import { documentName } from "../shared/documentName";
import { TITLE_MAX, TRAINING_REFERENCE_MAX } from "../shared/limits";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { DateField } from "../ui/DateField";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { ContentStack, Facts, InlineFacts, ListRow, PageFailure, Rows } from "../ui/layout";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { PeekPanel } from "../ui/overlay/PeekPanel";
import { personFact } from "../ui/Person";
import { PeekSkeleton } from "../ui/states/PageSkeleton";
import { PeopleStatus } from "./PeopleStatus";
import { WrittenText } from "../ui/WrittenText";
import { MaterialLink, materialLabels, renewalText } from "./MyTrainingPeek";
import { peopleKeys, refreshTraining, rememberTraining, trainingQuery } from "./queries";
import TrainingDrawer, { editedTraining } from "./TrainingDrawer";
import { TrainingQuestionsBlock } from "./TrainingQuestionsBlock";
import { audienceText, progressText } from "./TrainingList";
import {
  archiveTraining,
  recordTrainingCompletion,
  trainingMaterialHref,
  withdrawTrainingCompletion,
  type TrainingEvent,
  type TrainingPersonStatus,
} from "./transport";
import { STALE_TIME } from "../shared/queryTiming";
import { useMissingInput } from "../ui/forms/useMissingInput";
import { closeAfterRefusal } from "../ui/overlay/formAuthGuard";
import { fileScanRefusal } from "../shared/fileScan";

type Opened =
  | { kind: "record"; person: TrainingPersonStatus }
  | { kind: "withdraw"; person: TrainingPersonStatus }
  | { kind: "archive" }
  | { kind: "edit" };

function todayUtc(): ISODateString {
  return new Date().toISOString().slice(0, 10) as ISODateString;
}

function questionsPassed(version: number): string {
  return translate("trainingPeek.questionsPassed", { version: inlineCount(version) });
}

/** What the end of a person's meta line says: when it is due, with a completion that has lapsed, or when and how it was completed. */
function personFacts(person: TrainingPersonStatus) {
  const { completion } = person;
  if (person.state === "complete" && completion) {
    return [
      <Fragment key="done">{translate("trainingPeek.completed")} <DateText value={completion.completedOn} /></Fragment>,
      completion.questionVersion !== null ? questionsPassed(completion.questionVersion)
        : completion.selfAttested ? translate("trainingPeek.markedByThem") : null,
      // Somebody else's record of the day stands beside the questions the person passed on it.
      completion.selfAttested ? null : translate("trainingPeek.recordedBy", { person: personFact(completion.recordedBy) }),
      completion.reference ? translate("trainingPeek.referenceNumber", { reference: completion.reference }) : null,
      completion.document ? (
        <Fragment key="proof">
          {translate("trainingPeek.proof")}{" "}
          <Link href={hrefForViewSearch(documentSearch(completion.document.id))} color="inherit"><bdi>{documentName(completion.document.title)}</bdi></Link>
        </Fragment>
      ) : null,
    ];
  }
  if (person.state === "excluded") return [translate("trainingPeek.excludedFromTheDirectorySCounts")];
  return [person.dueOn ? <Fragment key="due">{translate("trainingPeek.due")} <DateText value={person.dueOn} /></Fragment> : null,
    completion ? <Fragment key="done">{translate("trainingPeek.completed")} <DateText value={completion.completedOn} /></Fragment> : null,
    <Fragment key="assigned">{translate("trainingPeek.assigned")} <DateText value={person.assignedOn} /></Fragment>];
}

/** What an activity entry says happened, naming the person whose completion it was. */
function eventText(event: TrainingEvent): string {
  switch (event.kind) {
    case "created": return translate("trainingPeek.activityCreated");
    case "changed": return translate("trainingPeek.activityChanged");
    case "questions_changed": return event.questionVersion === null ? translate("trainingPeek.activityQuestionsRemoved")
      : translate("trainingPeek.activityQuestionsChanged", { version: inlineCount(event.questionVersion) });
    case "archived": return translate("trainingPeek.activityArchived");
    case "completion_recorded": return translate("trainingPeek.activityCompletionRecorded", { person: event.personName ?? "" });
    case "questions_passed": return translate("trainingPeek.activityQuestionsPassed", { person: event.personName ?? "", version: inlineCount(event.questionVersion ?? 0) });
    case "completion_proof_added": return translate("trainingPeek.activityCompletionProofAdded", { person: event.personName ?? "" });
    case "completion_withdrawn": return translate("trainingPeek.activityCompletionWithdrawn", { person: event.personName ?? "" });
  }
}

/**
 * A training over the Trainings tab (DESIGN.md section 1.2): its material, schedule and audience, then every assigned
 * person, overdue first, each with a way to record a completion they made elsewhere (with a certificate or another
 * file as proof, stored as an evidence document) or withdraw a wrong one, then who changed what, newest first.
 * Edit and archive are in the footer.
 */
export default function TrainingPeek({
  access,
  trainingId,
  onClose,
  onPrevious,
  onNext,
  hasNavigation,
  onArchived,
  onScopeError,
}: {
  access: WorkspaceAccess;
  trainingId: string;
  onClose: () => void;
  onPrevious?: () => void;
  onNext?: () => void;
  hasNavigation: boolean;
  onArchived: () => void;
  onScopeError: (failure: unknown) => void;
}) {
  const { t } = useTranslation("people");
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const query = useQuery({ ...trainingQuery(access, trainingId), retry: false });
  const [opened, setOpened] = useState<Opened | null>(null);
  const [completedOn, setCompletedOn] = useState<ISODateString | undefined>(todayUtc());
  const [reference, setReference] = useState("");
  const [file, setFile] = useState<File | null>(null);
  const stored = useRef<{ file: File; documentId: string } | null>(null);
  const uploadRequest = useRef<{ file: File; requestId: string } | null>(null);
  const [error, setError] = useState("");
  const offersProof = canUploadDocuments(access);
  // What the workspace's document storage accepts; no limits means it is not set up, and no file is asked for.
  const storage = useQuery({
    queryKey: [...peopleKeys.all(access), "proof-storage"],
    queryFn: ({ signal }) => listDocuments({ search: "", classification: null }, null, signal),
    enabled: opened?.kind === "record" && offersProof,
    staleTime: STALE_TIME.standard,
  });
  const limits = offersProof ? storage.data?.limits ?? null : null;
  const fileProblem = file && limits && file.size > limits.maxBytes
    ? t("trainingPeek.proofTooLarge", { size: formatBytes(limits.maxBytes) })
    : undefined;

  const fail = (failure: unknown, fallback: string) => {
    if (failure instanceof ControlScopeError || isAuthError(failure)) {
      onScopeError(failure);
      closeAfterRefusal(failure, () => setOpened(null));
      return;
    }
    const code = apiErrorCode(failure);
    setError(code === "training_completion_date_invalid"
      ? t("trainingPeek.invalidDate")
      : code === "training_completion_exists" ? t("trainingPeek.completionExists")
      : code === "document_type_not_allowed" || code === "document_too_large" ? t("trainingPeek.proofRefused")
      : isNotFoundError(failure) ? t("trainingPeek.assignmentRemoved") : fileScanRefusal(failure) ?? fallback);
  };
  const close = () => { setOpened(null); setError(""); setFile(null); stored.current = null; uploadRequest.current = null; };

  const record = useMutation({
    mutationFn: async ({ person, signal }: { person: TrainingPersonStatus; signal: AbortSignal }) => {
      let documentId: string | undefined;
      if (file && limits) {
        // A retry after a refused completion names the document already stored, not a second copy.
        if (stored.current?.file !== file) {
          if (uploadRequest.current?.file !== file) uploadRequest.current = { file, requestId: createRequestId("document") };
          const title = t("trainingPeek.proofTitle", { person: person.displayName, title: query.data?.training.title ?? "" }).slice(0, TITLE_MAX);
          const upload = await uploadDocument(access, file,
            { kind: "new", input: { title, classification: "confidential", ownerMemberId: access.memberId } },
            uploadRequest.current.requestId, signal);
          stored.current = { file, documentId: upload.document.id };
        }
        documentId = stored.current.documentId;
      }
      return recordTrainingCompletion(
        access, trainingId,
        { personId: person.personId, completedOn: completedOn ?? todayUtc(), reference: reference.trim() || undefined, documentId },
        withRequestTimeout(signal),
      );
    },
    onSuccess: (_, { person }) => {
      refreshTraining(queryClient, access, trainingId);
      toast.done(t("trainingPeek.recorded", { person: person.displayName }));
      close();
    },
    onError: (failure) => fail(failure, t("trainingPeek.couldNotRecordTheCompletionTryAgain")),
  });
  const withdraw = useMutation({
    mutationFn: ({ completionId, signal }: { completionId: string; signal: AbortSignal }) =>
      withdrawTrainingCompletion(access, trainingId, completionId, withRequestTimeout(signal)),
    onSuccess: () => {
      refreshTraining(queryClient, access, trainingId);
      toast.done(t("trainingPeek.completionWithdrawn"));
      close();
    },
    onError: (failure) => fail(failure, t("trainingPeek.couldNotWithdrawTheCompletionTryAgain")),
  });
  const archive = useMutation({
    mutationFn: (signal: AbortSignal) => archiveTraining(access, trainingId, withRequestTimeout(signal)),
    onSuccess: () => {
      refreshTraining(queryClient, access, trainingId);
      toast.done(t("trainingPeek.trainingArchived"));
      close();
      onArchived();
    },
    onError: (failure) => fail(failure, t("trainingPeek.couldNotArchiveTheTrainingTryAgain")),
  });

  const unavailable = query.isError && (isNotFoundError(query.error) || query.error instanceof ControlScopeError);
  const detail = query.data;
  const training = detail?.training;

  const { showMissing, missingStatus } = useMissingInput(opened?.kind !== "record" ? null
    : !completedOn ? ["day", t("trainingPeek.enterTheDayItWasCompleted")]
      : reference.trim().length > TRAINING_REFERENCE_MAX
        ? ["reference", t("trainingPeek.referenceLimit", { value: inlineCount(TRAINING_REFERENCE_MAX) })]
        : fileProblem ? ["file", fileProblem] : null, opened);
  return (
    <>
      <PeekPanel
        title={training?.title ?? t("trainingPeek.training")}
        subtitle={training ? t("trainingPeek.materialProgress", { material: materialLabels[training.materialKind], progress: progressText(training) }) : undefined}
        isOpen={opened === null || opened.kind === "archive"}
        wholeTimes
        onClose={onClose}
        onPrevious={onPrevious}
        onNext={onNext}
        hasNavigation={hasNavigation}
        focusKey={trainingId}
        footer={training ? (
          <>
            <Button label={t("trainingPeek.archive")} variant="ghost" onClick={() => { setError(""); setOpened({ kind: "archive" }); }} />
            <Button label={t("trainingPeek.editTraining")} variant="secondary" onClick={() => setOpened({ kind: "edit" })} />
          </>
        ) : undefined}
      >
        {query.isPending ? (
          <PeekSkeleton label={t("trainingPeek.loadingTraining")} />
        ) : unavailable ? (
          <PageFailure kind="denied" title={t("trainingPeek.thisTrainingIsNoLongerAvailable")} description={t("trainingPeek.itMayHaveBeenArchived")} />
        ) : !detail || !training ? (
          <PageFailure kind="load" title={t("trainingPeek.couldNotLoadTheTraining")} isRetrying={query.isRefetching}
            onRetry={() => void query.refetch()} />
        ) : (
          <>
            <ContentStack>
              <Facts placement="peek">
                {training.materialKind !== "text" && (
                  <MetadataListItem label={t("trainingPeek.material")}>
                    <MaterialLink materialUrl={training.materialUrl} materialFile={training.materialFile}
                      fileHref={trainingMaterialHref(training.id)} />
                  </MetadataListItem>
                )}
                <MetadataListItem label={t("trainingPeek.assignedTo")}>
                  <Text>{audienceText(training)}</Text>
                </MetadataListItem>
                <MetadataListItem label={t("trainingPeek.due")}>
                  <Text>{t("trainingPeek.assignmentDays", { count: training.dueDays, value: inlineCount(training.dueDays) })}</Text>
                </MetadataListItem>
                <MetadataListItem label={t("trainingPeek.repeats")}>
                  <Text>{renewalText(training.renewalMonths)}</Text>
                </MetadataListItem>
              </Facts>
            </ContentStack>
            {training.description && (
              <PeekBlock title={training.materialKind === "text" ? t("catalogue.lesson") : t("trainingPeek.instructions")}>
                <WrittenText>{training.description}</WrittenText>
              </PeekBlock>
            )}
            <PeekBlock title={t("trainingPeek.peopleCount")} count={detail.people.length}>
              {detail.people.length === 0 ? (
                <Text color="secondary">{t("trainingPeek.noAssignments")}</Text>
              ) : (
                <Rows aria-label={t("trainingPeek.assignedPeople")}>
                  {detail.people.map((person) => (
                    <ListRow
                      key={person.personId}
                      title={<Text><bdi>{person.displayName}</bdi></Text>}
                      status={<PeopleStatus kind="training" state={person.state} />}
                      meta={<InlineFacts items={personFacts(person)} />}
                      wrapMeta={person.completion !== null && (person.state !== "complete" || person.completion.questionVersion !== null)}
                      menu={person.state === "excluded" ? undefined : (
                        <MoreMenu
                          alignment="end"
                          label={t("trainingPeek.actions", { name: person.displayName })}
                          items={[
                            ...(person.state === "complete" ? [] : [{ label: t("trainingPeek.recordCompletion"), onClick: () => {
                              setError("");
                              setCompletedOn(todayUtc());
                              setReference("");
                              setOpened({ kind: "record", person });
                            } }]),
                            // A completion that has lapsed can be a wrong date, so it can be withdrawn too.
                            ...(person.completion
                              ? [{ label: t("trainingPeek.withdrawCompletion"), onClick: () => { setError(""); setOpened({ kind: "withdraw", person }); } }]
                              : []),
                          ]}
                        />
                      )}
                      keepsMenuSlot
                    />
                  ))}
                </Rows>
              )}
            </PeekBlock>
            <TrainingQuestionsBlock versions={detail.questionVersions} current={training.questionVersion} />
            {detail.activity.length > 0 && (
              <PeekBlock title={t("trainingPeek.activity")}>
                <Rows aria-label={t("trainingPeek.activity")}>
                  {detail.activity.map((event) => (
                    <ListRow
                      key={event.id}
                      title={<Text><bdi>{eventText(event)}</bdi></Text>}
                      meta={<InlineFacts items={[personFact(event.by), <DateText key="at" value={event.occurredAt} withTime />,
                        event.kind === "completion_recorded" && event.questionVersion !== null && questionsPassed(event.questionVersion)]} />}
                    />
                  ))}
                </Rows>
              </PeekBlock>
            )}
          </>
        )}
      </PeekPanel>

      <OverlayPresence value={opened?.kind === "record" ? opened.person : null}>
        {(person) => (
          <FormDrawer
            title={t("trainingPeek.recordCompletion")}
            subtitle={t("trainingPeek.completionTitle", { person: person.displayName, title: training?.title ?? "" })}
            onClose={close}
            onSubmit={() => record.mutate({ person, signal: new AbortController().signal })}
            submitLabel={t("trainingPeek.recordCompletion")}
            isSubmitting={record.isPending}
            isDirty={Boolean(reference.trim() || file)}
            onMissing={showMissing}
            error={error || undefined}
          >
            <DateField label={t("trainingPeek.completedOn")} status={missingStatus("day")} value={completedOn} onChange={setCompletedOn} isDisabled={record.isPending} />
            <TextInput
              label={t("trainingPeek.reference")} status={missingStatus("reference")}
              isOptional
              labelTooltip={t("trainingPeek.referenceHint")}
              value={reference}
              onChange={setReference}
              isDisabled={record.isPending}
            />
            {limits && (
              <FileInput
                label={t("trainingPeek.proof")}
                isOptional
                labelTooltip={t("trainingPeek.proofHint", { size: formatBytes(limits.maxBytes) })}
                value={file}
                onChange={(next) => setFile(Array.isArray(next) ? next[0] ?? null : next)}
                accept={acceptedFiles(limits)}
                status={missingStatus("file") ?? (fileProblem ? { type: "error", message: fileProblem } : undefined)}
                isDisabled={record.isPending}
              />
            )}
          </FormDrawer>
        )}
      </OverlayPresence>

      <OverlayPresence value={opened?.kind === "withdraw" ? opened.person : null}>
        {(person) => (
          <ConfirmDialog
            title={t("trainingPeek.withdrawQuestion")}
            description={person.completion?.questionVersion != null && training?.questionVersion != null
              ? t("trainingPeek.withdrawPassedDescription", { person: person.displayName })
              : t("trainingPeek.withdrawDescription", { person: person.displayName })}
            actionLabel={t("trainingPeek.withdrawCompletion")}
            actionVariant="destructive"
            isBusy={withdraw.isPending}
            error={error || undefined}
            onClose={close}
            onConfirm={() => person.completion
              && withdraw.mutate({ completionId: person.completion.id, signal: new AbortController().signal })}
          />
        )}
      </OverlayPresence>

      <OverlayPresence value={opened?.kind === "archive" ? true : null}>
        <ConfirmDialog
          title={t("trainingPeek.archiveQuestion")}
          description={t("trainingPeek.archiveHint")}
          actionLabel={t("trainingPeek.archiveTraining")}
          actionVariant="destructive"
          isBusy={archive.isPending}
          error={error || undefined}
          onClose={close}
          onConfirm={() => archive.mutate(new AbortController().signal)}
        />
      </OverlayPresence>

      <OverlayPresence value={opened?.kind === "edit" && detail ? detail : null}>
        {(current) => (
          <TrainingDrawer
            access={access}
            training={editedTraining(current)}
            onClose={close}
            onScopeError={onScopeError}
            onSaved={(saved) => {
              rememberTraining(queryClient, access, saved);
              close();
            }}
          />
        )}
      </OverlayPresence>
    </>
  );
}
