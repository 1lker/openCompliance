import { useTranslation } from "react-i18next";
import { inlineCount, translate } from "../i18n/people";
import { Button } from "@astryxdesign/core/Button";
import type { ISODateString } from "@astryxdesign/core/Calendar";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Fragment, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { apiErrorCode, isAuthError, isNotFoundError } from "../shared/apiError";
import { TRAINING_REFERENCE_MAX } from "../shared/limits";
import { withRequestTimeout } from "../shared/timeouts";
import { DateField } from "../ui/DateField";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { ContentStack, Facts, InlineFacts, PageFailure, Rows, RowSummary } from "../ui/layout";
import { ConfirmDialog, FormDialog } from "../ui/overlay/Dialogs";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { PeekPanel } from "../ui/overlay/PeekPanel";
import { personFact } from "../ui/Person";
import { PeekSkeleton } from "../ui/states/PageSkeleton";
import { LifecycleText } from "../ui/status/LifecycleText";
import { WrittenText } from "../ui/WrittenText";
import { MaterialLink, materialLabels, renewalText } from "./MyTrainingPeek";
import { refreshTraining, rememberTraining, trainingQuery } from "./queries";
import TrainingDrawer from "./TrainingDrawer";
import { audienceText, progressText } from "./TrainingList";
import {
  archiveTraining,
  recordTrainingCompletion,
  trainingMaterialHref,
  withdrawTrainingCompletion,
  type TrainingPersonStatus,
} from "./transport";

type Opened =
  | { kind: "record"; person: TrainingPersonStatus }
  | { kind: "withdraw"; person: TrainingPersonStatus }
  | { kind: "archive" }
  | { kind: "edit" };

function todayUtc(): ISODateString {
  return new Date().toISOString().slice(0, 10) as ISODateString;
}

/** What the end of a person's meta line says: when it is due, or when and how it was completed. */
function personFacts(person: TrainingPersonStatus) {
  const { completion } = person;
  if (person.state === "complete" && completion) {
    return [
      <Fragment key="done">{translate("trainingPeek.completed")} <DateText value={completion.completedOn} /></Fragment>,
      completion.selfAttested ? translate("trainingPeek.markedByThem") : translate("trainingPeek.recordedBy", { person: personFact(completion.recordedBy) }),
      completion.reference ? translate("trainingPeek.referenceNumber", { reference: completion.reference }) : null,
    ];
  }
  if (person.state === "excluded") return [translate("trainingPeek.excludedFromTheDirectorySCounts")];
  return [person.dueOn ? <Fragment key="due">{translate("trainingPeek.due")} <DateText value={person.dueOn} /></Fragment> : null,
    <Fragment key="assigned">{translate("trainingPeek.assigned")} <DateText value={person.assignedOn} /></Fragment>];
}

/**
 * A training over the Trainings tab (DESIGN.md section 1.2): its material, schedule and audience, then every assigned
 * person, overdue first, each with a way to record a completion they made elsewhere or withdraw a wrong one.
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
  const [error, setError] = useState("");

  const fail = (failure: unknown, fallback: string) => {
    if (failure instanceof ControlScopeError || isAuthError(failure)) {
      setOpened(null);
      onScopeError(failure);
      return;
    }
    const code = apiErrorCode(failure);
    setError(code === "training_completion_date_invalid"
      ? t("trainingPeek.enterADayFrom2000UpTo")
      : isNotFoundError(failure) ? t("trainingPeek.thisPersonIsNoLongerAssignedThe") : fallback);
  };
  const close = () => { setOpened(null); setError(""); };

  const record = useMutation({
    mutationFn: ({ person, signal }: { person: TrainingPersonStatus; signal: AbortSignal }) => recordTrainingCompletion(
      access, trainingId,
      { personId: person.personId, completedOn: completedOn ?? todayUtc(), reference: reference.trim() || undefined },
      withRequestTimeout(signal),
    ),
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
                <MetadataListItem label={t("trainingPeek.material")}>
                  <MaterialLink materialUrl={training.materialUrl} materialFile={training.materialFile}
                    fileHref={trainingMaterialHref(training.id)} />
                </MetadataListItem>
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
              <PeekBlock title={t("trainingPeek.instructions")}>
                <WrittenText>{training.description}</WrittenText>
              </PeekBlock>
            )}
            <PeekBlock title={t("trainingPeek.peopleCount", { value: inlineCount(detail.people.length) })}>
              {detail.people.length === 0 ? (
                <Text color="secondary">{t("trainingPeek.nobodyIsAssignedYetEditTheTraining")}</Text>
              ) : (
                <Rows aria-label={t("trainingPeek.assignedPeople")}>
                  {detail.people.map((person) => (
                    <RowSummary
                      key={person.personId}
                      title={<Text><bdi>{person.displayName}</bdi></Text>}
                      status={<LifecycleText kind="training" state={person.state} />}
                      meta={<InlineFacts items={personFacts(person)} />}
                      menu={person.state === "excluded" ? undefined : (
                        <MoreMenu
                          alignment="end"
                          label={t("trainingPeek.actions", { name: person.displayName })}
                          items={person.state === "complete" && person.completion
                            ? [{ label: t("trainingPeek.withdrawCompletion"), onClick: () => { setError(""); setOpened({ kind: "withdraw", person }); } }]
                            : [{ label: t("trainingPeek.recordCompletion"), onClick: () => {
                              setError("");
                              setCompletedOn(todayUtc());
                              setReference("");
                              setOpened({ kind: "record", person });
                            } }]}
                        />
                      )}
                      keepsMenuSlot
                    />
                  ))}
                </Rows>
              )}
            </PeekBlock>
          </>
        )}
      </PeekPanel>

      <OverlayPresence value={opened?.kind === "record" ? opened.person : null}>
        {(person) => (
          <FormDialog
            title={t("trainingPeek.recordCompletion")}
            subtitle={t("trainingPeek.completionTitle", { person: person.displayName, title: training?.title ?? "" })}
            onClose={close}
            onSubmit={() => record.mutate({ person, signal: new AbortController().signal })}
            submitLabel={t("trainingPeek.recordCompletion")}
            isSubmitting={record.isPending}
            disabledReason={!completedOn ? t("trainingPeek.enterTheDayItWasCompleted")
              : reference.trim().length > TRAINING_REFERENCE_MAX
                ? t("trainingPeek.referenceLimit", { value: inlineCount(TRAINING_REFERENCE_MAX) }) : undefined}
            error={error || undefined}
          >
            <DateField label={t("trainingPeek.completedOn")} value={completedOn} onChange={setCompletedOn} isDisabled={record.isPending} />
            <TextInput
              label={t("trainingPeek.reference")}
              isOptional
              description={t("trainingPeek.aCertificateNumberOrWhereTheProof")}
              value={reference}
              onChange={setReference}
              isDisabled={record.isPending}
            />
          </FormDialog>
        )}
      </OverlayPresence>

      <OverlayPresence value={opened?.kind === "withdraw" ? opened.person : null}>
        {(person) => (
          <ConfirmDialog
            title={t("trainingPeek.withdrawQuestion")}
            description={t("trainingPeek.withdrawDescription", { person: person.displayName })}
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
          description={t("trainingPeek.nobodyIsAskedToTakeItAny")}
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
            training={current.training}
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
