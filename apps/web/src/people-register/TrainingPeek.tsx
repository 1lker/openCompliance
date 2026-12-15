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
      <Fragment key="done">Completed <DateText value={completion.completedOn} /></Fragment>,
      completion.selfAttested ? "Marked by them" : `Recorded by ${personFact(completion.recordedBy)}`,
      completion.reference ? `Ref. ${completion.reference}` : null,
    ];
  }
  if (person.state === "excluded") return ["Excluded from the directory's counts"];
  return [person.dueOn ? <Fragment key="due">Due <DateText value={person.dueOn} /></Fragment> : null,
    <Fragment key="assigned">Assigned <DateText value={person.assignedOn} /></Fragment>];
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
      ? "Enter a day from 2000 up to today."
      : isNotFoundError(failure) ? "This person is no longer assigned the training. Refresh and try again." : fallback);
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
      toast.done(`Completion recorded for ${person.displayName}.`);
      close();
    },
    onError: (failure) => fail(failure, "Could not record the completion. Try again."),
  });
  const withdraw = useMutation({
    mutationFn: ({ completionId, signal }: { completionId: string; signal: AbortSignal }) =>
      withdrawTrainingCompletion(access, trainingId, completionId, withRequestTimeout(signal)),
    onSuccess: () => {
      refreshTraining(queryClient, access, trainingId);
      toast.done("Completion withdrawn.");
      close();
    },
    onError: (failure) => fail(failure, "Could not withdraw the completion. Try again."),
  });
  const archive = useMutation({
    mutationFn: (signal: AbortSignal) => archiveTraining(access, trainingId, withRequestTimeout(signal)),
    onSuccess: () => {
      refreshTraining(queryClient, access, trainingId);
      toast.done("Training archived.");
      close();
      onArchived();
    },
    onError: (failure) => fail(failure, "Could not archive the training. Try again."),
  });

  const unavailable = query.isError && (isNotFoundError(query.error) || query.error instanceof ControlScopeError);
  const detail = query.data;
  const training = detail?.training;

  return (
    <>
      <PeekPanel
        title={training?.title ?? "Training"}
        subtitle={training ? `${materialLabels[training.materialKind]} · ${progressText(training)}` : undefined}
        isOpen={opened === null || opened.kind === "archive"}
        wholeTimes
        onClose={onClose}
        onPrevious={onPrevious}
        onNext={onNext}
        hasNavigation={hasNavigation}
        focusKey={trainingId}
        footer={training ? (
          <>
            <Button label="Archive" variant="ghost" onClick={() => { setError(""); setOpened({ kind: "archive" }); }} />
            <Button label="Edit training" variant="secondary" onClick={() => setOpened({ kind: "edit" })} />
          </>
        ) : undefined}
      >
        {query.isPending ? (
          <PeekSkeleton label="Loading training" />
        ) : unavailable ? (
          <PageFailure kind="denied" title="This training is no longer available." description="It may have been archived." />
        ) : !detail || !training ? (
          <PageFailure kind="load" title="Could not load the training." isRetrying={query.isRefetching}
            onRetry={() => void query.refetch()} />
        ) : (
          <>
            <ContentStack>
              <Facts placement="peek">
                <MetadataListItem label="Material">
                  <MaterialLink materialUrl={training.materialUrl} materialFile={training.materialFile}
                    fileHref={trainingMaterialHref(training.id)} />
                </MetadataListItem>
                <MetadataListItem label="Assigned to">
                  <Text>{audienceText(training)}</Text>
                </MetadataListItem>
                <MetadataListItem label="Due">
                  <Text>{training.dueDays === 1 ? "1 day" : `${training.dueDays} days`} after it is assigned</Text>
                </MetadataListItem>
                <MetadataListItem label="Repeats">
                  <Text>{renewalText(training.renewalMonths)}</Text>
                </MetadataListItem>
              </Facts>
            </ContentStack>
            {training.description && (
              <PeekBlock title="Instructions">
                <WrittenText>{training.description}</WrittenText>
              </PeekBlock>
            )}
            <PeekBlock title={`People (${detail.people.length})`}>
              {detail.people.length === 0 ? (
                <Text color="secondary">Nobody is assigned yet. Edit the training to choose who takes it.</Text>
              ) : (
                <Rows aria-label="Assigned people">
                  {detail.people.map((person) => (
                    <RowSummary
                      key={person.personId}
                      title={<Text><bdi>{person.displayName}</bdi></Text>}
                      status={<LifecycleText kind="training" state={person.state} />}
                      meta={<InlineFacts items={personFacts(person)} />}
                      menu={person.state === "excluded" ? undefined : (
                        <MoreMenu
                          alignment="end"
                          label={`Actions for ${person.displayName}`}
                          items={person.state === "complete" && person.completion
                            ? [{ label: "Withdraw completion", onClick: () => { setError(""); setOpened({ kind: "withdraw", person }); } }]
                            : [{ label: "Record completion", onClick: () => {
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
            title="Record completion"
            subtitle={`${person.displayName} · ${training?.title ?? ""}`}
            onClose={close}
            onSubmit={() => record.mutate({ person, signal: new AbortController().signal })}
            submitLabel="Record completion"
            isSubmitting={record.isPending}
            disabledReason={!completedOn ? "Enter the day it was completed."
              : reference.trim().length > TRAINING_REFERENCE_MAX
                ? `Keep the reference to ${TRAINING_REFERENCE_MAX} characters.` : undefined}
            error={error || undefined}
          >
            <DateField label="Completed on" value={completedOn} onChange={setCompletedOn} isDisabled={record.isPending} />
            <TextInput
              label="Reference"
              isOptional
              description="A certificate number or where the proof is kept."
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
            title="Withdraw completion?"
            description={`${person.displayName}'s completion stays on record but no longer counts. The training is due again.`}
            actionLabel="Withdraw completion"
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
          title="Archive training?"
          description="Nobody is asked to take it any more and it leaves My work. Completions already recorded are kept."
          actionLabel="Archive training"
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
