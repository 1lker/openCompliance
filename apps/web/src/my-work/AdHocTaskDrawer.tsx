import { useTranslation } from "react-i18next";
import { formatCount } from "../ui/format";
import { Button } from "@astryxdesign/core/Button";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { TaskActor } from "../remediation/RemediationFacts";
import { ApiError, isAuthError, isNotFoundError } from "../shared/apiError";
import { codePointLength } from "../shared/decoders";
import { TEXT_MAX } from "../shared/limits";
import { withRequestTimeout } from "../shared/timeouts";
import { ContentStack, Facts, PageFailure } from "../ui/layout";
import { OriginScope } from "../ui/layout/OriginScope";
import { FormSection } from "../ui/forms/FormSection";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { PeekPanel } from "../ui/overlay/PeekPanel";
import { Person } from "../ui/Person";
import { PeekSkeleton } from "../ui/states/PageSkeleton";
import { DueText } from "../ui/status/DueText";
import { LifecycleText } from "../ui/status/LifecycleText";
import { WrittenText } from "../ui/WrittenText";
import { reachesSection } from "../workspace-session/capabilities";
import {
  completeAdHocTask,
  markAdHocTaskNotRelevant,
  readAdHocTask,
  type AdHocTask,
} from "./adHocTasks";
import { NotRelevantDialog } from "./NotRelevantDialog";
import { adHocTaskKey, myWorkQueuesListing } from "./queries";
import { stopUnlessDeferred } from "../ui/overlay/formAuthGuard";

function taskState(task: AdHocTask): "open" | "done" | "not_relevant" {
  return task.outcome ?? "open";
}

/**
 * One free-form task over the queue. Its owner completes it here, with an optional note; a member who manages the
 * program edits it or closes it as not relevant with a justification. A closed task reads as its record.
 */
export function AdHocTaskDrawer({ access, taskId, originLabel, onClose, onEdit, onChanged, onAccessError }: {
  access: WorkspaceAccess;
  taskId: string;
  originLabel?: string;
  onClose: () => void;
  onEdit: (task: AdHocTask) => void;
  /** The task was completed or closed as not relevant: refresh the queue and say so. */
  onChanged: (message: string) => void;
  onAccessError: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("workspace-admin");
  const queryClient = useQueryClient();
  const [note, setNote] = useState("");
  const [submitted, setSubmitted] = useState(false);
  const [error, setError] = useState("");
  const [notRelevantOpen, setNotRelevantOpen] = useState(false);
  const [notRelevantError, setNotRelevantError] = useState("");

  const loaded = useQuery({
    queryKey: adHocTaskKey(access, taskId),
    queryFn: ({ signal }) => readAdHocTask(taskId, withRequestTimeout(signal)),
    retry: false,
  });

  function settle(saved: AdHocTask, message: string) {
    queryClient.setQueryData(adHocTaskKey(access, saved.id), saved);
    void queryClient.invalidateQueries(myWorkQueuesListing(access, ["ad_hoc_task"]));
    onChanged(message);
  }

  const complete = useMutation({
    mutationFn: ({ text, signal }: { text: string; signal: AbortSignal }) =>
      completeAdHocTask(access, taskId, text, signal),
    onSuccess: (saved) => settle(saved, saved.nextTaskId ? t("myWork.task.completedNext") : t("myWork.task.completed")),
    onError: (failure: unknown) => {
      if (isAuthError(failure)) onAccessError(failure);
      else if (failure instanceof ApiError && failure.status === 409) {
        void loaded.refetch();
        setError("myWork.task.changed");
      } else setError("myWork.task.completeFailed");
    },
  });

  const notRelevant = useMutation({
    mutationFn: ({ justification, signal }: { justification: string; signal: AbortSignal }) =>
      markAdHocTaskNotRelevant(access, taskId, justification, signal),
    onSuccess: (saved) => {
      setNotRelevantOpen(false);
      settle(saved, t("myWork.task.marked"));
    },
    onError: (failure: unknown) => {
      if (isAuthError(failure)) {
        onAccessError(failure);
        stopUnlessDeferred(() => setNotRelevantOpen(false));
      } else if (failure instanceof ApiError && failure.code === "remediation_self_verification") {
        setNotRelevantError("myWork.task.otherManager");
      } else if (failure instanceof ApiError && failure.status === 409) {
        setNotRelevantOpen(false);
        void loaded.refetch();
      } else setNotRelevantError("myWork.task.markFailed");
    },
  });

  const authFailure = loaded.isError && isAuthError(loaded.error) ? loaded.error : null;
  useEffect(() => {
    if (authFailure) onAccessError(authFailure);
  }, [authFailure, onAccessError]);

  if (loaded.isPending) {
    return (
      <PeekPanel title={t("myWork.task.title")} isOpen onClose={onClose}>
        <PeekSkeleton label={t("myWork.task.loading")} />
      </PeekPanel>
    );
  }
  if (loaded.isError) {
    return (
      <PeekPanel title={t("myWork.task.title")} isOpen onClose={onClose}>
        {isNotFoundError(loaded.error) ? (
          <PageFailure kind="denied" title={t("myWork.task.unavailable")} />
        ) : (
          <PageFailure kind="load" title={t("myWork.task.loadFailed")} onRetry={() => { void loaded.refetch(); }} />
        )}
      </PeekPanel>
    );
  }

  const task = loaded.data;
  const open = task.outcome === null;
  const isOwner = task.owner.id === access.memberId;
  const manages = reachesSection(access, "verifyRemediation");
  const completes = open && isOwner;
  const busy = complete.isPending || notRelevant.isPending;
  const noteError = codePointLength(note.trim()) > TEXT_MAX ? t("myWork.task.limit", { limit: formatCount(TEXT_MAX) }) : "";

  function submitComplete() {
    if (busy) return;
    setSubmitted(true);
    setError("");
    if (noteError) return;
    complete.mutate({ text: note, signal: withRequestTimeout(new AbortController().signal) });
  }

  function openNotRelevant() {
    setError("");
    setNotRelevantError("");
    setNotRelevantOpen(true);
  }

  const managerActions = open && manages ? [
    { id: "edit", label: t("myWork.task.edit"), onClick: () => onEdit(task) },
    { id: "not-relevant", label: t("myWork.task.notRelevant"), onClick: openNotRelevant },
  ] : [];

  const body = (
    <OriginScope origin={originLabel}>
      <ContentStack>
        <Facts placement="peek">
          <MetadataListItem label={t("myWork.status")}><LifecycleText kind="task" state={taskState(task)} /></MetadataListItem>
          <MetadataListItem label={t("myWork.owner")}>
            <Person
              person={task.ownerEligible || !open ? task.owner : null}
              emptyLabel={t("myWork.scope.no_owner")}
              nameContent={task.owner.displayName.trim() ? undefined : t("members.unnamed")}
            />
          </MetadataListItem>
          {open && (
            <MetadataListItem label={t("myWork.date.due")}>
              <DueText date={task.dueOn} state={task.overdue ? "overdue" : "none"} />
            </MetadataListItem>
          )}
          <MetadataListItem label={t("myWork.task.repeatLabel")}>{t(`myWork.task.repeat.${task.repeat}`)}</MetadataListItem>
          {task.createdBy.id !== task.owner.id && (
            <MetadataListItem label={t("myWork.task.createdBy")}><TaskActor person={task.createdBy} at={task.createdAt} /></MetadataListItem>
          )}
          {!open && (
            <MetadataListItem label={task.outcome === "not_relevant" ? t("myWork.task.closedBy") : t("myWork.task.completedBy")}>
              <TaskActor person={task.closedBy} at={task.closedAt} />
            </MetadataListItem>
          )}
          {task.closureNote && (
            <MetadataListItem label={task.outcome === "not_relevant" ? t("myWork.reason") : t("myWork.task.completionNote")}>
              <WrittenText>{task.closureNote}</WrittenText>
            </MetadataListItem>
          )}
        </Facts>
        {task.details && (completes ? (
          <FormSection title={t("panelSections.details")}><WrittenText>{task.details}</WrittenText></FormSection>
        ) : (
          <PeekBlock title={t("panelSections.details")}><WrittenText>{task.details}</WrittenText></PeekBlock>
        ))}
        {completes && (
          <FormSection title={t("panelSections.completion")}>
          <TextArea
            label={t("myWork.task.completionNote")}
            value={note}
            onChange={setNote}
            maxLength={TEXT_MAX}
            rows={2}
            isOptional
            isDisabled={busy}
            status={submitted && noteError ? { type: "error", message: noteError } : undefined}
          />
          </FormSection>
        )}
      </ContentStack>
    </OriginScope>
  );

  const dialog = (
    <OverlayPresence value={notRelevantOpen && open && manages}>
      <NotRelevantDialog
        taskTitle={task.title}
        busy={notRelevant.isPending}
        error={notRelevantError ? t(notRelevantError) : ""}
        onSubmit={(justification) => notRelevant.mutate({
          justification,
          signal: withRequestTimeout(new AbortController().signal),
        })}
        onClose={() => { if (!notRelevant.isPending) setNotRelevantOpen(false); }}
      />
    </OverlayPresence>
  );

  if (completes) {
    return (
      <>
        <FormDrawer
          cancelLabel={t("cancel")}
          title={task.title}
          subtitle={t("myWork.task.title")}
          onClose={onClose}
          onSubmit={submitComplete}
          submitLabel={t("myWork.task.complete")}
          isSubmitting={busy}
          isDirty={note.trim() !== ""}
          error={error ? t(error) : undefined}
          secondaryActions={managerActions.length > 0 ? (
            <MoreMenu label={t("myWork.task.more")} alignment="end" isDisabled={busy} items={managerActions} />
          ) : undefined}
        >
          {body}
        </FormDrawer>
        {dialog}
      </>
    );
  }

  return (
    <>
      <PeekPanel
        title={task.title}
        subtitle={t("myWork.task.title")}
        isOpen
        wholeTimes
        onClose={onClose}
        footer={managerActions.length > 0 ? (
          <OriginScope origin={originLabel}>
            <>
              <Button label={t("myWork.task.edit")} variant="secondary" isDisabled={busy} onClick={() => onEdit(task)} />
              <MoreMenu
                label={t("myWork.task.more")}
                alignment="end"
                isDisabled={busy}
                items={managerActions.filter((action) => action.id !== "edit")}
              />
            </>
          </OriginScope>
        ) : undefined}
      >
        {body}
      </PeekPanel>
      {dialog}
    </>
  );
}
