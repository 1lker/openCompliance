import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { completeIncidentFollowUp } from "../incidents/transport";
import { riskRegisterKeys } from "../risk-register/queries";
import { completeRiskTreatmentItem, readRiskTreatmentItem } from "../risk-register/transport";
import { ApiError, isAuthError, isNotFoundError } from "../shared/apiError";
import { codePointLength } from "../shared/decoders";
import { TEXT_MAX } from "../shared/limits";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { formatCount } from "../ui/format";
import { FormSection } from "../ui/forms/FormSection";
import { ContentStack, Facts, PageFailure } from "../ui/layout";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { PeekPanel } from "../ui/overlay/PeekPanel";
import { PeekSkeleton } from "../ui/states/PageSkeleton";
import { DueText } from "../ui/status/DueText";
import { WrittenText } from "../ui/WrittenText";
import { myWorkQueuesListing } from "./queries";
import type { WorkItem } from "./transport";
import { workKindLabel } from "./WorkTable";

/**
 * An incident follow-up or an action of a risk's treatment plan, for its owner who cannot manage the incident or the
 * risk: it says what to do and by when, and its owner completes it here over the queue. A follow-up takes a note.
 */
export function OwnActionDrawer({ access, item, parentId, isOverdue, onClose, onCompleted, onAccessError }: {
  access: WorkspaceAccess;
  item: WorkItem;
  /** The incident or the risk the work belongs to. */
  parentId: string;
  isOverdue: boolean;
  onClose: () => void;
  /** The work was completed: refresh the queue and say so. */
  onCompleted: (message: string) => void;
  onAccessError: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("workspace-admin");
  const queryClient = useQueryClient();
  const isFollowUp = item.kind === "incident_follow_up";
  const [note, setNote] = useState("");
  const [submitted, setSubmitted] = useState(false);
  const [error, setError] = useState("");
  const [requestId] = useState(() => createRequestId("follow-up"));

  const loaded = useQuery({
    queryKey: [...riskRegisterKeys.treatmentItems(access, parentId), "item", item.id],
    queryFn: ({ signal }) => readRiskTreatmentItem(access, parentId, item.id, withRequestTimeout(signal)),
    enabled: !isFollowUp,
    retry: false,
  });
  const action = loaded.data;

  const complete = useMutation({
    mutationFn: async (text: string) => {
      const signal = withRequestTimeout(new AbortController().signal);
      if (isFollowUp) await completeIncidentFollowUp(access, parentId, item.id, requestId, text || null, signal);
      else if (action) await completeRiskTreatmentItem(access, parentId, item.id, action.revision, signal);
    },
    onSuccess: () => {
      void queryClient.invalidateQueries(myWorkQueuesListing(access, [item.kind]));
      if (!isFollowUp) void queryClient.invalidateQueries({ queryKey: riskRegisterKeys.treatmentItems(access, parentId) });
      onCompleted(t("myWork.task.completed"));
    },
    onError: (failure: unknown) => {
      if (isAuthError(failure)) onAccessError(failure);
      else if (failure instanceof ApiError && failure.code === "revision_changed") {
        void loaded.refetch();
        setError("myWork.task.changed");
      } else if (isNotFoundError(failure) || (failure instanceof ApiError && failure.status === 409)) {
        setError("myWork.task.unavailable");
      } else setError("myWork.task.completeFailed");
    },
  });

  const authFailure = loaded.isError && isAuthError(loaded.error) ? loaded.error : null;
  useEffect(() => {
    if (authFailure) onAccessError(authFailure);
  }, [authFailure, onAccessError]);

  if (!isFollowUp && !action) {
    return (
      <PeekPanel title={item.title} subtitle={workKindLabel(item.kind)} isOpen onClose={onClose}>
        {loaded.isPending ? <PeekSkeleton label={t("myWork.task.loading")} />
          : isNotFoundError(loaded.error) ? <PageFailure kind="denied" title={t("myWork.task.unavailable")} description={t("myWork.task.unavailableReason")} />
          : <PageFailure kind="load" title={t("myWork.task.loadFailed")} onRetry={() => { void loaded.refetch(); }} />}
      </PeekPanel>
    );
  }

  const text = note.trim();
  const noteError = codePointLength(text) > TEXT_MAX ? t("myWork.task.limit", { limit: formatCount(TEXT_MAX) }) : "";

  function submit() {
    if (complete.isPending) return;
    setSubmitted(true);
    setError("");
    if (!noteError) complete.mutate(text);
  }

  return (
    <FormDrawer
      title={action?.title ?? item.title}
      subtitle={workKindLabel(item.kind)}
      cancelLabel={t("cancel")}
      submitLabel={t("myWork.task.complete")}
      isSubmitting={complete.isPending}
      isDirty={text !== ""}
      error={error ? t(error) : undefined}
      onClose={onClose}
      onSubmit={submit}
    >
      <ContentStack>
        <Facts placement="peek">
          <MetadataListItem label={t("myWork.date.due")}>
            <DueText date={action?.dueOn ?? item.dueOn} state={(action?.overdue ?? isOverdue) ? "overdue" : "none"} />
          </MetadataListItem>
          {item.detail && (
            <MetadataListItem label={t(isFollowUp ? "migrations.labels.entity.incident" : "migrations.labels.entity.risk")}>
              <WrittenText>{item.detail}</WrittenText>
            </MetadataListItem>
          )}
        </Facts>
        {action?.description && (
          <FormSection title={t("panelSections.details")}><WrittenText>{action.description}</WrittenText></FormSection>
        )}
        {isFollowUp && (
          <FormSection title={t("panelSections.completion")}>
            <TextArea
              label={t("myWork.task.completionNote")}
              value={note}
              onChange={setNote}
              maxLength={TEXT_MAX}
              rows={2}
              isOptional
              isDisabled={complete.isPending}
              status={submitted && noteError ? { type: "error", message: noteError } : undefined}
            />
          </FormSection>
        )}
      </ContentStack>
    </FormDrawer>
  );
}
