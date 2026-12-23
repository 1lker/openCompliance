import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { FormLayout } from "@astryxdesign/core/FormLayout";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Text } from "@astryxdesign/core/Text";
import { useEffect, useId, useState, type FormEvent } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { Actions, ContentStack, Facts, InlineRow } from "../ui/layout";
import { FormDialog } from "../ui/overlay/Dialogs";
import { PersonPicker } from "../ui/pickers/PersonPicker";
import { RemediationPerson, TabularTimestamp } from "./RemediationPrimitives";
import type { ActionFeedback, RemediationTask } from "./types";
import { Notice } from "../ui/states";
import { TASK_OWNER } from "../shared/ownerEligibility";
import { focusFirstInvalidNextFrame } from "../shared/formFocus";
import { useMissingInput } from "../ui/forms/useMissingInput";

export interface RemediationOwnerPanelProps {
  task: RemediationTask | null;
  access: WorkspaceAccess;
  canAssign: boolean;
  editing: boolean;
  busy: boolean;
  /** What went wrong with the last save, shown in the dialog that is open over the page. */
  feedback?: ActionFeedback;
  onStartEdit: () => void;
  onCancelEdit: () => void;
  onAssign: (ownerMemberId: string) => void;
  onAuthFailure: (error?: ApiError) => void;
}

export function RemediationOwnerPanel({
  task,
  access,
  canAssign,
  editing,
  busy,
  feedback,
  onStartEdit,
  onCancelEdit,
  onAssign,
  onAuthFailure,
}: RemediationOwnerPanelProps) {
  const { t } = useTranslation("security-operations");
  const isVerified = task?.proof != null;
  const ownerRemoved = task !== null && !task.ownerMemberId;
  const canChangeOwner = task !== null && canAssign && !isVerified;
  const showFirstAssignment = task === null && canAssign;
  const headingId = useId();
  const [selectedOwner, setSelectedOwner] = useState(task?.ownerMemberId ?? "");

  useEffect(() => {
    setSelectedOwner(task?.ownerMemberId ?? "");
  }, [task?.ownerMemberId, editing]);

  const { showMissing, missingStatus } = useMissingInput(selectedOwner ? null : ["owner", t("vulnerabilities.activeOwner")], editing);

  function submitOwner() {
    showMissing?.();
    if (!selectedOwner || busy) return;
    onAssign(selectedOwner);
  }

  function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    submitOwner();
    if (showMissing) focusFirstInvalidNextFrame(event.currentTarget);
  }

  const ownerSelector = (
    <PersonPicker
      access={access}
      role="operator" {...TASK_OWNER}
      label={t("remediation.remediationOwner")} status={missingStatus("owner")}
      placeholder={t("remediation.selectOperator")}
      value={selectedOwner}
      onChange={setSelectedOwner}
      onAuthFailure={onAuthFailure}
      isDisabled={busy}
      knownPeople={task?.owner ? [task.owner] : undefined}
    />
  );

  return (
    <ContentStack as="section" aria-labelledby={headingId}>
      <InlineRow justify="between">
        <Text type="label" id={headingId}>{t("remediation.ownership")}</Text>
        {canChangeOwner && (ownerRemoved ? (
          <Actions stretchBelow="narrow">
            <Button
              label={t("remediation.assignNewOwner")}
              variant="secondary"
              isDisabled={busy}
              onClick={onStartEdit}
            />
          </Actions>
        ) : (
          <MoreMenu
            label={t("remediation.ownershipActions")}
            alignment="end"
            isDisabled={busy}
            items={[{ label: t("remediation.reassignOwner"), onClick: onStartEdit }]}
          />
        ))}
      </InlineRow>

      {task && (
        <Facts placement="stack">
          <MetadataListItem label={t("common.owner")}>
            <RemediationPerson person={task.owner ?? null} viewer={access} />
          </MetadataListItem>
          <MetadataListItem label={t("remediation.assigned")}>
            <TabularTimestamp value={task.assignedAt} />
          </MetadataListItem>
        </Facts>
      )}

      {showFirstAssignment && (
        <form
          aria-label={t("remediation.remediationOwnership")}
          onSubmit={handleSubmit}
        >
          <ContentStack>
            <FormLayout defaultOptionality="required">{ownerSelector}</FormLayout>

            <Actions stretchBelow="narrow">
              <Button
                type="submit"
                variant="primary"
                label={t("remediation.assignOwner")}
                isLoading={busy}
                isDisabled={busy}
              />
            </Actions>
          </ContentStack>
        </form>
      )}

      <FormDialog
        isOpen={canChangeOwner && editing}
        title={ownerRemoved ? t("remediation.assignNewOwner") : t("remediation.reassignOwner")}
        formAriaLabel={t("remediation.remediationOwnership")}
        onClose={onCancelEdit}
        onSubmit={submitOwner}
        submitLabel={t("remediation.saveOwner")}
        isSubmitting={busy}
        onMissing={showMissing}
      >
        {feedback && (
          <Notice status={feedback.status} announcement="alert" title={feedback.title} description={feedback.description} />
        )}
        {ownerSelector}
      </FormDialog>
    </ContentStack>
  );
}
