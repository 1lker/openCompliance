import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { FormLayout } from "@astryxdesign/core/FormLayout";
import { Heading } from "@astryxdesign/core/Heading";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Text } from "@astryxdesign/core/Text";
import { useEffect, useId, useState, type FormEvent } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { Actions, ContentStack, Facts, InlineRow } from "../ui/layout";
import { FormDialog } from "../ui/overlay/Dialogs";
import { PersonPicker } from "../ui/pickers/PersonPicker";
import { RemediationPerson, RemediationStatusText, TabularTimestamp } from "./RemediationPrimitives";
import type { ActionFeedback, RemediationTask } from "./types";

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
  const isVerified = task?.proof != null;
  const ownerRemoved = task !== null && !task.ownerMemberId;
  const canChangeOwner = task !== null && canAssign && !isVerified;
  const showFirstAssignment = task === null && canAssign;
  const headingId = useId();
  const [selectedOwner, setSelectedOwner] = useState(task?.ownerMemberId ?? "");

  useEffect(() => {
    setSelectedOwner(task?.ownerMemberId ?? "");
  }, [task?.ownerMemberId, editing]);

  function submitOwner() {
    if (!selectedOwner || busy) return;
    onAssign(selectedOwner);
  }

  function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    submitOwner();
  }

  const ownerSelector = (
    <PersonPicker
      access={access}
      role="operator"
      label="Remediation owner"
      description="Only active workspace operators can own GitHub remediation tasks."
      placeholder="Select an operator"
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
        <Heading level={4} id={headingId}>Ownership</Heading>
        {canChangeOwner && (ownerRemoved ? (
          <Actions stretchBelow="narrow">
            <Button
              label="Assign new owner"
              variant="secondary"
              size="sm"
              isDisabled={busy}
              onClick={onStartEdit}
            />
          </Actions>
        ) : (
          <MoreMenu
            label="Ownership actions"
            alignment="end"
            isDisabled={busy}
            items={[{ label: "Reassign owner", onClick: onStartEdit }]}
          />
        ))}
      </InlineRow>

      {task && (
        <ContentStack>
          <Facts placement="stack">
            <MetadataListItem label="Owner">
              <RemediationPerson person={task.owner ?? null} viewer={access} />
            </MetadataListItem>
            <MetadataListItem label="Remediation status">
              <RemediationStatusText status={isVerified ? "verified" : "open"} />
            </MetadataListItem>
            <MetadataListItem label="Assigned">
              <TabularTimestamp value={task.assignedAt} />
            </MetadataListItem>
          </Facts>

          {ownerRemoved && (
            <Text as="p" color="secondary">
              The previous owner no longer owns this task. Recorded assignment history, timestamps, and verification proof remain preserved.
            </Text>
          )}
        </ContentStack>
      )}

      {showFirstAssignment && (
        <form
          aria-label="Remediation ownership"
          onSubmit={handleSubmit}
        >
          <ContentStack>
            <Text as="p" color="secondary">
              Assign a workspace operator to track remediation for this failed scheduled run. Retries reuse a stable request ID and idempotent repeats never append duplicate history entries.
            </Text>

            <FormLayout defaultOptionality="required">{ownerSelector}</FormLayout>

            <Actions stretchBelow="narrow">
              <Button
                type="submit"
                variant="primary"
                label="Assign owner"
                isLoading={busy}
                isDisabled={!selectedOwner || busy}
              />
            </Actions>
          </ContentStack>
        </form>
      )}

      {canChangeOwner && editing && (
        <FormDialog
          isOpen
          title={ownerRemoved ? "Assign new owner" : "Reassign owner"}
          formAriaLabel="Remediation ownership"
          onClose={onCancelEdit}
          onSubmit={submitOwner}
          submitLabel="Save owner"
          isSubmitting={busy}
          isSubmitDisabled={!selectedOwner || busy}
        >
          {feedback && (
            <Banner status={feedback.status} role="alert" title={feedback.title} description={feedback.description} />
          )}
          {ownerSelector}
        </FormDialog>
      )}
    </ContentStack>
  );
}
