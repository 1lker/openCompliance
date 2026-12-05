import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Card } from "@astryxdesign/core/Card";
import { Dialog, DialogHeader } from "@astryxdesign/core/Dialog";
import { FormLayout } from "@astryxdesign/core/FormLayout";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Layout, LayoutContent, LayoutFooter } from "@astryxdesign/core/Layout";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useEffect, useState, type FormEvent } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { AssignmentMemberSelector } from "../assignment-members/AssignmentMemberSelector";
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
  const [selectedOwner, setSelectedOwner] = useState(task?.ownerMemberId ?? "");

  useEffect(() => {
    setSelectedOwner(task?.ownerMemberId ?? "");
  }, [task?.ownerMemberId, editing]);

  function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!selectedOwner || busy) return;
    onAssign(selectedOwner);
  }

  const ownerSelector = (
    <AssignmentMemberSelector
      access={access}
      role="operator"
      label="Remediation owner"
      description="Only active workspace operators can own GitHub remediation tasks."
      placeholder="Select an operator"
      value={selectedOwner}
      onChange={setSelectedOwner}
      onAuthFailure={onAuthFailure}
      isDisabled={busy}
      width="100%"
      knownPeople={task?.owner ? [task.owner] : undefined}
    />
  );

  return (
    <Card className="remediation-card" padding={4}>
      <VStack gap={4}>
        <HStack gap={2} justify="between" vAlign="center" wrap="wrap">
          <Heading level={4}>Ownership</Heading>
          {canChangeOwner && (ownerRemoved ? (
            <Button
              label="Assign new owner"
              variant="secondary"
              size="sm"
              className="remediation-action-button"
              isDisabled={busy}
              onClick={onStartEdit}
            />
          ) : (
            <MoreMenu
              label="Ownership actions"
              alignment="end"
              isDisabled={busy}
              items={[{ label: "Reassign owner", onClick: onStartEdit }]}
            />
          ))}
        </HStack>

        {task && (
          <VStack gap={3}>
            <MetadataList label={{ position: "top" }} orientation="horizontal">
              <MetadataListItem label="Owner">
                <RemediationPerson person={task.owner ?? null} viewer={access} />
              </MetadataListItem>
              <MetadataListItem label="Remediation status">
                <RemediationStatusText status={isVerified ? "verified" : "open"} />
              </MetadataListItem>
              <MetadataListItem label="Assigned">
                <TabularTimestamp value={task.assignedAt} />
              </MetadataListItem>
            </MetadataList>

            {ownerRemoved && (
              <Text as="p" type="supporting" color="secondary" className="remediation-plan-text">
                The previous owner no longer owns this task. Recorded assignment history, timestamps, and verification proof remain preserved.
              </Text>
            )}
          </VStack>
        )}

        {showFirstAssignment && (
          <form
            aria-label="Remediation ownership"
            className="remediation-form"
            onSubmit={handleSubmit}
          >
            <VStack gap={3}>
              <Text as="p" type="supporting" color="secondary">
                Assign a workspace operator to track remediation for this failed scheduled run. Retries reuse a stable request ID and idempotent repeats never append duplicate history entries.
              </Text>

              <FormLayout defaultOptionality="required">{ownerSelector}</FormLayout>

              <HStack gap={2} wrap="wrap">
                <Button
                  type="submit"
                  variant="primary"
                  className="remediation-action-button"
                  label="Assign owner"
                  isLoading={busy}
                  isDisabled={!selectedOwner || busy}
                />
              </HStack>
            </VStack>
          </form>
        )}
      </VStack>

      {canChangeOwner && editing && (
        <Dialog
          isOpen
          onOpenChange={(open) => { if (!open && !busy) onCancelEdit(); }}
          purpose="form"
        >
          <form aria-label="Remediation ownership" noValidate onSubmit={handleSubmit}>
            <Layout
              header={<DialogHeader title={ownerRemoved ? "Assign new owner" : "Reassign owner"} />}
              content={(
                <LayoutContent>
                  <FormLayout defaultOptionality="required">
                    {feedback && (
                      <Banner status={feedback.status} role="alert" title={feedback.title} description={feedback.description} />
                    )}
                    {ownerSelector}
                  </FormLayout>
                </LayoutContent>
              )}
              footer={(
                <LayoutFooter hasDivider>
                  <HStack gap={2} justify="end" wrap="wrap">
                    <Button label="Cancel" variant="ghost" isDisabled={busy} onClick={onCancelEdit} />
                    <Button type="submit" variant="primary" label="Save owner" isLoading={busy} isDisabled={!selectedOwner || busy} />
                  </HStack>
                </LayoutFooter>
              )}
            />
          </form>
        </Dialog>
      )}
    </Card>
  );
}
