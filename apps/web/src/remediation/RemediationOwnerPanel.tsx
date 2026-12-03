import { Badge } from "@astryxdesign/core/Badge";
import { Button } from "@astryxdesign/core/Button";
import { Card } from "@astryxdesign/core/Card";
import { Code } from "@astryxdesign/core/Code";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useEffect, useMemo, useState, type FormEvent } from "react";
import { CheckResult } from "../WorkspaceOverview";
import { RemediationStatusBadge, TabularTimestamp } from "./RemediationPrimitives";
import type { RemediationTask } from "./types";

export interface RemediationOwnerPanelProps {
  task: RemediationTask | null;
  owners: readonly string[];
  canAssign: boolean;
  editing: boolean;
  busy: boolean;
  onStartEdit: () => void;
  onCancelEdit: () => void;
  onAssign: (ownerMemberId: string) => void;
}

export function RemediationOwnerPanel({
  task,
  owners,
  canAssign,
  editing,
  busy,
  onStartEdit,
  onCancelEdit,
  onAssign,
}: RemediationOwnerPanelProps) {
  const isVerified = task?.proof != null;
  const ownerRemoved = task !== null && !task.ownerMemberId;
  const showForm = canAssign && !isVerified && (task === null || editing);
  const [selectedOwner, setSelectedOwner] = useState(task?.ownerMemberId ?? owners[0] ?? "");

  useEffect(() => {
    const preferred = task?.ownerMemberId && owners.includes(task.ownerMemberId)
      ? task.ownerMemberId
      : owners[0] ?? "";
    setSelectedOwner(preferred);
  }, [task?.ownerMemberId, editing, owners]);

  const ownerOptions = useMemo(
    () => owners.map((memberId) => ({
      value: memberId,
      label: memberId,
      description: "Workspace operator",
    })),
    [owners],
  );

  function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!selectedOwner || busy) return;
    onAssign(selectedOwner);
  }

  return (
    <Card className="remediation-card" padding={4}>
      <VStack gap={4}>
        <HStack gap={2} justify="between" vAlign="center" wrap="wrap">
          <Heading level={4}>Ownership</Heading>
          {task && canAssign && !isVerified && !editing && (
            <Button
              label={ownerRemoved ? "Assign new owner" : "Reassign owner"}
              variant="secondary"
              size="sm"
              className="remediation-action-button"
              isDisabled={busy || owners.length === 0}
              onClick={onStartEdit}
            />
          )}
        </HStack>

        {task && !editing && (
          <VStack gap={3}>
            <MetadataList label={{ position: "top" }} orientation="horizontal">
              <MetadataListItem label="Recorded check outcome">
                <CheckResult status="failed" />
              </MetadataListItem>
              <MetadataListItem label="Remediation status">
                <RemediationStatusBadge status={isVerified ? "verified" : "open"} />
              </MetadataListItem>
              <MetadataListItem label="Owner">
                {task.ownerMemberId ? (
                  <Code className="remediation-code-wrap">{task.ownerMemberId}</Code>
                ) : (
                  <HStack as="span" gap={1.5} wrap="wrap" vAlign="center">
                    <Badge variant="neutral" label="Owner removed" />
                    <Text type="supporting" color="secondary">History retained</Text>
                  </HStack>
                )}
              </MetadataListItem>
              <MetadataListItem label="Opened (UTC)">
                <TabularTimestamp value={task.openedAt} />
              </MetadataListItem>
              <MetadataListItem label="Assigned (UTC)">
                <TabularTimestamp value={task.assignedAt} />
              </MetadataListItem>
              <MetadataListItem label="Task ID">
                <Code color="secondary" className="remediation-code-wrap">{task.id}</Code>
              </MetadataListItem>
            </MetadataList>

            {ownerRemoved && (
              <VStack gap={1} className="remediation-plan-block">
                <Text type="supporting" weight="semibold" color="secondary">
                  Retained remediation history
                </Text>
                <Text as="p" type="supporting" color="secondary" className="remediation-plan-text">
                  The previously assigned operator is no longer a workspace member. Recorded assignment history, timestamps, and verification proof remain preserved.
                </Text>
              </VStack>
            )}
          </VStack>
        )}

        {showForm && (
          <form
            aria-label="Remediation ownership"
            className="remediation-form"
            onSubmit={handleSubmit}
          >
            <VStack gap={3}>
              {!task && (
                <Text as="p" type="supporting" color="secondary">
                  Assign a workspace operator to track remediation for this failed scheduled run. Retries reuse a stable request ID and idempotent repeats never append duplicate history entries.
                </Text>
              )}

              {owners.length > 0 ? (
                <>
                  <Selector
                    label="Remediation owner"
                    description="Only active workspace operators can own GitHub remediation tasks."
                    placeholder="Select an operator"
                    options={ownerOptions}
                    value={selectedOwner || undefined}
                    onChange={setSelectedOwner}
                    isDisabled={busy}
                    width="100%"
                  />

                  <HStack gap={2} wrap="wrap">
                    <Button
                      type="submit"
                      variant="primary"
                      className="remediation-action-button"
                      label={task ? "Save owner" : "Assign owner"}
                      isLoading={busy}
                      isDisabled={!selectedOwner || busy}
                    />
                    {task && (
                      <Button
                        label="Cancel"
                        variant="ghost"
                        className="remediation-action-button"
                        isDisabled={busy}
                        onClick={onCancelEdit}
                      />
                    )}
                  </HStack>
                </>
              ) : (
                <Text as="p" type="supporting" color="secondary">
                  No active workspace operators are available to assign.
                </Text>
              )}
            </VStack>
          </form>
        )}
      </VStack>
    </Card>
  );
}
