import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Divider } from "@astryxdesign/core/Divider";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Icon } from "@astryxdesign/core/Icon";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useRef, useState } from "react";
import type { ApiError, Check, WorkspaceAccess } from "../api";
import { DateText } from "../ui/DateText";
import { Person } from "../ui/Person";
import { DueText } from "../ui/status/DueText";
import AssignTaskDrawer from "./AssignTaskDrawer";
import RecordProofDrawer from "./RecordProofDrawer";
import type { RemediationTask } from "./transport";
import { useConnectorRemediation } from "./useConnectorRemediation";
import "../ui/icons";
import "./connector-remediation.css";

function TaskStatus({ task }: { task: RemediationTask }) {
  const closed = task.status === "verified";
  return (
    <HStack gap={1.5} vAlign="center" className="oc-status-text">
      <Icon icon={closed ? "oc:taskClosed" : "oc:taskOpen"} size="sm" color="secondary" />
      <Text type="body">{closed ? "Closed by a passing run" : "Open"}</Text>
    </HStack>
  );
}

function Owner({ task }: { task: RemediationTask }) {
  if (!task.owner) return <Person person={null} />;
  return <Person person={task.owner} />;
}

/**
 * Remediation for a failed check recorded by a connector: an owner, a due date fixed when
 * recorded, and closure only by a later complete passing run of the same rule and target.
 */
export default function ConnectorRemediation({ check, access, onAccessChange }: {
  check: Check;
  access: WorkspaceAccess;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { state, reload, assign, prove } = useConnectorRemediation({ access, checkId: check.id, onAccessChange });
  const [drawer, setDrawer] = useState<"assign" | "proof" | null>(null);
  const assignOpener = useRef<HTMLButtonElement>(null);
  const proofOpener = useRef<HTMLButtonElement>(null);
  const isOperator = access.role === "operator";
  const task = state.phase === "loading" ? undefined : state.task;
  const open = task?.status === "open";

  function close() {
    const opener = drawer === "proof" ? proofOpener : assignOpener;
    setDrawer(null);
    opener.current?.focus();
  }

  return (
    <VStack as="section" gap={4} aria-labelledby="connector-remediation-heading" className="connector-remediation">
      <Divider />
      <HStack gap={2} justify="between" vAlign="center" wrap="wrap">
        <VStack gap={1}>
          <Heading level={3} id="connector-remediation-heading">Remediation</Heading>
          <Text as="p" type="supporting" color="secondary">
            The failed result stays recorded. A task closes only when a later complete run of the same check passes.
          </Text>
        </VStack>
        {isOperator && state.phase !== "loading" && (task === null || open) && (
          <HStack gap={2} wrap="wrap">
            <Button ref={assignOpener} label={task ? "Change owner" : "Assign owner"}
              variant="secondary" onClick={() => setDrawer("assign")} />
            {task && open && (
              <Button ref={proofOpener} label="Record passing run" variant="secondary"
                isDisabled={!task.proofCandidate} onClick={() => setDrawer("proof")} />
            )}
          </HStack>
        )}
      </HStack>

      {state.phase === "error" && (
        <Banner status="error" role="alert" title="Could not load the remediation task."
          endContent={<Button label="Retry" variant="secondary" onClick={() => void reload()} />} />
      )}

      {state.phase === "loading" && (
        <VStack gap={2} aria-busy="true" aria-label="Loading remediation">
          <Skeleton width="40%" height={20} />
          <Skeleton width="70%" height={20} />
        </VStack>
      )}

      {task === null && (
        <Text as="p" color="secondary">
          {isOperator
            ? "No one owns the fix yet. Assign an owner and a due date."
            : "No one owns the fix yet. Operators assign remediation."}
        </Text>
      )}

      {task && (
        <MetadataList label={{ position: "top" }} orientation="horizontal" className="connector-remediation-facts">
          <MetadataListItem label="Status"><TaskStatus task={task} /></MetadataListItem>
          <MetadataListItem label="Owner">
            <VStack gap={1}>
              <Owner task={task} />
              {task.unowned && task.owner && (
                <HStack gap={1.5} vAlign="center" className="oc-status-text">
                  <Icon icon="oc:noOwner" size="sm" color="warning" />
                  <Text type="body">Needs a new owner</Text>
                </HStack>
              )}
            </VStack>
          </MetadataListItem>
          <MetadataListItem label="Due">
            <DueText date={task.dueOn ?? null} state={task.overdue ? "overdue" : "none"} />
          </MetadataListItem>
          <MetadataListItem label="Failed run"><DateText value={task.failedAt} withTime /></MetadataListItem>
          {task.status === "verified" ? (
            <MetadataListItem label="Passing run">
              {task.proofCheckedAt ? <DateText value={task.proofCheckedAt} withTime /> : <Text>Not available</Text>}
            </MetadataListItem>
          ) : (
            <MetadataListItem label="Passing run">
              <Text type="body" color="secondary">
                {task.proofCandidate ? "A later complete run passed" : "No later complete passing run yet"}
              </Text>
            </MetadataListItem>
          )}
        </MetadataList>
      )}

      {isOperator && (
        <AssignTaskDrawer
          isOpen={drawer === "assign"}
          access={access}
          task={task ?? null}
          onClose={close}
          onAssign={assign}
          onAccessChange={onAccessChange}
        />
      )}
      {isOperator && task && task.proofCandidate && (
        <RecordProofDrawer
          isOpen={drawer === "proof"}
          task={task}
          candidate={task.proofCandidate}
          onClose={close}
          onProve={prove}
        />
      )}
    </VStack>
  );
}
