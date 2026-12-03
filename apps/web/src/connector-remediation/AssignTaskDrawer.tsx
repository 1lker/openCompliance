import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import type { DateInputProps } from "@astryxdesign/core/DateInput";
import { Drawer, DrawerHeader } from "@astryxdesign/core/Drawer";
import { FormLayout } from "@astryxdesign/core/FormLayout";
import { HStack } from "@astryxdesign/core/HStack";
import { Layout, LayoutContent, LayoutFooter } from "@astryxdesign/core/Layout";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { useEffect, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { AssignmentMemberSelector } from "../assignment-members/AssignmentMemberSelector";
import { DateField } from "../ui/DateField";
import { DateText } from "../ui/DateText";
import type { RemediationTask } from "./transport";
import type { WriteFailure } from "./useConnectorRemediation";

const FAILURE_TEXT: Record<WriteFailure, string> = {
  conflict: "The task changed since you opened it. Close and open it again.",
  due_date_fixed: "The due date was fixed when the task was recorded and cannot change.",
  invalid_due_date: "Choose today or a later date.",
  invalid_owner: "Choose an operator who is still in this workspace.",
  failed: "The task could not be saved. Try again.",
};

/** Owner and due date of a remediation task; the due date is chosen once, when the task is recorded. */
export default function AssignTaskDrawer({ isOpen, access, task, onClose, onAssign, onAccessChange }: {
  isOpen: boolean;
  access: WorkspaceAccess;
  task: RemediationTask | null;
  onClose: () => void;
  onAssign: (ownerMemberId: string, dueOn: string) => Promise<WriteFailure | null>;
  onAccessChange: (error?: ApiError) => void;
}) {
  const [owner, setOwner] = useState("");
  const [due, setDue] = useState<DateInputProps["value"]>();
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState<WriteFailure | null>(null);
  const [recorded, setRecorded] = useState(false);
  const fixedDue = task?.dueOn ?? undefined;

  useEffect(() => {
    if (!isOpen) return;
    setOwner(task?.owner && !task.unowned ? task.owner.id : "");
    setDue(undefined);
    setFailure(null);
  }, [isOpen, task, fixedDue]);

  // The title names what the drawer was opened for, so it does not change while the drawer closes.
  useEffect(() => {
    if (isOpen) setRecorded(task !== null);
  }, [isOpen]); // eslint-disable-line react-hooks/exhaustive-deps

  const dueOn = fixedDue ?? due;
  const missing = !owner ? "Choose an owner." : !dueOn ? "Choose a due date." : "";

  async function submit() {
    if (missing || busy || !dueOn) return;
    setBusy(true);
    setFailure(null);
    const result = await onAssign(owner, dueOn);
    setBusy(false);
    if (result) setFailure(result);
    else onClose();
  }

  const title = recorded ? "Change owner" : "Assign owner";
  return (
    <Drawer isOpen={isOpen} onOpenChange={(next) => { if (!next) onClose(); }} label={title} purpose="form"
      experimental={{ isFullWidthOnMobile: true }}>
      <Layout
        header={<DrawerHeader title={title} subtitle="The owner fixes the failed check by the due date."
          onOpenChange={(next) => { if (!next) onClose(); }} />}
        content={(
          <LayoutContent>
            <FormLayout defaultOptionality="required">
              {failure && <Banner status="error" role="alert" title={FAILURE_TEXT[failure]} />}
              <AssignmentMemberSelector access={access} role="operator" label="Owner" value={owner}
                onChange={setOwner} onAuthFailure={onAccessChange} isRequired isDisabled={busy} width="100%"
                knownPeople={task?.owner ? [task.owner] : undefined} />
              {fixedDue ? (
                <MetadataList label={{ position: "top" }}>
                  <MetadataListItem label="Due date">
                    <Text type="body"><DateText value={fixedDue} /> · fixed when the task was recorded</Text>
                  </MetadataListItem>
                </MetadataList>
              ) : (
                <DateField label="Due date" description="UTC, today or later. Fixed once the task is recorded."
                  value={due} onChange={setDue} min={new Date().toISOString().slice(0, 10) as DateInputProps["min"]} isDisabled={busy} />
              )}
            </FormLayout>
          </LayoutContent>
        )}
        footer={(
          <LayoutFooter hasDivider>
            <HStack gap={2} wrap="wrap" vAlign="center">
              <Button label={title} variant="primary" isDisabled={missing !== "" || busy} isLoading={busy}
                onClick={() => void submit()} />
              <Button label="Cancel" variant="ghost" isDisabled={busy} onClick={onClose} />
              {missing && <Text type="supporting">{missing}</Text>}
            </HStack>
          </LayoutFooter>
        )}
      />
    </Drawer>
  );
}
