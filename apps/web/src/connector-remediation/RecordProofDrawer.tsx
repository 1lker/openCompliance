import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Drawer, DrawerHeader } from "@astryxdesign/core/Drawer";
import { FormLayout } from "@astryxdesign/core/FormLayout";
import { HStack } from "@astryxdesign/core/HStack";
import { Layout, LayoutContent, LayoutFooter } from "@astryxdesign/core/Layout";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { useEffect, useState } from "react";
import { CheckResult } from "../WorkspaceOverview";
import { DateText } from "../ui/DateText";
import type { RemediationTask } from "./transport";
import type { WriteFailure } from "./useConnectorRemediation";

type Candidate = NonNullable<RemediationTask["proofCandidate"]>;

/** Closes the task with the newest later complete passing run the server found for the same check. */
export default function RecordProofDrawer({ isOpen, task, candidate, onClose, onProve }: {
  isOpen: boolean;
  task: RemediationTask;
  candidate: Candidate;
  onClose: () => void;
  onProve: (taskId: string, proofCheckId: string) => Promise<WriteFailure | null>;
}) {
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState<WriteFailure | null>(null);

  useEffect(() => {
    if (isOpen) setFailure(null);
  }, [isOpen]);

  async function submit() {
    if (busy) return;
    setBusy(true);
    setFailure(null);
    const result = await onProve(task.id, candidate.checkId);
    setBusy(false);
    if (result) setFailure(result);
    else onClose();
  }

  return (
    <Drawer isOpen={isOpen} onOpenChange={(next) => { if (!next) onClose(); }} label="Record passing run" purpose="form"
      experimental={{ isFullWidthOnMobile: true }}>
      <Layout
        header={<DrawerHeader title="Record passing run"
          subtitle="A later complete run of the same check passed. Recording it closes the task."
          onOpenChange={(next) => { if (!next) onClose(); }} />}
        content={(
          <LayoutContent>
            <FormLayout>
              {failure && (
                <Banner status="error" role="alert" title={failure === "invalid_proof"
                  ? "That run no longer proves the fix. Refresh the check and try again."
                  : "The passing run could not be recorded. Try again."} />
              )}
              <MetadataList label={{ position: "top" }}>
                <MetadataListItem label="Check">{task.checkTitle}</MetadataListItem>
                <MetadataListItem label="Failed run"><DateText value={task.failedAt} withTime /></MetadataListItem>
                <MetadataListItem label="Passing run">
                  <HStack gap={2} vAlign="center" wrap="wrap">
                    <CheckResult status="passed" />
                    <DateText value={candidate.checkedAt} withTime />
                  </HStack>
                </MetadataListItem>
              </MetadataList>
            </FormLayout>
          </LayoutContent>
        )}
        footer={(
          <LayoutFooter hasDivider>
            <HStack gap={2} wrap="wrap" vAlign="center">
              <Button label="Record run" variant="primary" isDisabled={busy} isLoading={busy} onClick={() => void submit()} />
              <Button label="Cancel" variant="ghost" isDisabled={busy} onClick={onClose} />
              <Text type="supporting">Complete runs only; a partial run never closes a task.</Text>
            </HStack>
          </LayoutFooter>
        )}
      />
    </Drawer>
  );
}
