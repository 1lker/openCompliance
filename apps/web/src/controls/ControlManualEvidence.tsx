import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Code } from "@astryxdesign/core/Code";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { List, ListItem } from "@astryxdesign/core/List";
import { Spinner } from "@astryxdesign/core/Spinner";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useLayoutEffect, useRef } from "react";
import type { WorkspaceAccess } from "../api";
import { DigestValue } from "../evidence-documents/DigestValue";
import { ReferenceOnly } from "../evidence-documents/ReferenceOnly";
import { CalendarDate, CheckTimestamp } from "../WorkspaceOverview";
import ManualEvidenceForm from "./ManualEvidenceForm";
import type { Control } from "./transport";
import { useControlManualEvidence } from "./useControlManualEvidence";

export default function ControlManualEvidence({
  access,
  control,
  needsReload,
  onAccessError,
  onStaleControl,
  onReloadControl,
}: {
  access: WorkspaceAccess;
  control: Control;
  needsReload: boolean;
  onAccessError: (failure: unknown) => boolean;
  onStaleControl: () => void;
  onReloadControl: (signal: AbortSignal) => Promise<unknown>;
}) {
  const vm = useControlManualEvidence(access, control, needsReload, onAccessError, onStaleControl, onReloadControl);
  const recordButton = useRef<HTMLButtonElement>(null);
  const reloadButton = useRef<HTMLButtonElement>(null);
  const wasEditing = useRef(false);

  useLayoutEffect(() => {
    if (wasEditing.current && !vm.formOpen) (needsReload ? reloadButton : recordButton).current?.focus();
    wasEditing.current = vm.formOpen;
  }, [needsReload, vm.formOpen]);

  return (
    <VStack as="section" id="control-manual-evidence" aria-labelledby="manual-evidence-heading" gap={3}>
      <HStack gap={2} wrap="wrap" justify="between" vAlign="center">
        <Heading id="manual-evidence-heading" level={3}>Manual evidence</Heading>
        {!needsReload && !vm.formOpen && (
          <Button ref={recordButton} label="Record manual evidence" onClick={vm.openForm} />
        )}
      </HStack>
      {needsReload && (
        <Banner
          status="warning"
          role="alert"
          title="The control revision changed."
          description={vm.error || "Reload the current revision, then enter the evidence again."}
          endContent={
            <Button ref={reloadButton} label="Reload control revision" variant="secondary"
              isLoading={vm.busy} onClick={() => void vm.reload()} />
          }
        />
      )}
      {!needsReload && vm.formOpen && (
        <ManualEvidenceForm busy={vm.busy} error={vm.error} onRecord={vm.record} onCancel={vm.closeForm} />
      )}
      {vm.saved && <Text as="p" role="status">Manual evidence recorded.</Text>}
      {vm.listBusy && <Spinner label="Loading manual evidence" />}
      {vm.listError && (
        <Banner
          status="error"
          role="alert"
          title="Could not load manual evidence."
          endContent={<Button label="Retry loading manual evidence" variant="secondary" onClick={() => void vm.load()} />}
        />
      )}
      {vm.page?.evidence.length ? (
        <List hasDividers aria-label="Manual evidence records">
          {vm.page.evidence.map((item) => (
            <ListItem key={item.id} label={item.title} description={(
              <VStack gap={1}>
                <Text type="supporting">Control revision {item.controlRevision}</Text>
                <ReferenceOnly />
                <Text type="supporting">
                  Evidence date <CalendarDate value={item.evidenceOn} />
                  {item.coversFrom && item.coversTo && (
                    <> · covers <CalendarDate value={item.coversFrom} /> – <CalendarDate value={item.coversTo} /></>
                  )}
                  {item.validUntil && <> · valid until <CalendarDate value={item.validUntil} /></>}
                </Text>
                <Text type="supporting">
                  Document reference <Code style={{ overflowWrap: "anywhere" }}>{item.documentReference}</Code>
                </Text>
                <HStack gap={2} vAlign="center" wrap="wrap">
                  <Text type="supporting">SHA-256</Text>
                  <DigestValue digest={item.documentDigest} />
                </HStack>
                <Text type="supporting">
                  Submitted by <bdi>{item.submittedByMemberId}</bdi> on <CheckTimestamp value={item.recordedAt} compact />
                </Text>
              </VStack>
            )} />
          ))}
        </List>
      ) : vm.page && <Text as="p" color="secondary">No manual evidence has been recorded.</Text>}
      {vm.page?.nextBefore && (
        <Button label="Load older manual evidence" variant="secondary" isDisabled={vm.listBusy}
          onClick={() => void vm.load(vm.page?.nextBefore)} />
      )}
    </VStack>
  );
}
