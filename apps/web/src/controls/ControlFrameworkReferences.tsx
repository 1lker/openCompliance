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
import { CheckTimestamp } from "../WorkspaceOverview";
import MemberName from "../identifiers/MemberName";
import FrameworkReferenceForm from "./FrameworkReferenceForm";
import { frameworkLabels } from "./frameworkReferenceTransport";
import type { Control } from "./transport";
import { useControlFrameworkReferences } from "./useControlFrameworkReferences";

export default function ControlFrameworkReferences({
  access, control, needsReload, onAccessError, onStaleControl, onReloadControl,
}: {
  access: WorkspaceAccess;
  control: Control;
  needsReload: boolean;
  onAccessError: (failure: unknown) => boolean;
  onStaleControl: () => void;
  onReloadControl: (signal: AbortSignal) => Promise<unknown>;
}) {
  const vm = useControlFrameworkReferences(access, control, needsReload, onAccessError, onStaleControl, onReloadControl);
  const addButton = useRef<HTMLButtonElement>(null);
  const reloadButton = useRef<HTMLButtonElement>(null);
  const hadForm = useRef(false);
  const listBusy = vm.listStatus === "loading";
  const nextBefore = vm.page?.nextBefore ?? null;

  useLayoutEffect(() => {
    if (hadForm.current && !vm.formOpen) (needsReload ? reloadButton : addButton).current?.focus();
    hadForm.current = vm.formOpen;
  }, [needsReload, vm.formOpen]);

  return (
    <VStack as="section" id="control-framework-references" aria-labelledby="framework-references-heading" gap={3}>
      <HStack gap={2} wrap="wrap" justify="between" vAlign="center">
        <Heading id="framework-references-heading" level={3}>Framework references</Heading>
        {!needsReload && vm.page && !vm.formOpen && (
          <Button ref={addButton} label="Add reference" isDisabled={listBusy} onClick={vm.openForm} />
        )}
      </HStack>
      {needsReload && (
        <Banner status="warning" role="alert" title="The control revision changed."
          description={vm.error || "Reload the current revision, then enter the reference again."}
          endContent={<Button ref={reloadButton} label="Reload control revision" variant="secondary"
            isLoading={vm.busy} isDisabled={listBusy} onClick={() => void vm.reload()} />} />
      )}
      {!needsReload && vm.formOpen && (
        <FrameworkReferenceForm revision={control.revision} busy={vm.busy} error={vm.error}
          onSave={vm.save} onCancel={vm.closeForm} />
      )}
      {vm.confirmation && <Text as="p" role="status">{vm.confirmation}</Text>}
      {listBusy && <Spinner label="Loading framework references" />}
      {vm.listStatus === "error" && (
        <Banner status="error" role="alert" title={nextBefore ? "Could not load older framework references." : "Could not load framework references."}
          endContent={<Button label="Retry loading framework references" variant="secondary"
            isDisabled={vm.busy || vm.formOpen} onClick={() => void vm.load(nextBefore)} />} />
      )}
      {vm.page?.references.length ? (
        <List hasDividers aria-label="Control framework references">
          {vm.page.references.map((reference) => (
            <ListItem key={reference.id} label={frameworkLabels[reference.framework]} description={(
              <VStack gap={1}>
                <HStack wrap="wrap" gap={3}>
                  <Text type="supporting">Edition {reference.edition}</Text>
                  <Text type="supporting">Reference code <Code style={{ overflowWrap: "anywhere" }}>{reference.referenceCode}</Code></Text>
                </HStack>
                <Text type="supporting">Control revision {reference.controlRevision}</Text>
                <Text type="supporting">
                  Mapped by <MemberName memberId={reference.mappedByMemberId} /> on <CheckTimestamp value={reference.mappedAt} compact />
                </Text>
              </VStack>
            )} />
          ))}
        </List>
      ) : vm.page && <Text as="p" color="secondary">No framework references recorded.</Text>}
      {nextBefore && vm.listStatus !== "error" && (
        <VStack hAlign="start">
          <Button label="Load older framework references" variant="secondary" isLoading={listBusy}
            isDisabled={vm.busy || vm.formOpen} onClick={() => void vm.load(nextBefore)} />
        </VStack>
      )}
    </VStack>
  );
}
