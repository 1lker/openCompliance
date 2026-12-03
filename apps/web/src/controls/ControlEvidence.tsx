import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Code } from "@astryxdesign/core/Code";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { List, ListItem } from "@astryxdesign/core/List";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Spinner } from "@astryxdesign/core/Spinner";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useLayoutEffect, useRef } from "react";
import type { WorkspaceAccess } from "../api";
import { CheckResult, CheckTimestamp } from "../WorkspaceOverview";
import type { Control } from "./transport";
import { useControlEvidence } from "./useControlEvidence";

export default function ControlEvidence({
  access,
  control,
  onAccessError,
  onReloadControl,
}: {
  access: WorkspaceAccess;
  control: Control;
  onAccessError: (failure: unknown) => boolean;
  onReloadControl: (signal: AbortSignal) => Promise<unknown>;
}) {
  const vm = useControlEvidence(access, control, onAccessError, onReloadControl);
  const linkButton = useRef<HTMLButtonElement>(null);
  const actionHeading = useRef<HTMLHeadingElement>(null);
  const previousStage = useRef(vm.stage);

  useLayoutEffect(() => {
    if (previousStage.current === vm.stage) return;
    previousStage.current = vm.stage;
    if (vm.stage === "closed") linkButton.current?.focus();
    else actionHeading.current?.focus();
  }, [vm.stage]);

  return (
    <VStack as="section" id="control-evidence" aria-labelledby="linked-evidence-heading" gap={3}>
      <HStack gap={2} wrap="wrap" justify="between" vAlign="center">
        <Heading id="linked-evidence-heading" level={3}>Linked evidence</Heading>
        {vm.stage === "closed" && <Button ref={linkButton} label="Link evidence" onClick={() => void vm.choose()} />}
      </HStack>
      {vm.saved && <Text as="p" role="status">Evidence linked.</Text>}
      {vm.stage !== "closed" && (
        <VStack as="section" aria-labelledby="link-evidence-step" gap={3}>
          <Heading id="link-evidence-step" level={4} tabIndex={-1} ref={actionHeading}>
            {vm.stage === "choose" ? "Choose a check"
              : vm.stage === "confirm" ? "Confirm linked evidence"
              : vm.stage === "stale-control" ? "Control revision changed"
              : "Check revision changed"}
          </Heading>
          {vm.stage === "choose" && (
            <>
              {vm.busy && <Spinner label="Loading check evidence" />}
              {vm.choices?.checks.length ? (
                <List hasDividers aria-label="Available checks">
                  {vm.choices.checks.map((check) => (
                    <ListItem key={check.id} label={check.title} onClick={() => void vm.inspect(check.id)} isDisabled={vm.busy}
                      description={<Text type="supporting">{check.repository} · <CheckTimestamp value={check.checkedAt} /></Text>}
                      endContent={<CheckResult status={check.status} />} />
                  ))}
                </List>
              ) : vm.choices && <Text as="p" color="secondary">No checks available to link.</Text>}
              {vm.choices?.nextCursor && (
                <Button label="Load older checks" variant="secondary" isDisabled={vm.busy} onClick={() => void vm.choose(vm.choices?.nextCursor)} />
              )}
              {!vm.choices && vm.error && <Button label="Retry loading checks" variant="secondary" onClick={() => void vm.choose()} />}
            </>
          )}
          {vm.stage === "confirm" && vm.preview && (
            <>
              <MetadataList label={{ position: "top" }}>
                <MetadataListItem label="Check">{vm.preview.title}</MetadataListItem>
                <MetadataListItem label="Repository"><Code>{vm.preview.repository}</Code></MetadataListItem>
                <MetadataListItem label="Check result"><CheckResult status={vm.preview.status} /></MetadataListItem>
                <MetadataListItem label="Checked"><CheckTimestamp value={vm.preview.checkedAt} /></MetadataListItem>
                <MetadataListItem label="Evidence digest"><Code style={{ overflowWrap: "anywhere" }}>{vm.preview.digest}</Code></MetadataListItem>
                <MetadataListItem label="Control revision">{control.revision}</MetadataListItem>
              </MetadataList>
              <Button label="Confirm link" isLoading={vm.busy} isDisabled={vm.busy} onClick={() => void vm.attach()} />
            </>
          )}
          {vm.stage === "stale-evidence" && (
            <Banner status="warning" role="alert" title="The check changed before it could be linked."
              endContent={<Button label="Choose evidence again" variant="secondary" onClick={() => void vm.choose()} />} />
          )}
          {vm.stage === "stale-control" && (
            <Banner status="warning" role="alert" title="Reload the current control revision before choosing evidence again."
              endContent={<Button label="Reload control revision" variant="secondary" isLoading={vm.busy} isDisabled={vm.busy} onClick={() => void vm.reloadControl()} />} />
          )}
          {vm.error && <Banner status="error" role="alert" title={vm.error} />}
          <Button label="Cancel link" variant="ghost" isDisabled={vm.stage === "confirm" && vm.busy} onClick={vm.close} />
        </VStack>
      )}
      {vm.listBusy && <Spinner label="Loading linked evidence" />}
      {vm.listError && (
        <Banner status="error" role="alert" title="Could not load linked evidence."
          endContent={<Button label="Retry loading links" variant="secondary" onClick={() => void vm.loadLinks()} />} />
      )}
      {vm.page?.links.length ? (
        <List hasDividers aria-label="Evidence linked to this control">
          {vm.page.links.map((link) => (
            <ListItem key={link.id} label={link.checkTitle} description={(
              <VStack gap={1}>
                <Text type="supporting">Control revision {link.controlRevision}</Text>
                <Text type="supporting">Checked <CheckTimestamp value={link.checkedAt} /></Text>
                <Code style={{ overflowWrap: "anywhere" }}>{link.evidenceRevisionDigest}</Code>
              </VStack>
            )} endContent={<CheckResult status={link.result} />} />
          ))}
        </List>
      ) : vm.page && <Text as="p" color="secondary">No evidence has been linked.</Text>}
      {vm.page?.nextBefore && (
        <Button label="Load older links" variant="secondary" isDisabled={vm.listBusy} onClick={() => void vm.loadLinks(vm.page?.nextBefore)} />
      )}
    </VStack>
  );
}
