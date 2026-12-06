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
import { type CSSProperties, useLayoutEffect, useRef } from "react";
import type { WorkspaceAccess } from "../api";
import { checkSubjectText, SELF_REPORTED, SelfReportedSubject } from "../evidence/CheckSourceFacts";
import { CheckTimestamp } from "../WorkspaceOverview";
import { Identifier } from "../ui/Identifier";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import PinnedEvidenceReceiptReader from "./PinnedEvidenceReceiptReader";
import type { Control } from "./transport";
import { useControlEvidence } from "./useControlEvidence";
import { usePinnedEvidenceReceipt } from "./usePinnedEvidenceReceipt";
import { changesControl } from "../workspace-session/capabilities";
import { useControlSectionLevel, useControlSubsectionLevel } from "./outline";

const receiptPanelId = "control-pinned-receipt";

const touchTarget: CSSProperties = {
  minBlockSize: "var(--spacing-11)",
  minInlineSize: "var(--spacing-11)",
};

const wrapAnywhere: CSSProperties = {
  overflowWrap: "anywhere",
  wordBreak: "break-word",
};

export default function ControlEvidence({
  access,
  control,
  currentControlRevision,
  historicControlRevision,
  onAccessError,
  onReloadControl,
}: {
  access: WorkspaceAccess;
  control: Control;
  currentControlRevision?: number;
  historicControlRevision?: number;
  onAccessError: (failure: unknown) => boolean;
  onReloadControl: (signal: AbortSignal) => Promise<unknown>;
}) {
  const sectionLevel = useControlSectionLevel();
  const subsectionLevel = useControlSubsectionLevel();
  const vm = useControlEvidence(access, control, onAccessError, onReloadControl);
  const receipt = usePinnedEvidenceReceipt(access, control.id, onAccessError);
  const sectionHeading = useRef<HTMLHeadingElement>(null);
  const linkButton = useRef<HTMLButtonElement>(null);
  const actionHeading = useRef<HTMLHeadingElement>(null);
  const receiptHeading = useRef<HTMLHeadingElement>(null);
  const triggerRefs = useRef(new Map<string, HTMLButtonElement>());
  const previousStage = useRef(vm.stage);
  const previousSelectedLinkId = useRef<string | undefined>(undefined);

  const latestControlRevision = Math.max(
    currentControlRevision ?? control.revision,
    control.revision,
    ...(vm.page?.links.map((item) => item.controlRevision) ?? []),
  );

  function setTriggerRef(linkId: string) {
    return (element: HTMLButtonElement | null) => {
      if (element) triggerRefs.current.set(linkId, element);
      else triggerRefs.current.delete(linkId);
    };
  }

  useLayoutEffect(() => {
    if (previousStage.current === vm.stage) return;
    previousStage.current = vm.stage;
    if (vm.stage === "closed") linkButton.current?.focus();
    else actionHeading.current?.focus();
  }, [vm.stage]);

  useLayoutEffect(() => {
    const previousId = previousSelectedLinkId.current;
    const currentId = receipt.selectedLinkId;
    if (previousId === currentId) return;
    previousSelectedLinkId.current = currentId;

    if (currentId !== undefined) {
      receiptHeading.current?.focus();
      return;
    }
    if (previousId !== undefined) {
      const trigger = triggerRefs.current.get(previousId);
      (trigger ?? linkButton.current ?? sectionHeading.current)?.focus();
    }
  }, [receipt.selectedLinkId]);

  function handleRetryReceipt() {
    receipt.retryReceipt();
    receiptHeading.current?.focus();
  }

  return (
    <VStack as="section" id="control-evidence" aria-labelledby="linked-evidence-heading" gap={3} style={wrapAnywhere}>
      <HStack gap={2} wrap="wrap" justify="between" vAlign="center">
        <Heading id="linked-evidence-heading" level={sectionLevel} tabIndex={-1} ref={sectionHeading}>
          Linked evidence
        </Heading>
        {vm.stage === "closed" && changesControl(access, control) && (
          <Button ref={linkButton} label="Link evidence" style={touchTarget} onClick={() => void vm.choose()} />
        )}
      </HStack>
      {vm.stage !== "closed" && (
        <VStack as="section" aria-labelledby="link-evidence-step" gap={3}>
          <Heading id="link-evidence-step" level={subsectionLevel} tabIndex={-1} ref={actionHeading}>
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
                    <ListItem
                      key={check.id}
                      label={check.title}
                      onClick={() => void vm.inspect(check.id)}
                      isDisabled={vm.busy}
                      description={(
                        <Text type="supporting">
                          {checkSubjectText(check)} · <CheckTimestamp value={check.checkedAt} />
                        </Text>
                      )}
                      endContent={<CheckResultBadge result={check.status} />}
                    />
                  ))}
                </List>
              ) : vm.choices && <Text as="p" color="secondary">No checks available to link.</Text>}
              {vm.choices?.nextCursor && (
                <Button
                  label="Load older checks"
                  variant="secondary"
                  style={touchTarget}
                  isDisabled={vm.busy}
                  onClick={() => void vm.choose(vm.choices?.nextCursor)}
                />
              )}
              {!vm.choices && vm.error && (
                <Button
                  label="Retry"
                  variant="secondary"
                  style={touchTarget}
                  onClick={() => void vm.choose()}
                />
              )}
            </>
          )}
          {vm.stage === "confirm" && vm.preview && (
            <>
              <MetadataList label={{ position: "top" }}>
                <MetadataListItem label="Check">{vm.preview.title}</MetadataListItem>
                {vm.preview.selfReported ? (
                  <SelfReportedSubject subject={vm.preview.repository} source={vm.preview.selfReported} />
                ) : (
                  <MetadataListItem label="Repository">
                    <Code style={wrapAnywhere}><bdi>{vm.preview.repository}</bdi></Code>
                  </MetadataListItem>
                )}
                <MetadataListItem label="Check result"><CheckResultBadge result={vm.preview.status} /></MetadataListItem>
                <MetadataListItem label="Checked"><CheckTimestamp value={vm.preview.checkedAt} /></MetadataListItem>
                <MetadataListItem label="Revision fingerprint">
                  <Identifier value={vm.preview.digest} label="revision fingerprint" />
                </MetadataListItem>
                <MetadataListItem label="Control revision">{control.revision}</MetadataListItem>
              </MetadataList>
              <Button
                label="Confirm link"
                style={touchTarget}
                isLoading={vm.busy}
                isDisabled={vm.busy}
                onClick={() => void vm.attach()}
              />
            </>
          )}
          {vm.stage === "stale-evidence" && (
            <Banner
              status="warning"
              role="alert"
              title="The check changed before it could be linked."
              endContent={(
                <Button
                  label="Choose evidence again"
                  variant="secondary"
                  style={touchTarget}
                  onClick={() => void vm.choose()}
                />
              )}
            />
          )}
          {vm.stage === "stale-control" && (
            <Banner
              status="warning"
              role="alert"
              title="Reload the current control revision before choosing evidence again."
              endContent={(
                <Button
                  label="Reload control revision"
                  variant="secondary"
                  style={touchTarget}
                  isLoading={vm.busy}
                  isDisabled={vm.busy}
                  onClick={() => void vm.reloadControl()}
                />
              )}
            />
          )}
          {vm.error && <Banner status="error" role="alert" title={vm.error} />}
          <Button
            label="Cancel link"
            variant="ghost"
            style={touchTarget}
            isDisabled={vm.stage === "confirm" && vm.busy}
            onClick={vm.close}
          />
        </VStack>
      )}
      {vm.listBusy && <Spinner label="Loading linked evidence" />}
      {vm.listError && (
        <Banner
          status="error"
          role="alert"
          title="Could not load linked evidence."
          endContent={(
            <Button
              label="Retry"
              variant="secondary"
              style={touchTarget}
              onClick={() => void vm.loadLinks()}
            />
          )}
        />
      )}
      {vm.page?.links.length ? (
        <List hasDividers aria-label="Evidence linked to this control">
          {vm.page.links.map((link) => {
            const isSelected = receipt.selectedLinkId === link.id;
            const linkCaptionId = `control-evidence-link-${link.id}`;
            return (
              <ListItem
                key={link.id}
                align="start"
                label={(
                  <Text id={linkCaptionId} weight="semibold" style={wrapAnywhere}>
                    {link.checkTitle}
                  </Text>
                )}
                description={(
                  <VStack gap={2} hAlign="start">
                    <VStack gap={1}>
                      <Text type="supporting">Control revision {link.controlRevision}</Text>
                      {link.controlRevision < latestControlRevision && (
                        <Text type="supporting" color="secondary">
                          Historic control revision · Current revision {latestControlRevision}
                        </Text>
                      )}
                      <Text type="supporting">
                        Checked <CheckTimestamp value={link.checkedAt} />
                        {link.selfReported ? ` · ${SELF_REPORTED}` : null}
                      </Text>
                    </VStack>
                    <Button
                      ref={setTriggerRef(link.id)}
                      label={isSelected ? "Hide receipt" : "Inspect receipt"}
                      aria-expanded={isSelected}
                      aria-controls={isSelected ? receiptPanelId : undefined}
                      aria-describedby={linkCaptionId}
                      variant="secondary"
                      style={touchTarget}
                      onClick={() => receipt.toggleReceipt(link)}
                    />
                  </VStack>
                )}
                endContent={<CheckResultBadge result={link.result} />}
              />
            );
          })}
        </List>
      ) : vm.page && <Text as="p" color="secondary">No evidence has been linked.</Text>}
      {vm.page?.nextBefore && (
        <Button
          label="Load older links"
          variant="secondary"
          style={touchTarget}
          isDisabled={vm.listBusy}
          onClick={() => void vm.loadLinks(vm.page?.nextBefore)}
        />
      )}
      {receipt.state.kind !== "closed" && (
        <PinnedEvidenceReceiptReader
          id={receiptPanelId}
          state={receipt.state}
          viewedControlRevision={historicControlRevision ?? control.revision}
          latestControlRevision={latestControlRevision}
          headingRef={receiptHeading}
          onRetry={handleRetryReceipt}
          onClose={receipt.closeReceipt}
        />
      )}
    </VStack>
  );
}
