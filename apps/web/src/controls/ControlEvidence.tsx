import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Code } from "@astryxdesign/core/Code";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import type { WorkspaceAccess } from "../api";
import { checkSubjectText, SELF_REPORTED, SelfReportedSubject } from "../evidence/CheckSourceFacts";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { DateText } from "../ui/DateText";
import { Identifier } from "../ui/Identifier";
import {
  Actions,
  ContentStack,
  DividerRows,
  Facts,
  InlineFacts,
  InlineRow,
  Region,
  Rows,
  RowWithAction,
  TightStack,
} from "../ui/layout";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import PinnedEvidenceReceiptReader from "./PinnedEvidenceReceiptReader";
import type { Control } from "./transport";
import { useControlEvidence } from "./useControlEvidence";
import { usePinnedEvidenceReceipt } from "./usePinnedEvidenceReceipt";
import { changesControl } from "../workspace-session/capabilities";
import { useControlSectionLevel, useControlSubsectionLevel } from "./outline";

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

  const latestControlRevision = Math.max(
    currentControlRevision ?? control.revision,
    control.revision,
    ...(vm.page?.links.map((item) => item.controlRevision) ?? []),
  );

  const drawerSubtitle = vm.stage === "choose"
    ? "Choose a check"
    : vm.stage === "confirm"
      ? "Confirm linked evidence"
      : vm.stage === "stale-control"
        ? "Control revision changed"
        : "Check revision changed";

  return (
    <Region
      title="Linked evidence"
      level={sectionLevel}
      headingId="linked-evidence-heading"
      actions={changesControl(access, control) ? (
        <Button label="Link evidence" variant="secondary" onClick={() => void vm.choose()} />
      ) : undefined}
    >
      <OverlayPresence value={vm.stage !== "closed"}>
        <FormDrawer
          title="Link evidence"
          subtitle={drawerSubtitle}
          size="wide"
          onClose={vm.close}
          cancelLabel="Cancel link"
          onSubmit={vm.stage === "confirm" ? () => void vm.attach() : undefined}
          submitLabel={vm.stage === "confirm" ? "Confirm link" : undefined}
          isSubmitting={vm.stage === "confirm" && vm.busy}
          isDirty={false}
          error={vm.error || undefined}
        >
          {vm.stage === "choose" && (
            <ContentStack>
              {vm.busy && !vm.choices && (
                <RegionSkeleton label="Loading check evidence" rows={3} />
              )}
              {vm.choices?.checks.length ? (
                <Rows aria-label="Available checks">
                  {vm.choices.checks.map((check) => (
                    <ListItem
                      key={check.id}
                      label={check.title}
                      onClick={() => void vm.inspect(check.id)}
                      isDisabled={vm.busy}
                      description={(
                        <Text type="supporting">
                          {checkSubjectText(check)} · <DateText value={check.checkedAt} withTime />
                        </Text>
                      )}
                      endContent={<CheckResultBadge result={check.status} />}
                    />
                  ))}
                </Rows>
              ) : vm.choices && <Text as="p" color="secondary">No checks available to link.</Text>}
              {vm.choices?.nextCursor && (
                <Actions>
                  <Button
                    label="Load older checks"
                    variant="secondary"
                    isDisabled={vm.busy}
                    onClick={() => void vm.choose(vm.choices?.nextCursor)}
                  />
                </Actions>
              )}
              {!vm.choices && vm.error && (
                <Actions>
                  <Button
                    label="Retry"
                    variant="secondary"
                    onClick={() => void vm.choose()}
                  />
                </Actions>
              )}
            </ContentStack>
          )}
          {vm.stage === "confirm" && vm.preview && (
            <Facts placement="stack">
              <MetadataListItem label="Check">{vm.preview.title}</MetadataListItem>
              {vm.preview.selfReported ? (
                <SelfReportedSubject subject={vm.preview.repository} source={vm.preview.selfReported} />
              ) : (
                <MetadataListItem label="Repository">
                  <Code size="inherit">
                    <bdi><BreakAtSeparators value={vm.preview.repository} /></bdi>
                  </Code>
                </MetadataListItem>
              )}
              <MetadataListItem label="Check result">
                <CheckResultBadge result={vm.preview.status} />
              </MetadataListItem>
              <MetadataListItem label="Checked">
                <DateText value={vm.preview.checkedAt} withTime />
              </MetadataListItem>
              <MetadataListItem label="Revision fingerprint">
                <Identifier value={vm.preview.digest} label="revision fingerprint" />
              </MetadataListItem>
              <MetadataListItem label="Control revision">{control.revision}</MetadataListItem>
            </Facts>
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
                  isLoading={vm.busy}
                  isDisabled={vm.busy}
                  onClick={() => void vm.reloadControl()}
                />
              )}
            />
          )}
        </FormDrawer>
      </OverlayPresence>

      {vm.listBusy && !vm.page && (
        <RegionSkeleton label="Loading linked evidence" rows={2} />
      )}
      {vm.listError && (
        <Banner
          status="error"
          role="alert"
          title="Could not load linked evidence."
          endContent={(
            <Button
              label="Retry"
              variant="secondary"
              onClick={() => void vm.loadLinks()}
            />
          )}
        />
      )}
      {vm.page?.links.length ? (
        <DividerRows aria-label="Evidence linked to this control">
          {vm.page.links.map((link) => {
            const linkCaptionId = `control-evidence-link-${link.id}`;
            return (
              <RowWithAction
                key={link.id}
                summary={(
                  <TightStack>
                    <InlineRow>
                      <Text id={linkCaptionId} weight="semibold">
                        {link.checkTitle}
                      </Text>
                      <CheckResultBadge result={link.result} />
                    </InlineRow>
                    <InlineFacts
                      items={[
                        `Control revision ${link.controlRevision}`,
                        link.controlRevision < latestControlRevision && `Historic control revision · Current revision ${latestControlRevision}`,
                        <>Checked <DateText value={link.checkedAt} withTime /></>,
                        link.selfReported && SELF_REPORTED,
                      ]}
                    />
                  </TightStack>
                )}
                action={(
                  <Button
                    label="Inspect receipt"
                    aria-describedby={linkCaptionId}
                    variant="ghost"
                    onClick={() => void receipt.openReceipt(link)}
                  />
                )}
              />
            );
          })}
        </DividerRows>
      ) : vm.page && (
        <EmptyState
          isCompact
          headingLevel={subsectionLevel}
          title="No evidence has been linked."
          description="Link a retained check snapshot to pin its result to this control revision."
        />
      )}
      {vm.page?.nextBefore && (
        <Actions>
          <Button
            label="Load older links"
            variant="secondary"
            isDisabled={vm.listBusy}
            onClick={() => void vm.loadLinks(vm.page?.nextBefore)}
          />
        </Actions>
      )}
      <PinnedEvidenceReceiptReader
        state={receipt.state}
        viewedControlRevision={historicControlRevision ?? control.revision}
        latestControlRevision={latestControlRevision}
        onRetry={receipt.retryReceipt}
        onClose={receipt.closeReceipt}
      />
    </Region>
  );
}
