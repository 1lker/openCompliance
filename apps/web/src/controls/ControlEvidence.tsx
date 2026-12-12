import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Text } from "@astryxdesign/core/Text";
import { useEffect, useMemo, useRef } from "react";
import type { WorkspaceAccess } from "../api";
import { SELF_REPORTED } from "../evidence/CheckSourceFacts";
import { DateText } from "../ui/DateText";
import {
  Actions,
  DividerRows,
  InlineFacts,
  InlineRow,
  PageFailure,
  Region,
  RowWithAction,
  TightStack,
} from "../ui/layout";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { changesControl } from "../workspace-session/capabilities";
import { CheckLinkDrawer } from "./CheckLinkDrawer";
import { useControlSectionLevel, useControlSubsectionLevel } from "./outline";
import PinnedEvidenceReceiptReader from "./PinnedEvidenceReceiptReader";
import type { Control } from "./transport";
import { useControlEvidence } from "./useControlEvidence";
import { usePinnedEvidenceReceipt } from "./usePinnedEvidenceReceipt";

export default function ControlEvidence({
  access,
  control,
  currentControlRevision,
  historicControlRevision,
  refreshToken,
  openLinkSignal = 0,
  hideWhenEmpty = false,
  onAccessError,
  onReloadControl,
  onEvidenceChange,
}: {
  access: WorkspaceAccess;
  control: Control;
  currentControlRevision?: number;
  historicControlRevision?: number;
  refreshToken?: number;
  openLinkSignal?: number;
  hideWhenEmpty?: boolean;
  onAccessError: (failure: unknown) => boolean;
  onReloadControl: (signal: AbortSignal) => Promise<unknown>;
  onEvidenceChange?: () => void;
}) {
  const sectionLevel = useControlSectionLevel();
  const subsectionLevel = useControlSubsectionLevel();
  const vm = useControlEvidence(access, control, onAccessError, onReloadControl, onEvidenceChange, refreshToken);
  const receipt = usePinnedEvidenceReceipt(access, control.id, onAccessError);
  const canChange = !control.retirement && changesControl(access, control);
  const handledOpen = useRef(openLinkSignal);

  useEffect(() => {
    if (openLinkSignal > handledOpen.current && canChange) {
      handledOpen.current = openLinkSignal;
      void vm.choose();
    }
  }, [openLinkSignal, canChange, vm]);

  const linkedCheckIds = useMemo(
    () => new Set((vm.page?.links ?? []).map((link) => link.checkId)),
    [vm.page?.links],
  );

  const latestControlRevision = Math.max(
    currentControlRevision ?? control.revision,
    control.revision,
    ...(vm.page?.links.map((item) => item.controlRevision) ?? []),
  );

  const overlays = (
    <>
      <OverlayPresence value={vm.stage !== "closed"}>
        <CheckLinkDrawer
          isOpen
          subtitle={control.title}
          stage={vm.stage === "closed" ? "choose" : vm.stage}
          choices={vm.choices}
          preview={vm.preview}
          linkedCheckIds={linkedCheckIds}
          busy={vm.busy}
          loading={vm.busy}
          error={vm.error || undefined}
          onSelectCheck={(checkId) => void vm.inspect(checkId)}
          onLoadOlder={(cursor) => void vm.choose(cursor)}
          onRetryChoices={() => void vm.choose()}
          onBack={vm.back}
          onConfirm={() => void vm.attach()}
          onChooseAgain={() => void vm.choose()}
          onReloadControl={() => void vm.reloadControl()}
          onClose={vm.close}
        />
      </OverlayPresence>
      <PinnedEvidenceReceiptReader
        state={receipt.state}
        viewedControlRevision={historicControlRevision ?? control.revision}
        latestControlRevision={latestControlRevision}
        onRetry={receipt.retryReceipt}
        onClose={receipt.closeReceipt}
      />
    </>
  );

  if (hideWhenEmpty && !vm.listError && (!vm.page || vm.page.links.length === 0)) {
    return overlays;
  }

  return (
    <Region
      title="Linked checks"
      level={sectionLevel}
      headingId="linked-evidence-heading"
      actions={canChange && !hideWhenEmpty ? (
        <Button label="Link check" variant="secondary" onClick={() => void vm.choose()} />
      ) : undefined}
    >
      {overlays}

      {vm.listBusy && !vm.page && (
        <RegionSkeleton label="Loading linked checks" rows={2} />
      )}
      {vm.listError && (
        <PageFailure
          kind="load"
          title="Could not load linked checks."
          onRetry={() => void vm.loadLinks()}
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
                        <>Checked <DateText value={link.checkedAt} withTime /></>,
                        link.controlRevision < latestControlRevision && `Revision ${link.controlRevision} (current ${latestControlRevision})`,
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
          title="No linked checks"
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
    </Region>
  );
}
