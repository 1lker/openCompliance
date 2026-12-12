import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Code } from "@astryxdesign/core/Code";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { useEffect, useLayoutEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { MemberPerson } from "../people/useMemberPeople";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { DateText } from "../ui/DateText";
import { Identifier } from "../ui/Identifier";
import {
  Actions,
  DividerRows,
  Facts,
  InlineFacts,
  InlineRow,
  PageFailure,
  Region,
  RowWithAction,
  TightStack,
} from "../ui/layout";
import { InfoDrawer } from "../ui/overlay/InfoDrawer";
import { focusAfterClosingModals, OverlayPresence } from "../ui/overlay/OverlayPresence";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { changesControl } from "../workspace-session/capabilities";
import { EvidenceAcceptanceText, EvidenceFile } from "./ManualEvidenceDetails";
import ManualEvidenceForm from "./ManualEvidenceForm";
import type { ManualEvidence } from "./manualEvidenceTransport";
import { useControlSectionLevel, useControlSubsectionLevel } from "./outline";
import type { Control } from "./transport";
import { useControlManualEvidence } from "./useControlManualEvidence";

export default function ControlManualEvidence({
  access,
  control,
  needsReload,
  openRecordSignal = 0,
  hideWhenEmpty = false,
  onAccessError,
  onStaleControl,
  onReloadControl,
  onEvidenceChange,
}: {
  access: WorkspaceAccess;
  control: Control;
  needsReload: boolean;
  openRecordSignal?: number;
  hideWhenEmpty?: boolean;
  onAccessError: (failure: unknown) => boolean;
  onStaleControl: () => void;
  onReloadControl: (signal: AbortSignal) => Promise<unknown>;
  onEvidenceChange?: () => void;
}) {
  const sectionLevel = useControlSectionLevel();
  const subsectionLevel = useControlSubsectionLevel();
  const vm = useControlManualEvidence(access, control, needsReload, onAccessError, onStaleControl, onReloadControl, onEvidenceChange);
  const recordButton = useRef<HTMLButtonElement>(null);
  const reloadButton = useRef<HTMLButtonElement>(null);
  const wasEditing = useRef(false);
  const handledOpen = useRef(openRecordSignal);
  const [inspected, setInspected] = useState<ManualEvidence | null>(null);
  const canChange = !control.retirement && changesControl(access, control);

  const formVisible = !needsReload && canChange && vm.formOpen;
  const needsReloadRef = useRef(needsReload);
  needsReloadRef.current = needsReload;

  useEffect(() => {
    if (openRecordSignal > handledOpen.current && canChange && !needsReload) {
      handledOpen.current = openRecordSignal;
      vm.openForm();
    }
  }, [openRecordSignal, canChange, needsReload, vm]);

  useLayoutEffect(() => {
    const wasOpen = wasEditing.current;
    wasEditing.current = formVisible;
    if (wasOpen && !formVisible) {
      return focusAfterClosingModals(() => (needsReloadRef.current ? reloadButton.current : recordButton.current));
    }
  }, [formVisible]);

  const overlays = (
    <>
      <OverlayPresence value={formVisible}>
        <ManualEvidenceForm
          subtitle={`${control.title} · Revision ${control.revision}`}
          busy={vm.busy}
          error={vm.error}
          onRecord={vm.record}
          onCancel={vm.closeForm}
        />
      </OverlayPresence>
      <OverlayPresence value={inspected}>
        {(item) => (
          <InfoDrawer
            title={item.title}
            subtitle={control.title}
            isOpen
            onClose={() => setInspected(null)}
          >
            <Facts placement="peek" aria-label="Manual evidence details">
              <MetadataListItem label="Submitted by">
                <MemberPerson person={item.submittedBy} inline />
              </MetadataListItem>
              <MetadataListItem label="Evidence date">
                <DateText value={item.evidenceOn} />
              </MetadataListItem>
              {item.coversFrom && item.coversTo && (
                <MetadataListItem label="Covers">
                  <DateText value={item.coversFrom} /> – <DateText value={item.coversTo} />
                </MetadataListItem>
              )}
              {item.validUntil && (
                <MetadataListItem label="Valid until">
                  <DateText value={item.validUntil} />
                </MetadataListItem>
              )}
              <MetadataListItem label="Uploaded">
                <DateText value={item.recordedAt} withTime />
              </MetadataListItem>
              <MetadataListItem label="Control revision">Revision {item.controlRevision}</MetadataListItem>
              <MetadataListItem label="Document reference">
                <Code size="inherit">
                  <BreakAtSeparators value={item.documentReference} />
                </Code>
              </MetadataListItem>
              <MetadataListItem label="SHA-256">
                <Identifier value={item.documentDigest} label="SHA-256 hash" />
              </MetadataListItem>
            </Facts>
            {item.acceptance && <EvidenceAcceptanceText acceptance={item.acceptance} />}
          </InfoDrawer>
        )}
      </OverlayPresence>
    </>
  );

  if (hideWhenEmpty && !needsReload && !vm.listError && (!vm.page || vm.page.evidence.length === 0)) {
    return overlays;
  }

  return (
    <Region
      title="Manual evidence"
      level={sectionLevel}
      headingId="manual-evidence-heading"
      actions={!needsReload && canChange && !hideWhenEmpty ? (
        <Button ref={recordButton} label="Record manual evidence" variant="secondary" onClick={vm.openForm} />
      ) : undefined}
    >
      {overlays}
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
      {vm.listBusy && !vm.page && (
        <RegionSkeleton label="Loading manual evidence" rows={2} />
      )}
      {vm.listError && (
        <PageFailure
          kind="load"
          title="Could not load manual evidence."
          onRetry={() => void vm.load()}
        />
      )}
      {vm.page?.evidence.length ? (
        <DividerRows aria-label="Manual evidence records">
          {vm.page.evidence.map((item) => {
            const captionId = `manual-evidence-${item.id}`;
            return (
              <RowWithAction
                key={item.id}
                summary={(
                  <TightStack>
                    <InlineRow>
                      <Text id={captionId} weight="semibold">{item.title}</Text>
                      <EvidenceFile file={item.document} canDownload />
                    </InlineRow>
                    <InlineRow>
                      <MemberPerson person={item.submittedBy} inline />
                      <InlineFacts
                        items={[
                          <>Evidence date <DateText value={item.evidenceOn} /></>,
                          item.coversFrom && item.coversTo && (
                            <>Covers <DateText value={item.coversFrom} /> – <DateText value={item.coversTo} /></>
                          ),
                          item.validUntil && <>Valid until <DateText value={item.validUntil} /></>,
                        ]}
                      />
                    </InlineRow>
                    {item.acceptance && <EvidenceAcceptanceText acceptance={item.acceptance} />}
                  </TightStack>
                )}
                action={(
                  <Button
                    label="Inspect details"
                    aria-describedby={captionId}
                    variant="ghost"
                    onClick={() => setInspected(item)}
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
          title="No manual evidence recorded"
          description="Reference a file kept outside Open Compliance."
        />
      )}
      {vm.page?.nextBefore && (
        <Actions>
          <Button label="Load older manual evidence" variant="secondary" isDisabled={vm.listBusy}
            onClick={() => void vm.load(vm.page?.nextBefore)} />
        </Actions>
      )}
    </Region>
  );
}
