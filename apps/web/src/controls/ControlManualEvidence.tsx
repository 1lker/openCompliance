import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Code } from "@astryxdesign/core/Code";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { useEffect, useLayoutEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { MemberPerson } from "../people/useMemberPeople";
import { REGISTER_PAGE_SIZE } from "../shared/limits";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { DateText } from "../ui/DateText";
import { formatDate } from "../ui/format";
import { Identifier } from "../ui/Identifier";
import {
  Facts,
  InlineFacts,
  ListRow,
  MachineText,
  PageFailure,
  RecordPages,
  Region,
  Rows,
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
          subtitle={`${control.title} (Revision ${control.revision})`}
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
              {item.documentDigest && (
                <MetadataListItem label="SHA-256">
                  <Identifier value={item.documentDigest} label="SHA-256 hash" />
                </MetadataListItem>
              )}
              {item.document && (
                <>
                  <MetadataListItem label="Stored file">
                    <EvidenceFile file={item.document} canDownload />
                  </MetadataListItem>
                  <MetadataListItem label="Content type">
                    <MachineText as="span">{item.document.contentType}</MachineText>
                  </MetadataListItem>
                  <MetadataListItem label="Stored file SHA-256">
                    <Identifier value={item.document.digest} label="Stored file SHA-256 hash" />
                  </MetadataListItem>
                </>
              )}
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
          title="The control revision changed"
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
          onRetry={vm.list.retry}
        />
      )}
      {vm.page?.evidence.length ? (
        <Rows aria-label="Manual evidence records">
          {vm.page.evidence.map((item) => {
            const submitterName = item.submittedBy?.displayName ?? "Unknown member";
            const metaText = [
              submitterName,
              `Evidence date ${formatDate(item.evidenceOn)}`,
              ...(item.coversFrom && item.coversTo
                ? [`Covers ${formatDate(item.coversFrom)} – ${formatDate(item.coversTo)}`]
                : []),
              ...(item.validUntil ? [`Valid until ${formatDate(item.validUntil)}`] : []),
            ].join(", ");
            return (
              <ListRow
                key={item.id}
                title={<Text as="span">{item.title}</Text>}
                meta={(
                  <InlineFacts
                    items={[
                      submitterName,
                      <>Evidence date <DateText value={item.evidenceOn} /></>,
                      item.coversFrom && item.coversTo && (
                        <>Covers <DateText value={item.coversFrom} /> – <DateText value={item.coversTo} /></>
                      ),
                      item.validUntil && <>Valid until <DateText value={item.validUntil} /></>,
                    ]}
                  />
                )}
                metaTitle={metaText}
                activateHint="Inspect details"
                onActivate={() => setInspected(item)}
                body={(
                  <TightStack>
                    <EvidenceFile file={item.document} canDownload />
                    {item.acceptance && <EvidenceAcceptanceText acceptance={item.acceptance} />}
                  </TightStack>
                )}
              />
            );
          })}
        </Rows>
      ) : vm.page && (
        <EmptyState
          isCompact
          headingLevel={subsectionLevel}
          title="No manual evidence recorded"
          description="Reference a file kept outside Open Compliance."
        />
      )}
      <RecordPages label="Manual evidence pages" page={vm.list.page} hasMore={vm.list.hasMore}
        pageSize={REGISTER_PAGE_SIZE} itemCount={vm.page?.evidence.length ?? 0}
        isDisabled={vm.listBusy} onChange={vm.list.goTo}
        failure={vm.list.failedPage !== null && vm.list.failedPage > 1
          ? { title: "Could not load more manual evidence.", onRetry: vm.list.retry, isRetrying: vm.listBusy }
          : undefined} />
    </Region>
  );
}
