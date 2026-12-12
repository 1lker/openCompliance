import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Code } from "@astryxdesign/core/Code";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Text } from "@astryxdesign/core/Text";
import { useLayoutEffect, useRef } from "react";
import type { WorkspaceAccess } from "../api";
import { MemberPerson } from "../people/useMemberPeople";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { Identifier } from "../ui/Identifier";
import { Actions, DividerRows, InlineFacts, InlineRow, PageFailure, Region, TightStack } from "../ui/layout";
import { focusAfterClosingModals, OverlayPresence } from "../ui/overlay/OverlayPresence";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { EvidenceAcceptanceText, EvidenceDates, EvidenceFile } from "./ManualEvidenceDetails";
import ManualEvidenceForm from "./ManualEvidenceForm";
import type { Control } from "./transport";
import { useControlManualEvidence } from "./useControlManualEvidence";
import { changesControl } from "../workspace-session/capabilities";
import { useControlSectionLevel, useControlSubsectionLevel } from "./outline";

export default function ControlManualEvidence({
  access,
  control,
  needsReload,
  onAccessError,
  onStaleControl,
  onReloadControl,
  onEvidenceChange,
}: {
  access: WorkspaceAccess;
  control: Control;
  needsReload: boolean;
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

  const formVisible = !needsReload && vm.formOpen;
  const needsReloadRef = useRef(needsReload);
  needsReloadRef.current = needsReload;

  useLayoutEffect(() => {
    const wasOpen = wasEditing.current;
    wasEditing.current = formVisible;
    if (wasOpen && !formVisible) {
      return focusAfterClosingModals(() => (needsReloadRef.current ? reloadButton.current : recordButton.current));
    }
  }, [formVisible]);

  return (
    <Region
      title="Manual evidence"
      level={sectionLevel}
      headingId="manual-evidence-heading"
      actions={!needsReload && changesControl(access, control) ? (
        <Button ref={recordButton} label="Record manual evidence" variant="secondary" onClick={vm.openForm} />
      ) : undefined}
    >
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
      <OverlayPresence value={formVisible}>
        <ManualEvidenceForm
          subtitle={`${control.title} · Revision ${control.revision}`}
          busy={vm.busy}
          error={vm.error}
          onRecord={vm.record}
          onCancel={vm.closeForm}
        />
      </OverlayPresence>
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
          {vm.page.evidence.map((item) => (
            <TightStack key={item.id}>
              <InlineRow>
                <Text weight="semibold">{item.title}</Text>
                <EvidenceFile file={item.document} canDownload />
              </InlineRow>
              <InlineRow>
                <MemberPerson person={item.submittedBy} secondary="Submitted by" inline />
                <InlineFacts
                  separator="space"
                  items={[
                    <Text key="rev" as="span" type="supporting">Control revision {item.controlRevision}</Text>,
                    <EvidenceDates key="dates" evidence={item} />,
                  ]}
                />
              </InlineRow>
              <InlineRow>
                <Text type="supporting">
                  Document reference{" "}
                  <Code size="inherit">
                    <BreakAtSeparators value={item.documentReference} />
                  </Code>
                </Text>
                {item.documentDigest && (
                  <InlineRow>
                    <Text type="supporting">SHA-256</Text>
                    <Identifier value={item.documentDigest} label="SHA-256 hash" />
                  </InlineRow>
                )}
                <EvidenceAcceptanceText acceptance={item.acceptance} />
              </InlineRow>
            </TightStack>
          ))}
        </DividerRows>
      ) : vm.page && (
        <EmptyState
          isCompact
          headingLevel={subsectionLevel}
          title="No manual evidence has been recorded."
          description="Reference a file kept outside Open Compliance. To store the file here, pin a document below."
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
