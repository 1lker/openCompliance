import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Code } from "@astryxdesign/core/Code";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { HStack } from "@astryxdesign/core/HStack";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useLayoutEffect, useRef } from "react";
import type { WorkspaceAccess } from "../api";
import { MemberPerson } from "../people/useMemberPeople";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { Fact } from "../ui/Fact";
import { Identifier } from "../ui/Identifier";
import { Panel } from "../ui/Panel";
import { Region } from "../ui/Region";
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
}: {
  access: WorkspaceAccess;
  control: Control;
  needsReload: boolean;
  onAccessError: (failure: unknown) => boolean;
  onStaleControl: () => void;
  onReloadControl: (signal: AbortSignal) => Promise<unknown>;
}) {
  const sectionLevel = useControlSectionLevel();
  const subsectionLevel = useControlSubsectionLevel();
  const vm = useControlManualEvidence(access, control, needsReload, onAccessError, onStaleControl, onReloadControl);
  const recordButton = useRef<HTMLButtonElement>(null);
  const reloadButton = useRef<HTMLButtonElement>(null);
  const wasEditing = useRef(false);

  useLayoutEffect(() => {
    if (wasEditing.current && !vm.formOpen) (needsReload ? reloadButton : recordButton).current?.focus();
    wasEditing.current = vm.formOpen;
  }, [needsReload, vm.formOpen]);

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
      {!needsReload && vm.formOpen && (
        <ManualEvidenceForm
          subtitle={`${control.title} · Revision ${control.revision}`}
          busy={vm.busy}
          error={vm.error}
          onRecord={vm.record}
          onCancel={vm.closeForm}
        />
      )}
      {vm.listBusy && !vm.page && (
        <Panel layout="rows" aria-busy>
          {[0, 1].map((row) => (
            <VStack key={row} gap={1.5}>
              <Skeleton height="var(--spacing-5)" width="50%" />
              <Skeleton height="var(--spacing-4)" width="70%" />
            </VStack>
          ))}
        </Panel>
      )}
      {vm.listError && (
        <Banner
          status="error"
          role="alert"
          title="Could not load manual evidence."
          endContent={<Button label="Retry" variant="secondary" onClick={() => void vm.load()} />}
        />
      )}
      {vm.page?.evidence.length ? (
        <Panel as="ul" layout="rows" aria-label="Manual evidence records">
          {vm.page.evidence.map((item) => (
            <li key={item.id}>
              <VStack gap={1.5}>
                <HStack gap={2} wrap="wrap" vAlign="center">
                  <Text weight="semibold">{item.title}</Text>
                  <EvidenceFile file={item.document} canDownload />
                </HStack>
                <HStack gap={2} wrap="wrap" vAlign="center">
                  <MemberPerson person={item.submittedBy} secondary="Submitted by" inline />
                  <Text type="supporting" color="secondary" className="oc-facts-line">
                    <Fact>Control revision {item.controlRevision}</Fact>
                    <Fact><EvidenceDates evidence={item} /></Fact>
                  </Text>
                </HStack>
                <HStack gap={3} wrap="wrap" vAlign="center">
                  <Text type="supporting">
                    Document reference{" "}
                    <Code size="inherit" className="oc-break-at-separators">
                      <BreakAtSeparators value={item.documentReference} />
                    </Code>
                  </Text>
                  <HStack gap={1} vAlign="center" wrap="wrap">
                    <Text type="supporting">SHA-256</Text>
                    <Identifier value={item.documentDigest} label="SHA-256 hash" />
                  </HStack>
                  <EvidenceAcceptanceText acceptance={item.acceptance} />
                </HStack>
              </VStack>
            </li>
          ))}
        </Panel>
      ) : vm.page && (
        <EmptyState
          isCompact
          headingLevel={subsectionLevel}
          title="No manual evidence has been recorded."
          description="Record a custodian document reference and SHA-256 checksum for this control."
        />
      )}
      {vm.page?.nextBefore && (
        <HStack>
          <Button label="Load older manual evidence" variant="secondary" isDisabled={vm.listBusy}
            onClick={() => void vm.load(vm.page?.nextBefore)} />
        </HStack>
      )}
    </Region>
  );
}
