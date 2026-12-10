import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Code } from "@astryxdesign/core/Code";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { ListItem } from "@astryxdesign/core/List";
import { Text } from "@astryxdesign/core/Text";
import { useLayoutEffect, useRef } from "react";
import type { WorkspaceAccess } from "../api";
import { packHref } from "../framework-packs/pack-display";
import { DateText } from "../ui/DateText";
import { Actions, InlineRow, PageFailure, Region, Rows, TightStack } from "../ui/layout";
import { Mark } from "../ui/marks/Mark";
import { focusAfterClosingModals, OverlayPresence } from "../ui/overlay/OverlayPresence";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { MANAGE_CONTROL_REQUIRES, meets } from "../workspace-session/capabilities";
import { citationsWithoutRequirement } from "./controlFrameworkRows";
import { requirementKey, type ControlRequirement } from "./controlRequirementTransport";
import FrameworkReferenceForm from "./FrameworkReferenceForm";
import { frameworkLabels, type FrameworkReference } from "./frameworkReferenceTransport";
import { useControlSectionLevel, useControlSubsectionLevel } from "./outline";
import type { Control } from "./transport";
import { useControlFrameworkReferences } from "./useControlFrameworkReferences";
import { useControlRequirements } from "./useControlRequirements";

function RequirementRow({ requirement }: { requirement: ControlRequirement }) {
  const { origin, framework, edition, packName, packActive, requirementIdentifier, requirementTitle } = requirement;
  const name = (
    <InlineRow>
      <Code>{requirementIdentifier}</Code>
      <Text>{requirementTitle}</Text>
    </InlineRow>
  );
  return (
    <ListItem
      label={<Mark kind="framework" id={framework} inline>{packName}</Mark>}
      description={(
        <TightStack>
          {packActive
            ? <Link href={packHref({ origin, framework, edition }, requirementIdentifier)} hasUnderline>{name}</Link>
            : name}
          <Text type="supporting" color="secondary">
            {origin === "custom" ? "Custom pack · " : ""}Edition {edition}
            {!packActive ? " · Pack not active" : ""}
            {" · "}Control revision {requirement.controlRevision} · Mapped <DateText value={requirement.mappedAt} />
          </Text>
        </TightStack>
      )}
    />
  );
}

function CitationRow({ reference }: { reference: FrameworkReference }) {
  return (
    <ListItem
      label={frameworkLabels[reference.framework]}
      description={(
        <TightStack>
          <InlineRow>
            <Code>{reference.referenceCode}</Code>
          </InlineRow>
          <Text type="supporting" color="secondary">
            Edition {reference.edition} · Control revision {reference.controlRevision} · Mapped <DateText value={reference.mappedAt} />
          </Text>
        </TightStack>
      )}
    />
  );
}

function ReferencesPending() {
  return <RegionSkeleton label="Loading framework references" rows={2} />;
}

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
  const sectionLevel = useControlSectionLevel();
  const subsectionLevel = useControlSubsectionLevel();
  const vm = useControlFrameworkReferences(access, control, needsReload, onAccessError, onStaleControl, onReloadControl);
  const mapped = useControlRequirements(access, control.id, onAccessError);
  const requirements = mapped.state.status === "ready" ? mapped.state.requirements : [];
  const citations = citationsWithoutRequirement(vm.page?.references ?? [], requirements);
  const listed = requirements.length + citations.length;
  const addButton = useRef<HTMLButtonElement>(null);
  const reloadButton = useRef<HTMLButtonElement>(null);
  const hadForm = useRef(false);
  const listBusy = vm.listStatus === "loading";
  const nextBefore = vm.page?.nextBefore ?? null;
  const canAdd = !needsReload && Boolean(vm.page) && meets(access, MANAGE_CONTROL_REQUIRES);

  const formVisible = !needsReload && vm.formOpen;
  const needsReloadRef = useRef(needsReload);
  needsReloadRef.current = needsReload;

  useLayoutEffect(() => {
    const wasOpen = hadForm.current;
    hadForm.current = formVisible;
    if (wasOpen && !formVisible) {
      return focusAfterClosingModals(() => (needsReloadRef.current ? reloadButton.current : addButton.current));
    }
  }, [formVisible]);

  return (
    <Region
      title="Framework references"
      level={sectionLevel}
      headingId="framework-references-heading"
      actions={canAdd ? (
        <Button
          ref={addButton}
          label="Add framework reference"
          variant="secondary"
          isDisabled={listBusy || vm.formOpen}
          onClick={vm.openForm}
        />
      ) : undefined}
    >
      {needsReload && (
        <Banner status="warning" role="alert" title="The control revision changed."
          description={vm.error || "Reload the current revision, then enter the reference again."}
          endContent={<Button ref={reloadButton} label="Reload control revision" variant="secondary"
            isLoading={vm.busy} isDisabled={listBusy} onClick={() => void vm.reload()} />} />
      )}
      <OverlayPresence value={formVisible}>
        <FrameworkReferenceForm revision={control.revision} busy={vm.busy} error={vm.error}
          onSave={vm.save} onCancel={vm.closeForm} />
      </OverlayPresence>
      {(listBusy || mapped.state.status === "loading") && listed === 0 && <ReferencesPending />}
      {mapped.state.status === "error" && (
        <PageFailure
          kind="load"
          title="Could not load framework requirements."
          onRetry={mapped.retry}
        />
      )}
      {vm.listStatus === "error" && (
        <PageFailure
          kind="load"
          title={nextBefore ? "Could not load older framework references." : "Could not load framework references."}
          action={(
            <Button
              label="Retry"
              variant="secondary"
              isDisabled={vm.busy || vm.formOpen}
              onClick={() => void vm.load(nextBefore)}
            />
          )}
        />
      )}
      {listed > 0 ? (
        <Rows aria-label="Control framework references">
          {requirements.map((requirement) => (
            <RequirementRow key={requirementKey(requirement)} requirement={requirement} />
          ))}
          {citations.map((reference) => <CitationRow key={reference.id} reference={reference} />)}
        </Rows>
      ) : vm.page && mapped.state.status === "ready" && (
        <EmptyState
          isCompact
          headingLevel={subsectionLevel}
          title="No framework references recorded"
          description="Map requirements from Frameworks or add a citation for this control."
        />
      )}
      {nextBefore && vm.listStatus !== "error" && (
        <Actions>
          <Button label="Load older framework references" variant="secondary" isLoading={listBusy}
            isDisabled={vm.busy || vm.formOpen} onClick={() => void vm.load(nextBefore)} />
        </Actions>
      )}
    </Region>
  );
}
