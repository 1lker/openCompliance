import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Code } from "@astryxdesign/core/Code";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { List, ListItem } from "@astryxdesign/core/List";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { Text } from "@astryxdesign/core/Text";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { VStack } from "@astryxdesign/core/VStack";
import { useLayoutEffect, useRef } from "react";
import type { WorkspaceAccess } from "../api";
import { packHref } from "../framework-packs/pack-display";
import { DateText } from "../ui/DateText";
import { Mark } from "../ui/marks/Mark";
import { Region } from "../ui/Region";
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
    <HStack gap={2} wrap="wrap" vAlign="center">
      <Code>{requirementIdentifier}</Code>
      <Text>{requirementTitle}</Text>
    </HStack>
  );
  return (
    <ListItem
      label={<Mark kind="framework" id={framework} inline>{packName}</Mark>}
      description={(
        <VStack gap={1}>
          {packActive
            ? <Link href={packHref({ origin, framework, edition }, requirementIdentifier)} hasUnderline>{name}</Link>
            : name}
          <Text type="supporting" color="secondary">
            {origin === "custom" ? "Custom pack · " : ""}Edition {edition}
            {!packActive ? " · Pack not active" : ""}
            {" · "}Control revision {requirement.controlRevision} · Mapped <DateText value={requirement.mappedAt} />
          </Text>
        </VStack>
      )}
    />
  );
}

function CitationRow({ reference }: { reference: FrameworkReference }) {
  return (
    <ListItem
      label={frameworkLabels[reference.framework]}
      description={(
        <VStack gap={1}>
          <HStack gap={2} wrap="wrap" vAlign="center">
            <Code>{reference.referenceCode}</Code>
          </HStack>
          <Text type="supporting" color="secondary">
            Edition {reference.edition} · Control revision {reference.controlRevision} · Mapped <DateText value={reference.mappedAt} />
          </Text>
        </VStack>
      )}
    />
  );
}

function ReferencesPending() {
  return (
    <VStack gap={2} aria-busy="true">
      <VisuallyHidden role="status">Loading framework references</VisuallyHidden>
      <VStack gap={2} aria-hidden="true">
        {["min(60%, 16rem)", "min(50%, 13rem)"].map((width) => (
          <VStack key={width} gap={1}>
            <Skeleton width={width} height="var(--spacing-4)" radius={1} />
            <Skeleton width="min(80%, 24rem)" height="var(--spacing-3)" radius={1} />
          </VStack>
        ))}
      </VStack>
    </VStack>
  );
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

  useLayoutEffect(() => {
    if (hadForm.current && !vm.formOpen) (needsReload ? reloadButton : addButton).current?.focus();
    hadForm.current = vm.formOpen;
  }, [needsReload, vm.formOpen]);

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
      {!needsReload && vm.formOpen && (
        <FrameworkReferenceForm revision={control.revision} busy={vm.busy} error={vm.error}
          onSave={vm.save} onCancel={vm.closeForm} />
      )}
      {(listBusy || mapped.state.status === "loading") && listed === 0 && <ReferencesPending />}
      {mapped.state.status === "error" && (
        <Banner status="error" role="alert" title="Could not load framework requirements."
          endContent={<Button label="Retry" variant="secondary" onClick={mapped.retry} />} />
      )}
      {vm.listStatus === "error" && (
        <Banner status="error" role="alert" title={nextBefore ? "Could not load older framework references." : "Could not load framework references."}
          endContent={<Button label="Retry" variant="secondary"
            isDisabled={vm.busy || vm.formOpen} onClick={() => void vm.load(nextBefore)} />} />
      )}
      {listed > 0 ? (
        <List hasDividers edge="flush" aria-label="Control framework references">
          {requirements.map((requirement) => (
            <RequirementRow key={requirementKey(requirement)} requirement={requirement} />
          ))}
          {citations.map((reference) => <CitationRow key={reference.id} reference={reference} />)}
        </List>
      ) : vm.page && mapped.state.status === "ready" && (
        <EmptyState
          isCompact
          headingLevel={subsectionLevel}
          title="No framework references recorded"
          description="Map requirements from Frameworks or add a citation for this control."
        />
      )}
      {nextBefore && vm.listStatus !== "error" && (
        <VStack hAlign="start">
          <Button label="Load older framework references" variant="secondary" isLoading={listBusy}
            isDisabled={vm.busy || vm.formOpen} onClick={() => void vm.load(nextBefore)} />
        </VStack>
      )}
    </Region>
  );
}
