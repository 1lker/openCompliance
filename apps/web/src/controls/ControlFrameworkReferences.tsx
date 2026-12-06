import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Code } from "@astryxdesign/core/Code";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Icon } from "@astryxdesign/core/Icon";
import { Link } from "@astryxdesign/core/Link";
import { List, ListItem } from "@astryxdesign/core/List";
import { Spinner } from "@astryxdesign/core/Spinner";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useLayoutEffect, useRef } from "react";
import type { WorkspaceAccess } from "../api";
import { packHref } from "../framework-packs/pack-display";
import { DateText } from "../ui/DateText";
import { Mark } from "../ui/marks/Mark";
import { citationsWithoutRequirement } from "./controlFrameworkRows";
import { requirementKey, type ControlRequirement } from "./controlRequirementTransport";
import FrameworkReferenceForm from "./FrameworkReferenceForm";
import { frameworkLabels, type FrameworkReference } from "./frameworkReferenceTransport";
import type { Control } from "./transport";
import { useControlFrameworkReferences } from "./useControlFrameworkReferences";
import { useControlRequirements } from "./useControlRequirements";
import { MANAGE_CONTROL_REQUIRES, meets } from "../workspace-session/capabilities";
import { useControlSectionLevel } from "./outline";

function MappedFacts({ controlRevision, mappedAt }: { controlRevision: number; mappedAt: string }) {
  return (
    <Text type="supporting">
      Control revision {controlRevision} · Mapped <DateText value={mappedAt} />
    </Text>
  );
}

function RequirementRow({ requirement }: { requirement: ControlRequirement }) {
  const { origin, framework, edition, packName, packActive, requirementIdentifier, requirementTitle } = requirement;
  const name = (
    <HStack gap={2} wrap="wrap" vAlign="center">
      <Code style={{ overflowWrap: "anywhere" }}>{requirementIdentifier}</Code>
      <Text>{requirementTitle}</Text>
    </HStack>
  );
  return (
    <ListItem label={<Mark kind="framework" id={framework} inline>{packName}</Mark>} description={(
      <VStack gap={1}>
        {packActive
          ? <Link href={packHref({ origin, framework, edition }, requirementIdentifier)} hasUnderline>{name}</Link>
          : name}
        <Text type="supporting">{origin === "custom" ? "Custom pack · " : ""}Edition {edition}</Text>
        {!packActive && (
          <HStack gap={1} vAlign="center">
            <Icon icon="stop" size="sm" />
            <Text type="supporting">Pack not active</Text>
          </HStack>
        )}
        <MappedFacts controlRevision={requirement.controlRevision} mappedAt={requirement.mappedAt} />
      </VStack>
    )} />
  );
}

function CitationRow({ reference }: { reference: FrameworkReference }) {
  return (
    <ListItem label={frameworkLabels[reference.framework]} description={(
      <VStack gap={1}>
        <HStack gap={2} wrap="wrap" vAlign="center">
          <Code style={{ overflowWrap: "anywhere" }}>{reference.referenceCode}</Code>
        </HStack>
        <Text type="supporting">Edition {reference.edition}</Text>
        <MappedFacts controlRevision={reference.controlRevision} mappedAt={reference.mappedAt} />
      </VStack>
    )} />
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

  useLayoutEffect(() => {
    if (hadForm.current && !vm.formOpen) (needsReload ? reloadButton : addButton).current?.focus();
    hadForm.current = vm.formOpen;
  }, [needsReload, vm.formOpen]);

  return (
    <VStack as="section" id="control-framework-references" aria-labelledby="framework-references-heading" gap={3}>
      <HStack gap={2} wrap="wrap" justify="between" vAlign="center">
        <Heading id="framework-references-heading" level={sectionLevel}>Framework references</Heading>
        {!needsReload && vm.page && !vm.formOpen && meets(access, MANAGE_CONTROL_REQUIRES) && (
          <Button ref={addButton} label="Add framework reference" isDisabled={listBusy} onClick={vm.openForm} />
        )}
      </HStack>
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
      {(listBusy || mapped.state.status === "loading") && <Spinner label="Loading framework references" />}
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
        <List hasDividers aria-label="Control framework references">
          {requirements.map((requirement) => (
            <RequirementRow key={requirementKey(requirement)} requirement={requirement} />
          ))}
          {citations.map((reference) => <CitationRow key={reference.id} reference={reference} />)}
        </List>
      ) : vm.page && mapped.state.status === "ready" && <Text as="p" color="secondary">No framework references recorded.</Text>}
      {nextBefore && vm.listStatus !== "error" && (
        <VStack hAlign="start">
          <Button label="Load older framework references" variant="secondary" isLoading={listBusy}
            isDisabled={vm.busy || vm.formOpen} onClick={() => void vm.load(nextBefore)} />
        </VStack>
      )}
    </VStack>
  );
}
