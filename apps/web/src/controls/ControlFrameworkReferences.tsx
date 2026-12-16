import { Banner } from "@astryxdesign/core/Banner";
import { frameworkGroup } from "../framework-packs/frameworkFamilies";
import { Button } from "@astryxdesign/core/Button";
import { DropdownMenu, DropdownMenuItem } from "@astryxdesign/core/DropdownMenu";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { useQueryClient } from "@tanstack/react-query";
import { useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { packHref } from "../framework-packs/pack-display";
import { invalidatePackReads } from "../framework-packs/queries";
import { mapControl, unmapControl, type PackKey } from "../framework-packs/transport";
import { ApiError, apiErrorCode, isAuthError } from "../shared/apiError";
import { REGISTER_PAGE_SIZE } from "../shared/limits";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { formatDate } from "../ui/format";
import {
  ContentStack,
  EmptyState,
  Facts,
  InlineFacts,
  InlineRow,
  ListRow,
  PageFailure,
  RecordPages,
  Region,
  RequirementCode,
  Rows,
  TightStack,
} from "../ui/layout";
import { Mark } from "../ui/marks/Mark";
import { InfoDrawer } from "../ui/overlay/InfoDrawer";
import { focusAfterClosingModals, OverlayPresence } from "../ui/overlay/OverlayPresence";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { MANAGE_CONTROL_REQUIRES, meets } from "../workspace-session/capabilities";
import { citationsWithoutRequirement } from "./controlFrameworkRows";
import { requirementKey, type ControlRequirement } from "./controlRequirementTransport";
import FrameworkReferenceForm from "./FrameworkReferenceForm";
import { frameworkLabels, type FrameworkCitation, type FrameworkReference } from "./frameworkReferenceTransport";
import MapRequirementDrawer from "./MapRequirementDrawer";
import { useControlSectionLevel, useControlSubsectionLevel } from "./outline";
import type { Control } from "./transport";
import { useControlFrameworkReferences } from "./useControlFrameworkReferences";
import { useControlRequirements } from "./useControlRequirements";

const frameworkMarkIds: Record<FrameworkCitation["framework"], string> = {
  soc2: "aicpa-soc2-security",
  iso27001: "iso-iec-27001",
  nist_csf: "nist-csf",
  cis_controls: "cis-controls",
};

type RequirementGroup = {
  key: string;
  framework: string;
  packName: string;
  edition: string;
  origin: ControlRequirement["origin"];
  items: ControlRequirement[];
};

function groupRequirements(requirements: readonly ControlRequirement[]): RequirementGroup[] {
  const groups = new Map<string, RequirementGroup>();
  for (const requirement of requirements) {
    // A framework shipped in parts (SOC 2) is one group under its family's name.
    const framework = requirement.origin === "shipped"
      ? frameworkGroup(requirement.framework, requirement.packName)
      : { key: requirement.framework, name: requirement.packName };
    const key = `${requirement.origin}:${framework.key}:${requirement.edition}`;
    const existing = groups.get(key);
    if (existing) {
      existing.items.push(requirement);
    } else {
      groups.set(key, {
        key,
        framework: requirement.framework,
        packName: framework.name,
        edition: requirement.edition,
        origin: requirement.origin,
        items: [requirement],
      });
    }
  }
  return [...groups.values()];
}

function RequirementRow({
  requirement,
  canUnmap,
  busy,
  onInspect,
  onUnmap,
}: {
  requirement: ControlRequirement;
  canUnmap: boolean;
  busy: boolean;
  onInspect: (requirement: ControlRequirement) => void;
  onUnmap: (requirement: ControlRequirement) => void;
}) {
  const { origin, framework, edition, packActive, requirementIdentifier, requirementTitle } = requirement;
  const href = packHref({ origin, framework, edition }, requirementIdentifier);
  const metaText = [
    ...(origin === "custom" ? ["Custom pack"] : []),
    ...(!packActive ? ["Pack not active"] : []),
    `Mapped ${formatDate(requirement.mappedAt)}`,
  ].join(", ");
  return (
    <ListRow
      title={(
        <>
          <RequirementCode>{requirementIdentifier}</RequirementCode>{" "}
          <Text as="span">{requirementTitle}</Text>
        </>
      )}
      meta={(
        <InlineFacts
          items={[
            origin === "custom" && "Custom pack",
            !packActive && "Pack not active",
            <>Mapped <DateText value={requirement.mappedAt} /></>,
          ]}
        />
      )}
      metaTitle={metaText}
      href={packActive ? href : undefined}
      onActivate={packActive ? () => onInspect(requirement) : undefined}
      menu={canUnmap && packActive && !requirement.superseded ? (
        <Button
          label="Unmap"
          variant="ghost"
          aria-label={`Unmap ${requirementIdentifier}`}
          isDisabled={busy}
          onClick={() => onUnmap(requirement)}
        />
      ) : undefined}
    />
  );
}

function CitationRow({
  reference,
  canRemove,
  busy,
  onRemove,
}: {
  reference: FrameworkReference;
  canRemove: boolean;
  busy: boolean;
  onRemove: (reference: FrameworkReference) => void;
}) {
  const metaText = `Edition ${reference.edition}, Recorded ${formatDate(reference.mappedAt)}`;
  return (
    <ListRow
      title={(
        <InlineRow>
          <Mark kind="framework" id={frameworkMarkIds[reference.framework]} inline>
            {frameworkLabels[reference.framework]}
          </Mark>
          <Text as="span"><RequirementCode>{reference.referenceCode}</RequirementCode></Text>
        </InlineRow>
      )}
      meta={(
        <InlineFacts
          items={[
            `Edition ${reference.edition}`,
            <>Recorded <DateText value={reference.mappedAt} /></>,
          ]}
        />
      )}
      metaTitle={metaText}
      menu={canRemove ? (
        <Button
          label="Remove"
          variant="ghost"
          aria-label={`Remove ${reference.referenceCode}`}
          isDisabled={busy}
          onClick={() => onRemove(reference)}
        />
      ) : undefined}
    />
  );
}

function ReferencesPending() {
  return <RegionSkeleton label="Loading framework requirements" rows={2} />;
}

export default function ControlFrameworkReferences({
  access, control, needsReload, onAccessError, onStaleControl, onReloadControl, onMappingChange,
}: {
  access: WorkspaceAccess;
  control: Control;
  needsReload: boolean;
  onAccessError: (failure: unknown) => boolean;
  onStaleControl: () => void;
  onMappingChange?: () => void;
  onReloadControl: (signal: AbortSignal) => Promise<unknown>;
}) {
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const sectionLevel = useControlSectionLevel();
  const subsectionLevel = useControlSubsectionLevel();
  const vm = useControlFrameworkReferences(access, control, needsReload, onAccessError, onStaleControl, onReloadControl);
  const mapped = useControlRequirements(access, control.id, onAccessError);
  const requirements = mapped.state.status === "ready" ? mapped.state.requirements : [];
  const requirementGroups = useMemo(() => groupRequirements(requirements), [requirements]);
  const citations = citationsWithoutRequirement(vm.page?.references ?? [], requirements);
  const [mapOpen, setMapOpen] = useState(false);
  const [mappingBusy, setMappingBusy] = useState(false);
  const [inspected, setInspected] = useState<ControlRequirement | null>(null);
  const mapButton = useRef<HTMLButtonElement>(null);
  const reloadButton = useRef<HTMLButtonElement>(null);
  const hadForm = useRef(false);
  const hadMap = useRef(false);
  const lifetime = useRef<AbortController | null>(null);
  const mutating = useRef(false);
  const listBusy = vm.listStatus === "loading";
  const pagedFailure = vm.list.failedPage !== null && vm.list.failedPage > 1;
  const canManage = !control.retirement && meets(access, MANAGE_CONTROL_REQUIRES);
  const canAdd = !needsReload && Boolean(vm.page) && canManage;

  useEffect(() => {
    const controller = new AbortController();
    lifetime.current = controller;
    return () => controller.abort();
  }, []);

  const formVisible = !needsReload && vm.formOpen;
  const needsReloadRef = useRef(needsReload);
  needsReloadRef.current = needsReload;

  useLayoutEffect(() => {
    const wasOpen = hadForm.current;
    hadForm.current = formVisible;
    if (wasOpen && !formVisible) {
      return focusAfterClosingModals(() => (needsReloadRef.current ? reloadButton.current : mapButton.current));
    }
  }, [formVisible]);

  useLayoutEffect(() => {
    const wasOpen = hadMap.current;
    hadMap.current = mapOpen;
    if (wasOpen && !mapOpen) {
      return focusAfterClosingModals(() => mapButton.current);
    }
  }, [mapOpen]);

  async function remap(pack: PackKey, identifier: string) {
    const signal = lifetime.current?.signal;
    if (!signal || signal.aborted || mutating.current) return;
    mutating.current = true;
    setMappingBusy(true);
    try {
      await mapControl(access, pack, identifier, control.id, createRequestId(), withRequestTimeout(signal));
      if (signal.aborted) return;
      onMappingChange?.();
      await Promise.all([mapped.reload(), invalidatePackReads(queryClient, access, pack)]);
      toast.done(`Mapped ${identifier}.`);
    } catch (failure) {
      if (signal.aborted) return;
      if (apiErrorCode(failure) === "pack_superseded") {
        void mapped.reload();
        void invalidatePackReads(queryClient, access, pack);
        toast.failed("This earlier edition is read-only.");
        return;
      }
      if (failure instanceof ApiError && failure.status === 404) {
        const outcome = await mapped.reload();
        if (signal.aborted || outcome === "access") return;
        await invalidatePackReads(queryClient, access, pack);
        toast.failed(`Could not remap ${identifier}.`);
        return;
      }
      if (!onAccessError(failure)) {
        toast.failed(`Could not remap ${identifier}.`, { retry: () => void remap(pack, identifier) });
      }
    } finally {
      if (!signal.aborted) {
        mutating.current = false;
        setMappingBusy(false);
      }
    }
  }

  async function unmap(pack: PackKey, identifier: string) {
    const signal = lifetime.current?.signal;
    if (!signal || signal.aborted || mutating.current) return;
    mutating.current = true;
    setMappingBusy(true);
    try {
      await unmapControl(access, pack, identifier, control.id, withRequestTimeout(signal));
      if (signal.aborted) return;
      onMappingChange?.();
      await Promise.all([mapped.reload(), invalidatePackReads(queryClient, access, pack)]);
      toast.done(`Unmapped ${identifier}.`, { undo: () => void remap(pack, identifier) });
    } catch (failure) {
      if (signal.aborted) return;
      if (apiErrorCode(failure) === "pack_superseded") {
        void mapped.reload();
        void invalidatePackReads(queryClient, access, pack);
        toast.failed("This earlier edition is read-only.");
        return;
      }
      if (failure instanceof ApiError && failure.status === 404) {
        const outcome = await mapped.reload();
        if (signal.aborted || outcome === "access") return;
        await invalidatePackReads(queryClient, access, pack);
        if (outcome === "ok") toast.done(`${identifier} was already unmapped.`);
        return;
      }
      if (onAccessError(failure)) return;
      if (apiErrorCode(failure) === "pack_inactive") {
        void mapped.reload();
        toast.failed("This framework pack is no longer active.");
      } else {
        toast.failed(`Could not unmap ${identifier}.`, { retry: () => void unmap(pack, identifier) });
      }
    } finally {
      if (!signal.aborted) {
        mutating.current = false;
        setMappingBusy(false);
      }
    }
  }

  const showExternalSection = citations.length > 0 || needsReload || vm.listStatus === "error" || vm.list.page > 1
    || vm.list.hasMore || pagedFailure;

  return (
    <Region
      title="Framework requirements"
      level={sectionLevel}
      headingId="framework-references-heading"
      actions={canManage ? (
        <DropdownMenu
          button={{
            ref: mapButton,
            label: "Add mapping",
            variant: "secondary",
            isDisabled: mappingBusy || mapOpen || vm.formOpen,
          }}
          alignment="end"
        >
          <DropdownMenuItem label="Map requirement" onClick={() => setMapOpen(true)} />
          <DropdownMenuItem label="Add external reference" isDisabled={!canAdd || listBusy} onClick={vm.openForm} />
        </DropdownMenu>
      ) : undefined}
    >
      <OverlayPresence value={canManage && mapOpen}>
        <MapRequirementDrawer
          access={access}
          controlId={control.id}
          controlTitle={control.title}
          existingRequirements={requirements}
          isOpen
          onClose={() => setMapOpen(false)}
          onScopeFailure={(failure) => (isAuthError(failure) ? onAccessError(failure) : false)}
          onSyncMappings={mapped.reload}
          onMapped={(pack, added) => {
            setMapOpen(false);
            onMappingChange?.();
            void mapped.reload();
            if (added.length === 1) {
              const first = added[0]!;
              toast.done(`Mapped ${first.identifier}.`, { undo: () => void unmap(pack, first.identifier) });
            } else {
              toast.done(`Mapped ${added.length} requirements.`);
            }
          }}
        />
      </OverlayPresence>
      <OverlayPresence value={formVisible}>
        <FrameworkReferenceForm controlTitle={control.title} busy={vm.busy} error={vm.error}
          onSave={vm.save} onCancel={vm.closeForm} />
      </OverlayPresence>
      <OverlayPresence value={inspected}>
        {(target) => (
          <InfoDrawer
            title={target.requirementIdentifier}
            subtitle={target.packName}
            mark={{ kind: "framework", id: target.framework }}
            isOpen
            onClose={() => setInspected(null)}
            footer={target.packActive ? (
              <Button
                label="Open in framework"
                variant="secondary"
                href={packHref({ origin: target.origin, framework: target.framework, edition: target.edition }, target.requirementIdentifier)}
              />
            ) : undefined}
          >
            <TightStack>
              <Text weight="semibold">{target.requirementTitle}</Text>
            </TightStack>
            <Facts placement="peek" aria-label="Requirement details">
              <MetadataListItem label="Framework">{target.packName}</MetadataListItem>
              <MetadataListItem label="Edition">{target.edition}</MetadataListItem>
              <MetadataListItem label="Mapped"><DateText value={target.mappedAt} /></MetadataListItem>
              <MetadataListItem label="Control revision">Revision {target.controlRevision}</MetadataListItem>
            </Facts>
          </InfoDrawer>
        )}
      </OverlayPresence>
      {mapped.state.status === "loading" && requirements.length === 0 && <ReferencesPending />}
      {mapped.state.status === "error" && (
        <PageFailure
          kind="load"
          title="Could not load framework requirements."
          onRetry={mapped.retry}
        />
      )}
      {requirements.length > 0 ? (
        <ContentStack role="group" aria-label="Mapped framework requirements">
          {requirementGroups.map((group) => (
            <TightStack key={group.key}>
              <Mark kind="framework" id={group.framework} inline>
                <Text as="span" weight="medium">{group.packName}</Text>
              </Mark>
              <Rows aria-label={`${group.packName} requirements`}>
                {group.items.map((requirement) => (
                  <RequirementRow
                    key={requirementKey(requirement)}
                    requirement={requirement}
                    canUnmap={canManage}
                    busy={mappingBusy || mapOpen || vm.formOpen}
                    onInspect={setInspected}
                    onUnmap={(target) => void unmap(
                      { origin: target.origin, framework: target.framework, edition: target.edition },
                      target.requirementIdentifier,
                    )}
                  />
                ))}
              </Rows>
            </TightStack>
          ))}
        </ContentStack>
      ) : mapped.state.status === "ready" && (
        <EmptyState
          headingLevel={subsectionLevel}
          variant="first-use"
          placement="region"
          hint={canManage
            ? "Map requirements from your active frameworks."
            : "No active framework requirements are mapped to this control."}
        >
          No requirements mapped
        </EmptyState>
      )}
      {showExternalSection && (
        <Region
          title="External references"
          level={3}
          headingId="external-references-heading"
          description="Citations that do not count toward readiness."
        >
          {needsReload && (
            <Banner status="warning" role="alert" title="The control revision changed"
              description={vm.error || "Reload the current revision, then enter the reference again."}
              endContent={<Button ref={reloadButton} label="Reload control revision" variant="secondary"
                isLoading={vm.busy} isDisabled={listBusy} onClick={() => void vm.reload()} />} />
          )}
          {vm.listStatus === "error" && (
            <PageFailure
              kind="load"
              title="Could not load external references."
              action={(
                <Button
                  label="Retry"
                  variant="secondary"
                  isDisabled={vm.busy || vm.formOpen}
                  onClick={vm.list.retry}
                />
              )}
            />
          )}
          {citations.length > 0 && (
            <Rows aria-label="External references">
              {citations.map((reference) => (
                <CitationRow
                  key={reference.id}
                  reference={reference}
                  canRemove={canManage && !needsReload}
                  busy={vm.busy || mapOpen || vm.formOpen}
                  onRemove={vm.remove}
                />
              ))}
            </Rows>
          )}
          <RecordPages label="External reference pages" page={vm.list.page} hasMore={vm.list.hasMore}
            pageSize={REGISTER_PAGE_SIZE} itemCount={citations.length}
            isDisabled={listBusy || vm.busy || vm.formOpen} onChange={vm.list.goTo}
            failure={pagedFailure
              ? { title: "Could not load more external references.", onRetry: vm.list.retry, isRetrying: listBusy }
              : undefined} />
        </Region>
      )}
    </Region>
  );
}
