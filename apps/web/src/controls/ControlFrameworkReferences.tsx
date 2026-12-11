import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Code } from "@astryxdesign/core/Code";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { ListItem } from "@astryxdesign/core/List";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Text } from "@astryxdesign/core/Text";
import { useQueryClient } from "@tanstack/react-query";
import { Fragment, useEffect, useLayoutEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { packHref } from "../framework-packs/pack-display";
import { invalidatePackReads } from "../framework-packs/queries";
import { mapControl, unmapControl, type PackKey } from "../framework-packs/transport";
import { ApiError, apiErrorCode, isAuthError } from "../shared/apiError";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { Actions, InlineFacts, InlineRow, PageFailure, Region, Rows, TightStack } from "../ui/layout";
import { Mark } from "../ui/marks/Mark";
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

function RequirementRow({
  requirement,
  canUnmap,
  busy,
  onUnmap,
}: {
  requirement: ControlRequirement;
  canUnmap: boolean;
  busy: boolean;
  onUnmap: (requirement: ControlRequirement) => void;
}) {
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
          <InlineFacts
            items={[
              origin === "custom" ? "Custom pack" : false,
              `Edition ${edition}`,
              !packActive ? "Pack not active" : false,
              `Control revision ${requirement.controlRevision}`,
              <Fragment key="mapped">Mapped <DateText value={requirement.mappedAt} /></Fragment>,
            ]}
          />
        </TightStack>
      )}
      endContent={canUnmap && packActive ? (
        <MoreMenu
          label={`More actions for ${requirementIdentifier}`}
          isDisabled={busy}
          items={[{
            label: "Unmap",
            variant: "destructive",
            onClick: () => onUnmap(requirement),
          }]}
        />
      ) : undefined}
    />
  );
}

function CitationRow({ reference }: { reference: FrameworkReference }) {
  return (
    <ListItem
      label={(
        <Mark kind="framework" id={frameworkMarkIds[reference.framework]} inline>
          {frameworkLabels[reference.framework]}
        </Mark>
      )}
      description={(
        <TightStack>
          <InlineRow>
            <Code>{reference.referenceCode}</Code>
          </InlineRow>
          <InlineFacts
            items={[
              `Edition ${reference.edition}`,
              `Control revision ${reference.controlRevision}`,
              <Fragment key="mapped">Recorded <DateText value={reference.mappedAt} /></Fragment>,
            ]}
          />
        </TightStack>
      )}
    />
  );
}

function ReferencesPending() {
  return <RegionSkeleton label="Loading framework requirements" rows={2} />;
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
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const sectionLevel = useControlSectionLevel();
  const subsectionLevel = useControlSubsectionLevel();
  const vm = useControlFrameworkReferences(access, control, needsReload, onAccessError, onStaleControl, onReloadControl);
  const mapped = useControlRequirements(access, control.id, onAccessError);
  const requirements = mapped.state.status === "ready" ? mapped.state.requirements : [];
  const citations = citationsWithoutRequirement(vm.page?.references ?? [], requirements);
  const [mapOpen, setMapOpen] = useState(false);
  const [mappingBusy, setMappingBusy] = useState(false);
  const mapButton = useRef<HTMLButtonElement>(null);
  const addButton = useRef<HTMLButtonElement>(null);
  const reloadButton = useRef<HTMLButtonElement>(null);
  const hadForm = useRef(false);
  const hadMap = useRef(false);
  const lifetime = useRef<AbortController | null>(null);
  const mutating = useRef(false);
  const listBusy = vm.listStatus === "loading";
  const nextBefore = vm.page?.nextBefore ?? null;
  const canManage = meets(access, MANAGE_CONTROL_REQUIRES);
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
      return focusAfterClosingModals(() => (needsReloadRef.current ? reloadButton.current : addButton.current));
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
      await Promise.all([mapped.reload(), invalidatePackReads(queryClient, access, pack)]);
      toast.done(`Mapped ${identifier}.`);
    } catch (failure) {
      if (signal.aborted) return;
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
      await Promise.all([mapped.reload(), invalidatePackReads(queryClient, access, pack)]);
      toast.done(`Unmapped ${identifier}.`, { undo: () => void remap(pack, identifier) });
    } catch (failure) {
      if (signal.aborted) return;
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

  const loadingInitialExternal = canManage && !needsReload && listBusy && !vm.page;
  const showExternalSection = canAdd || loadingInitialExternal || citations.length > 0 || needsReload
    || vm.listStatus === "error" || nextBefore !== null;

  return (
    <Region
      title="Framework requirements"
      level={sectionLevel}
      headingId="framework-references-heading"
      actions={canManage ? (
        <Button
          ref={mapButton}
          label="Map requirement"
          variant="secondary"
          isDisabled={mappingBusy || mapOpen || vm.formOpen}
          onClick={() => setMapOpen(true)}
        />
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
      {mapped.state.status === "loading" && requirements.length === 0 && <ReferencesPending />}
      {mapped.state.status === "error" && (
        <PageFailure
          kind="load"
          title="Could not load framework requirements."
          onRetry={mapped.retry}
        />
      )}
      {requirements.length > 0 ? (
        <Rows aria-label="Mapped framework requirements">
          {requirements.map((requirement) => (
            <RequirementRow
              key={requirementKey(requirement)}
              requirement={requirement}
              canUnmap={canManage}
              busy={mappingBusy || mapOpen || vm.formOpen}
              onUnmap={(target) => void unmap(
                { origin: target.origin, framework: target.framework, edition: target.edition },
                target.requirementIdentifier,
              )}
            />
          ))}
        </Rows>
      ) : mapped.state.status === "ready" && (
        <EmptyState
          isCompact
          headingLevel={subsectionLevel}
          title="No requirements mapped"
          description={canManage
            ? "Map requirements from your active frameworks."
            : "No active framework requirements are mapped to this control."}
        />
      )}
      {showExternalSection && (
        <Region
          title="External references"
          level={3}
          headingId="external-references-heading"
          description="Citations that do not count toward readiness."
          actions={(canAdd || loadingInitialExternal) ? (
            <Button
              ref={addButton}
              label="Add external reference"
              variant="secondary"
              isDisabled={listBusy || !vm.page || vm.formOpen || mapOpen}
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
          {listBusy && citations.length === 0 && !vm.page && (
            <RegionSkeleton label="Loading external references" rows={1} />
          )}
          {vm.listStatus === "error" && (
            <PageFailure
              kind="load"
              title={nextBefore ? "Could not load older external references." : "Could not load external references."}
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
          {citations.length > 0 && (
            <Rows aria-label="External references">
              {citations.map((reference) => <CitationRow key={reference.id} reference={reference} />)}
            </Rows>
          )}
          {nextBefore && vm.listStatus !== "error" && (
            <Actions>
              <Button label="Load older external references" variant="secondary" isLoading={listBusy}
                isDisabled={vm.busy || vm.formOpen} onClick={() => void vm.load(nextBefore)} />
            </Actions>
          )}
        </Region>
      )}
    </Region>
  );
}
