import { formatCount } from "../ui/format";
import { useTranslation } from "react-i18next";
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
import { useIsNarrow } from "../ui/breakpoints";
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
import { PeekBlock } from "../ui/overlay/PeekBlock";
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
  for (const group of groups.values()) {
    group.items.sort((left, right) => left.requirementIdentifier.localeCompare(right.requirementIdentifier, "en", { numeric: true }));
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
  const { t } = useTranslation("controls-frameworks");
  const { origin, framework, edition, packActive, requirementIdentifier, requirementTitle } = requirement;
  const isNarrow = useIsNarrow();
  const href = packHref({ origin, framework, edition }, requirementIdentifier);
  const unmap = canUnmap && packActive && !requirement.superseded ? (
    <Button
      label={t("unmap")}
      variant="ghost"
      aria-label={t("unmap1", { value: requirementIdentifier })}
      isDisabled={busy}
      onClick={() => onUnmap(requirement)}
    />
  ) : undefined;
  const metaText = [
    ...(origin === "custom" ? [t("customPack")] : []),
    ...(!packActive ? [t("packNotActive")] : []),
    t("mapped1", { value: formatDate(requirement.mappedAt) }),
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
            origin === "custom" && t("customPack"),
            !packActive && t("packNotActive"),
            <>{t("mapped")} <DateText value={requirement.mappedAt} /></>,
          ]}
        />
      )}
      metaTitle={metaText}
      href={packActive ? href : undefined}
      onActivate={packActive ? () => onInspect(requirement) : undefined}
      // A phone row keeps the button beside its title; the action slot would put it on a line of its own.
      action={isNarrow ? undefined : unmap}
      menu={isNarrow ? unmap : undefined}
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
  const { t } = useTranslation("controls-frameworks");
  const isNarrow = useIsNarrow();
  const remove = canRemove ? (
    <Button
      label={t("remove")}
      variant="ghost"
      aria-label={t("remove1", { value: reference.referenceCode })}
      isDisabled={busy}
      onClick={() => onRemove(reference)}
    />
  ) : undefined;
  const metaText = t("edition1Recorded2", { value: reference.edition, second: formatDate(reference.mappedAt) });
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
            t("edition1", { value: reference.edition }),
            <>{t("recorded")} <DateText value={reference.mappedAt} /></>,
          ]}
        />
      )}
      metaTitle={metaText}
      action={isNarrow ? undefined : remove}
      menu={isNarrow ? remove : undefined}
    />
  );
}

function ReferencesPending() {
  const { t } = useTranslation("controls-frameworks");
  return <RegionSkeleton label={t("loadingFrameworkRequirements")} rows={2} />;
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
  const { t } = useTranslation("controls-frameworks");
  const queryClient = useQueryClient();
  const toast = useActionToast();
  const sectionLevel = useControlSectionLevel();
  const subsectionLevel = useControlSubsectionLevel();
  const vm = useControlFrameworkReferences(access, control, needsReload, onAccessError, onStaleControl, onReloadControl);
  const mapped = useControlRequirements(access, control.id, onAccessError);
  const recorded = mapped.state.status === "ready" ? mapped.state.requirements : undefined;
  // A replaced edition keeps its mappings to read on its own page; the control is judged by the edition in use.
  const requirements = useMemo(() => (recorded ?? []).filter((requirement) => !requirement.superseded), [recorded]);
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
      toast.done(t("mapped1Text", { value: identifier }));
    } catch (failure) {
      if (signal.aborted) return;
      if (apiErrorCode(failure) === "pack_superseded") {
        void mapped.reload();
        void invalidatePackReads(queryClient, access, pack);
        toast.failed(t("thisEarlierEditionIsReadOnly"));
        return;
      }
      if (failure instanceof ApiError && failure.status === 404) {
        const outcome = await mapped.reload();
        if (signal.aborted || outcome === "access") return;
        await invalidatePackReads(queryClient, access, pack);
        toast.failed(t("couldNotRemap1", { value: identifier }));
        return;
      }
      if (!onAccessError(failure)) {
        toast.failed(t("couldNotRemap1", { value: identifier }), { retry: () => void remap(pack, identifier) });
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
      toast.done(t("unmapped1", { value: identifier }), { undo: () => void remap(pack, identifier) });
    } catch (failure) {
      if (signal.aborted) return;
      if (apiErrorCode(failure) === "pack_superseded") {
        void mapped.reload();
        void invalidatePackReads(queryClient, access, pack);
        toast.failed(t("thisEarlierEditionIsReadOnly"));
        return;
      }
      if (failure instanceof ApiError && failure.status === 404) {
        const outcome = await mapped.reload();
        if (signal.aborted || outcome === "access") return;
        await invalidatePackReads(queryClient, access, pack);
        if (outcome === "ok") toast.done(t("recordWasAlreadyUnmapped", { value: identifier }));
        return;
      }
      if (onAccessError(failure)) return;
      if (apiErrorCode(failure) === "pack_inactive") {
        void mapped.reload();
        toast.failed(t("thisFrameworkPackIsNoLongerActive"));
      } else {
        toast.failed(t("couldNotUnmap1", { value: identifier }), { retry: () => void unmap(pack, identifier) });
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
      title={t("frameworkRequirements")}
      level={sectionLevel}
      headingId="framework-references-heading"
      actions={canManage ? (
        <DropdownMenu
          button={{
            ref: mapButton,
            label: t("addMapping"),
            variant: "secondary",
            isDisabled: mappingBusy || mapOpen || vm.formOpen,
          }}
          alignment="end"
        >
          <DropdownMenuItem label={t("mapRequirement")} onClick={() => setMapOpen(true)} />
          <DropdownMenuItem label={t("addExternalReference")} isDisabled={!canAdd || listBusy} onClick={vm.openForm} />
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
              toast.done(t("mapped1Text", { value: first.identifier }), { undo: () => void unmap(pack, first.identifier) });
            } else {
              toast.done(t("mapped1Requirements", { value: formatCount(added.length) }));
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
                label={t("openInFramework")}
                variant="secondary"
                href={packHref({ origin: target.origin, framework: target.framework, edition: target.edition }, target.requirementIdentifier)}
              />
            ) : undefined}
          >
            <Facts placement="peek" aria-label={t("requirementDetails")}>
              <MetadataListItem label={t("framework")}>{target.packName}</MetadataListItem>
              <MetadataListItem label={t("edition")}>{target.edition}</MetadataListItem>
              <MetadataListItem label={t("mapped")}><DateText value={target.mappedAt} /></MetadataListItem>
              <MetadataListItem label={t("controlRevision")}>{t("revisionNumber", { value: target.controlRevision })}</MetadataListItem>
            </Facts>
            <PeekBlock title={t("requirement")}>
              <Text weight="semibold">{target.requirementTitle}</Text>
            </PeekBlock>
          </InfoDrawer>
        )}
      </OverlayPresence>
      {mapped.state.status === "loading" && requirements.length === 0 && <ReferencesPending />}
      {mapped.state.status === "error" && (
        <PageFailure
          kind="load"
          title={t("couldNotLoadFrameworkRequirements")}
          onRetry={mapped.retry}
        />
      )}
      {requirements.length > 0 ? (
        <ContentStack role="group" aria-label={t("mappedFrameworkRequirements")}>
          {requirementGroups.map((group) => (
            <TightStack key={group.key}>
              <Mark kind="framework" id={group.framework} inline>
                <Text as="span" weight="medium">{group.packName}</Text>
              </Mark>
              <Rows aria-label={t("recordRequirements", { value: group.packName })}>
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
        >
          {t("noRequirementsMapped")}
        </EmptyState>
      )}
      {showExternalSection && (
        <Region
          title={t("externalReferences")}
          level={3}
          headingId="external-references-heading"
          description={t("citationsThatDoNotCountTowardReadiness")}
        >
          {needsReload && (
            <Banner status="warning" role="alert" title={t("theControlRevisionChanged")}
              description={vm.error || t("reloadTheCurrentRevisionThenEnterTheReference")}
              endContent={<Button ref={reloadButton} label={t("reloadControlRevision")} variant="secondary"
                isLoading={vm.busy} isDisabled={listBusy} onClick={() => void vm.reload()} />} />
          )}
          {vm.listStatus === "error" && (
            <PageFailure
              kind="load"
              title={t("couldNotLoadExternalReferences")}
              action={(
                <Button
                  label={t("retry")}
                  variant="secondary"
                  isDisabled={vm.busy || vm.formOpen}
                  onClick={vm.list.retry}
                />
              )}
            />
          )}
          {citations.length > 0 && (
            <Rows aria-label={t("externalReferences")}>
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
          <RecordPages label={t("externalReferencePages")} page={vm.list.page} hasMore={vm.list.hasMore}
            pageSize={REGISTER_PAGE_SIZE} itemCount={citations.length}
            isDisabled={listBusy || vm.busy || vm.formOpen} onChange={vm.list.goTo}
            failure={pagedFailure
              ? { title: t("couldNotLoadMoreExternalReferences"), onRetry: vm.list.retry, isRetrying: listBusy }
              : undefined} />
        </Region>
      )}
    </Region>
  );
}
