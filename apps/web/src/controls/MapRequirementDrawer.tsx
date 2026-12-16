import { Selector } from "@astryxdesign/core/Selector";
import { FAMILIES, familyPart, familyParts, packListName } from "../framework-packs/frameworkFamilies";
import { Text } from "@astryxdesign/core/Text";
import { skipToken, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { gapsQuery, invalidatePackReads, packKeys, packsQuery } from "../framework-packs/queries";
import {
  mapControl, packKey, type PackKey, type PackSummary,
} from "../framework-packs/transport";
import { workspaceHref } from "../routes/paths";
import { ApiError, apiErrorCode, isAuthError } from "../shared/apiError";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { EmptyState, PageFailure } from "../ui/layout";
import { FormDrawer, FormDrawerFooterContent } from "../ui/overlay/FormDrawer";
import {
  RecordPicker, SelectionTray, usePickerSelection, type PickerRecord, type TrayItem,
} from "../ui/pickers/RecordPicker";
import { CoverageText } from "../ui/status/CoverageText";
import { ReadinessText } from "../ui/status/ReadinessText";
import { requirementKey, type ControlRequirement } from "./controlRequirementTransport";
import type { ReloadOutcome } from "./useControlRequirements";
import { ActionLink } from "../ui/layout/ActionLink";

type CoverageFilter = "no_control" | "mapped";

const COVERAGE_OPTIONS: readonly { value: CoverageFilter; label: string }[] = [
  { value: "no_control", label: "No control" },
  { value: "mapped", label: "Mapped" },
];

function isCoverageFilter(value: string): value is CoverageFilter {
  return value === "no_control" || value === "mapped";
}

function familyValue(familyId: string) {
  return `family:${familyId}`;
}

/** The pack a framework option opens: the pack itself, or a family's first active part in the family's order. */
function firstPackKey(activePacks: readonly PackSummary[], value: string | undefined): string | undefined {
  if (!value?.startsWith("family:")) return value;
  const family = FAMILIES.find((candidate) => familyValue(candidate.id) === value);
  if (!family) return undefined;
  for (const part of familyParts(family)) {
    const pack = activePacks.find((candidate) => familyPart(candidate)?.part.framework === part.framework);
    if (pack) return packKey(pack);
  }
  return undefined;
}

function packOptionLabel(pack: PackSummary, duplicateNames: ReadonlySet<string>): string {
  const base = duplicateNames.has(pack.name) ? `${pack.name} · ${pack.edition}` : pack.name;
  return pack.origin === "custom" ? `${base} (Custom)` : base;
}

export default function MapRequirementDrawer({
  access,
  controlId,
  controlTitle,
  existingRequirements,
  isOpen,
  onClose,
  onMapped,
  onSyncMappings,
  onScopeFailure,
}: {
  access: WorkspaceAccess;
  controlId: string;
  controlTitle: string;
  existingRequirements: readonly ControlRequirement[];
  isOpen: boolean;
  onClose: () => void;
  onMapped: (pack: PackKey, mapped: readonly { identifier: string; title: string }[]) => void;
  onSyncMappings: () => Promise<ReloadOutcome>;
  onScopeFailure: (failure: unknown) => boolean;
}) {
  const queryClient = useQueryClient();
  const [selectedPackKey, setSelectedPackKey] = useState<string>();
  const [search, setSearch] = useState("");
  const [coverageFilter, setCoverageFilter] = useState<CoverageFilter[]>([]);
  const { selectedIds, selectedSet, setSelectedIds, toggleOne, toggleMany, removeKey, clear } = usePickerSelection();
  const [mappedInSession, setMappedInSession] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const requests = useRef(new Map<string, string>());
  const lifetime = useRef<AbortController | null>(null);
  const onScopeFailureRef = useRef(onScopeFailure);
  onScopeFailureRef.current = onScopeFailure;

  const packs = useQuery({ ...packsQuery(access), enabled: isOpen });
  const packsFailure = packs.error;
  useLayoutEffect(() => {
    if (packsFailure && isAuthError(packsFailure)) {
      onScopeFailureRef.current(packsFailure);
    }
  }, [packsFailure]);

  const activePacks = useMemo(
    () => (packs.data ?? []).filter((pack) => pack.active && !pack.superseded),
    [packs.data],
  );
  const duplicateNames = useMemo(() => {
    const counts = new Map<string, number>();
    for (const pack of activePacks) counts.set(pack.name, (counts.get(pack.name) ?? 0) + 1);
    return new Set([...counts.entries()].filter(([, n]) => n > 1).map(([name]) => name));
  }, [activePacks]);

  // A framework shipped in parts (SOC 2) is one option; its active parts are chosen in a second field.
  const packOptions = useMemo(() => {
    const options: { value: string; label: string }[] = [];
    for (const pack of activePacks) {
      const found = familyPart(pack);
      if (!found) {
        options.push({ value: packKey(pack), label: packOptionLabel(pack, duplicateNames) });
      } else if (!options.some((option) => option.value === familyValue(found.family.id))) {
        options.push({ value: familyValue(found.family.id), label: found.family.name });
      }
    }
    return options;
  }, [activePacks, duplicateNames]);

  const chosenPack = useMemo(
    () => activePacks.find((pack) => packKey(pack) === selectedPackKey),
    [activePacks, selectedPackKey],
  );
  const chosenFamily = chosenPack ? familyPart(chosenPack)?.family : undefined;
  const partOptions = useMemo(() => {
    if (!chosenFamily) return [];
    return familyParts(chosenFamily).flatMap((part) => {
      const pack = activePacks.find((candidate) => familyPart(candidate)?.part.framework === part.framework);
      return pack ? [{ value: packKey(pack), label: part.label, description: part.description }] : [];
    });
  }, [activePacks, chosenFamily]);

  const gaps = useQuery(
    isOpen && chosenPack
      ? gapsQuery(access, chosenPack)
      : { queryKey: [...packKeys.all(access), "gaps", "idle"] as const, queryFn: skipToken },
  );
  const gapsFailure = gaps.error;
  useLayoutEffect(() => {
    if (!gapsFailure) return;
    if (isAuthError(gapsFailure)) {
      onScopeFailureRef.current(gapsFailure);
    } else if (apiErrorCode(gapsFailure) === "pack_inactive" || (gapsFailure instanceof ApiError && gapsFailure.status === 404)) {
      void queryClient.invalidateQueries({ queryKey: packKeys.list(access), exact: true });
    }
  }, [access, gapsFailure, queryClient]);

  useEffect(() => {
    if (!isOpen) return;
    const controller = new AbortController();
    lifetime.current = controller;
    setSelectedPackKey(undefined);
    setSearch("");
    setCoverageFilter([]);
    clear();
    setMappedInSession([]);
    setError("");
    requests.current.clear();
    return () => controller.abort();
  }, [clear, isOpen]);

  useEffect(() => {
    if (!isOpen || activePacks.length === 0) return;
    setSelectedPackKey((current) => {
      if (current && activePacks.some((pack) => packKey(pack) === current)) return current;
      return firstPackKey(activePacks, packOptions[0]?.value) ?? packKey(activePacks[0]!);
    });
  }, [isOpen, activePacks, packOptions]);

  const requirements = gaps.data?.requirements;
  const loadingReqs = Boolean(chosenPack) && gaps.isPending;
  const reqsError = gapsFailure && !isAuthError(gapsFailure)
    ? apiErrorCode(gapsFailure) === "pack_inactive"
      ? "This framework pack is no longer active."
      : gapsFailure instanceof ApiError && gapsFailure.status === 404
        ? "This framework pack is no longer available."
        : "Could not load framework requirements."
    : "";

  const mappedKeys = useMemo(
    () => new Set([...existingRequirements.map(requirementKey), ...mappedInSession]),
    [existingRequirements, mappedInSession],
  );

  const byIdentifier = useMemo(
    () => new Map((requirements ?? []).map((item) => [item.identifier, item])),
    [requirements],
  );

  const mappableRequirements = useMemo(() => {
    if (!chosenPack || !requirements) return [];
    return requirements.filter((requirement) => {
      if (requirement.state === "section") return false;
      if (requirement.controls.some((mappedControl) => mappedControl.controlId === controlId)) {
        return false;
      }
      const key = requirementKey({
        origin: chosenPack.origin,
        framework: chosenPack.framework,
        edition: chosenPack.edition,
        requirementIdentifier: requirement.identifier,
      });
      return !mappedKeys.has(key);
    });
  }, [chosenPack, controlId, mappedKeys, requirements]);

  const needle = search.trim().toLowerCase();
  const visibleRequirements = useMemo(
    () => mappableRequirements.filter((requirement) => {
      if (coverageFilter.length > 0 && (!isCoverageFilter(requirement.state) || !coverageFilter.includes(requirement.state))) {
        return false;
      }
      if (!needle) return true;
      const parentTitle = requirement.parent ? byIdentifier.get(requirement.parent)?.title ?? "" : "";
      return `${requirement.identifier} ${requirement.title} ${requirement.description ?? ""} ${parentTitle}`
        .toLowerCase()
        .includes(needle);
    }),
    [byIdentifier, coverageFilter, mappableRequirements, needle],
  );

  const pickerRecords: PickerRecord[] = useMemo(() => visibleRequirements.map((requirement) => {
    const parent = requirement.parent ? byIdentifier.get(requirement.parent) : undefined;
    const count = requirement.controls.length;
    return {
      key: requirement.identifier,
      title: `${requirement.identifier} ${requirement.title}`,
      kind: parent ? `${parent.identifier} ${parent.title}` : (chosenPack ? packListName(chosenPack) : "Requirement"),
      result: requirement.state === "no_control"
        ? <CoverageText coverage="no_control" />
        : requirement.readiness
          ? <ReadinessText state={requirement.readiness} />
          : <Text color="secondary">{count === 1 ? "1 control" : `${count} controls`}</Text>,
    };
  }), [byIdentifier, chosenPack, visibleRequirements]);

  const trayItems: TrayItem[] = useMemo(() => selectedIds.map((identifier) => {
    const requirement = byIdentifier.get(identifier);
    return {
      key: identifier,
      label: requirement ? `${requirement.identifier} ${requirement.title}` : identifier,
      onRemove: () => removeKey(identifier),
    };
  }), [byIdentifier, removeKey, selectedIds]);

  function handleFrameworkChange(next: string | undefined) {
    handlePackChange(next ? firstPackKey(activePacks, next) : undefined);
  }

  function handlePackChange(next: string | undefined) {
    setSelectedPackKey(next);
    clear();
    setSearch("");
    setCoverageFilter([]);
    setError("");
  }

  async function submit() {
    const signal = lifetime.current?.signal;
    if (!signal || !chosenPack || selectedIds.length === 0 || busy) return;
    setBusy(true);
    setError("");
    const packId = packKey(chosenPack);
    const completed: { identifier: string; title: string }[] = [];
    const remaining = [...selectedIds];
    try {
      for (const identifier of selectedIds) {
        const key = `${packId}:${identifier}`;
        const requestId = requests.current.get(key) ?? createRequestId();
        requests.current.set(key, requestId);
        await mapControl(access, chosenPack, identifier, controlId, requestId, withRequestTimeout(signal));
        if (signal.aborted) return;
        requests.current.delete(key);
        completed.push({ identifier, title: byIdentifier.get(identifier)?.title ?? "" });
        const idx = remaining.indexOf(identifier);
        if (idx >= 0) remaining.splice(idx, 1);
      }
      await invalidatePackReads(queryClient, access, chosenPack);
      onMapped(chosenPack, completed);
    } catch (failure) {
      if (signal.aborted) return;
      if (isAuthError(failure) && onScopeFailureRef.current(failure)) return;
      if (completed.length > 0) {
        const completedKeys = completed.map((item) => requirementKey({
          origin: chosenPack.origin,
          framework: chosenPack.framework,
          edition: chosenPack.edition,
          requirementIdentifier: item.identifier,
        }));
        setMappedInSession((current) => [...current, ...completedKeys]);
        setSelectedIds(remaining);
        void invalidatePackReads(queryClient, access, chosenPack);
      }
      const code = apiErrorCode(failure);
      if (code === "pack_superseded") {
        void onSyncMappings();
        void invalidatePackReads(queryClient, access, chosenPack);
        setError("This earlier edition is read-only. Choose the latest edition.");
        return;
      }
      if (failure instanceof ApiError && failure.status === 404) {
        const outcome = await onSyncMappings();
        if (signal.aborted || outcome === "access") return;
        void invalidatePackReads(queryClient, access, chosenPack);
        if (completed.length > 0) {
          const mappedText = completed.length === 1 ? "1 requirement was mapped" : `${completed.length} requirements were mapped`;
          const remainText = remaining.length === 1 ? "1 remains" : `${remaining.length} remain`;
          setError(`${mappedText}, and ${remainText}. That requirement or framework is no longer available.`);
        } else {
          setError("This requirement or framework is no longer available.");
        }
        return;
      }
      if (completed.length > 0) {
        void onSyncMappings();
        const mappedText = completed.length === 1 ? "1 requirement was mapped" : `${completed.length} requirements were mapped`;
        const remainText = remaining.length === 1 ? "1 remains" : `${remaining.length} remain`;
        if (code === "pack_inactive") {
          setError(`${mappedText}, and ${remainText}. This framework pack is no longer active.`);
        } else {
          setError(`${mappedText}, and ${remainText}. Try again.`);
        }
      } else if (code === "pack_inactive") {
        void queryClient.invalidateQueries({ queryKey: packKeys.list(access), exact: true });
        setError("This framework pack is no longer active.");
      } else {
        setError("Could not map the requirement. Try again.");
      }
    } finally {
      if (!signal.aborted) setBusy(false);
    }
  }

  const packsError = packs.isError && !isAuthError(packs.error);
  const noActivePacks = packs.data !== undefined && activePacks.length === 0;
  const submitLabel = selectedIds.length > 1 ? `Map ${selectedIds.length} requirements` : "Map requirement";
  const missing = noActivePacks
    ? "Activate a framework first."
    : !chosenPack
      ? packs.isPending ? "" : "Choose an active framework."
      : selectedIds.length === 0
        ? !loadingReqs && !reqsError && requirements && mappableRequirements.length === 0
          ? "All requirements in this framework are already mapped."
          : "Choose at least one requirement."
        : "";

  return (
    <FormDrawer
      isOpen={isOpen}
      title="Map requirement"
      subtitle={controlTitle}
      size="wide"
      onClose={onClose}
      onSubmit={() => void submit()}
      submitLabel={submitLabel}
      isSubmitting={busy}
      isSubmitDisabled={packs.isPending || loadingReqs || selectedIds.length === 0}
      disabledReason={missing || undefined}
      isDirty={selectedIds.length > 0}
      error={error || undefined}
    >
      {packsError && (
        <PageFailure
          kind="load"
          title="Could not load frameworks."
          onRetry={() => void packs.refetch()}
        />
      )}
      {noActivePacks && (
        <EmptyState
          variant="first-use"
          placement="region"
          hint="Activate a framework to map requirements to this control."
          action={<ActionLink href={workspaceHref("frameworks")} label="Open Frameworks" />}
        >
          No active frameworks
        </EmptyState>
      )}
      {!noActivePacks && (
        <>
          <Selector
            label="Framework"
            options={packOptions}
            value={chosenFamily ? familyValue(chosenFamily.id) : selectedPackKey}
            onChange={handleFrameworkChange}
            hasSearch={packOptions.length > 6}
            isDisabled={busy || packs.isPending || packOptions.length === 0}
            isLoading={packs.isPending}
            placeholder={packs.isPending ? "Loading frameworks" : "Choose an active framework"}
          />
          {chosenFamily && partOptions.length > 1 && (
            <Selector
              label={chosenFamily.partLabel}
              options={partOptions}
              value={selectedPackKey}
              onChange={handlePackChange}
              isDisabled={busy}
            />
          )}
          {chosenPack && (
            <RecordPicker
              label="Requirements"
              columns={{ record: "Requirement", result: "Status", date: null }}
              records={pickerRecords}
              selectedKeys={selectedSet}
              count={selectedIds.length}
              onToggle={toggleOne}
              onToggleAll={toggleMany}
              search={search}
              onSearch={setSearch}
              searchLabel="Search requirements"
              searchDescription="Matches code, title, or section. Press Enter to search."
              filters={[{
                label: "Coverage",
                options: COVERAGE_OPTIONS,
                value: coverageFilter,
                onChange: (values) => setCoverageFilter(values.filter(isCoverageFilter)),
              }]}
              loading={loadingReqs}
              error={reqsError || undefined}
              onRetry={() => void gaps.refetch()}
              hasMore={false}
              loadingMore={false}
              onLoadMore={() => undefined}
              isDisabled={busy}
              emptyText="All requirements in this framework are mapped to this control."
              noMatchText="No requirements match this search."
            />
          )}
        </>
      )}
      {chosenPack && (
        <FormDrawerFooterContent>
          <SelectionTray items={trayItems} count={selectedIds.length} isDisabled={busy} />
        </FormDrawerFooterContent>
      )}
    </FormDrawer>
  );
}
