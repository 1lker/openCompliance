import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { packKeys, packsQuery } from "../framework-packs/queries";
import {
  mapControl, packKey, readGaps, type PackKey, type PackSummary, type Requirement,
} from "../framework-packs/transport";
import { isScopeFailure } from "../framework-packs/useFrameworkPacks";
import { workspaceHref } from "../routes/paths";
import { apiErrorCode } from "../shared/apiError";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { PageFailure } from "../ui/layout";
import { FormDrawer, FormDrawerFooterContent } from "../ui/overlay/FormDrawer";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { RecordPicker, SelectionTray, type PickerRecord, type TrayItem } from "../ui/pickers/RecordPicker";
import { CoverageText } from "../ui/status/CoverageText";
import { ReadinessText } from "../ui/status/ReadinessText";
import { requirementKey, type ControlRequirement } from "./controlRequirementTransport";

type CoverageFilter = "no_control" | "mapped";

const COVERAGE_OPTIONS: readonly { value: CoverageFilter; label: string }[] = [
  { value: "no_control", label: "No control" },
  { value: "mapped", label: "Mapped" },
];

function isCoverageFilter(value: string): value is CoverageFilter {
  return value === "no_control" || value === "mapped";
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
  onScopeFailure,
}: {
  access: WorkspaceAccess;
  controlId: string;
  controlTitle: string;
  existingRequirements: readonly ControlRequirement[];
  isOpen: boolean;
  onClose: () => void;
  onMapped: (pack: PackKey, mapped: readonly { identifier: string; title: string }[]) => void;
  onScopeFailure: (failure: unknown) => boolean;
}) {
  const queryClient = useQueryClient();
  const [selectedPackKey, setSelectedPackKey] = useState<string>();
  const [requirements, setRequirements] = useState<Requirement[]>();
  const [loadingReqs, setLoadingReqs] = useState(false);
  const [reqsError, setReqsError] = useState("");
  const [reqsAttempt, setReqsAttempt] = useState(0);
  const [search, setSearch] = useState("");
  const [coverageFilter, setCoverageFilter] = useState<CoverageFilter[]>([]);
  const [selectedIds, setSelectedIds] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const requests = useRef(new Map<string, string>());
  const lifetime = useRef<AbortController | null>(null);
  const onScopeFailureRef = useRef(onScopeFailure);
  onScopeFailureRef.current = onScopeFailure;

  const packs = useQuery({ ...packsQuery(access), enabled: isOpen });
  const packsFailure = packs.error;
  useLayoutEffect(() => {
    if (packsFailure && isScopeFailure(packsFailure)) {
      onScopeFailureRef.current(packsFailure);
    }
  }, [packsFailure]);

  const activePacks = useMemo(
    () => (packs.data ?? []).filter((pack) => pack.active),
    [packs.data],
  );
  const duplicateNames = useMemo(() => {
    const counts = new Map<string, number>();
    for (const pack of activePacks) counts.set(pack.name, (counts.get(pack.name) ?? 0) + 1);
    return new Set([...counts.entries()].filter(([, n]) => n > 1).map(([name]) => name));
  }, [activePacks]);

  const packOptions = useMemo(
    () => activePacks.map((pack) => ({ value: packKey(pack), label: packOptionLabel(pack, duplicateNames) })),
    [activePacks, duplicateNames],
  );

  const chosenPack = useMemo(
    () => activePacks.find((pack) => packKey(pack) === selectedPackKey),
    [activePacks, selectedPackKey],
  );

  useEffect(() => {
    if (!isOpen) return;
    const controller = new AbortController();
    lifetime.current = controller;
    setSelectedPackKey(undefined);
    setRequirements(undefined);
    setLoadingReqs(false);
    setReqsError("");
    setSearch("");
    setCoverageFilter([]);
    setSelectedIds([]);
    setError("");
    requests.current.clear();
    return () => controller.abort();
  }, [isOpen]);

  useEffect(() => {
    if (!isOpen || activePacks.length === 0) return;
    setSelectedPackKey((current) => {
      if (current && activePacks.some((pack) => packKey(pack) === current)) return current;
      return packKey(activePacks[0]!);
    });
  }, [isOpen, activePacks]);

  useEffect(() => {
    if (!isOpen || !chosenPack) {
      setRequirements(undefined);
      setLoadingReqs(false);
      setReqsError("");
      return;
    }
    const controller = new AbortController();
    const signal = controller.signal;
    setRequirements(undefined);
    setLoadingReqs(true);
    setReqsError("");
    void readGaps(access, chosenPack, withRequestTimeout(signal)).then((view) => {
      if (signal.aborted) return;
      setRequirements(view.requirements);
      setLoadingReqs(false);
    }).catch((failure: unknown) => {
      if (signal.aborted) return;
      setLoadingReqs(false);
      if (isScopeFailure(failure)) {
        onScopeFailureRef.current(failure);
      } else if (apiErrorCode(failure) === "pack_inactive") {
        setReqsError("This framework pack is no longer active.");
        void queryClient.invalidateQueries({ queryKey: packKeys.list(access), exact: true });
      } else {
        setReqsError("Could not load framework requirements.");
      }
    });
    return () => controller.abort();
  }, [access, chosenPack, isOpen, queryClient, reqsAttempt]);

  const mappedKeys = useMemo(
    () => new Set(existingRequirements.map(requirementKey)),
    [existingRequirements],
  );

  const byIdentifier = useMemo(
    () => new Map((requirements ?? []).map((item) => [item.identifier, item])),
    [requirements],
  );

  const mappableRequirements = useMemo(() => {
    if (!chosenPack || !requirements) return [];
    return requirements.filter((requirement) => {
      if (requirement.state === "section") return false;
      const key = requirementKey({
        origin: chosenPack.origin,
        framework: chosenPack.framework,
        edition: chosenPack.edition,
        requirementIdentifier: requirement.identifier,
      });
      return !mappedKeys.has(key);
    });
  }, [chosenPack, mappedKeys, requirements]);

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
      kind: parent ? `${parent.identifier} ${parent.title}` : (chosenPack?.name ?? "Requirement"),
      result: requirement.state === "no_control"
        ? <CoverageText coverage="no_control" />
        : requirement.readiness
          ? <ReadinessText state={requirement.readiness} />
          : <Text color="secondary">{count === 1 ? "1 control" : `${count} controls`}</Text>,
    };
  }), [byIdentifier, chosenPack?.name, visibleRequirements]);

  const selectedSet = useMemo(() => new Set(selectedIds), [selectedIds]);
  const trayItems: TrayItem[] = useMemo(() => selectedIds.map((identifier) => {
    const requirement = byIdentifier.get(identifier);
    return {
      key: identifier,
      label: requirement ? `${requirement.identifier} ${requirement.title}` : identifier,
      onRemove: () => setSelectedIds((current) => current.filter((item) => item !== identifier)),
    };
  }), [byIdentifier, selectedIds]);

  function handlePackChange(next: string | undefined) {
    setSelectedPackKey(next);
    setSelectedIds([]);
    setSearch("");
    setCoverageFilter([]);
    setError("");
  }

  function toggleOne(record: PickerRecord, checked: boolean) {
    setSelectedIds((current) => {
      if (checked) return current.includes(record.key) ? current : [...current, record.key];
      return current.filter((item) => item !== record.key);
    });
  }

  function toggleMany(rows: PickerRecord[], checked: boolean) {
    const keys = rows.map((row) => row.key);
    setSelectedIds((current) => {
      if (checked) {
        const next = [...current];
        for (const key of keys) {
          if (!next.includes(key)) next.push(key);
        }
        return next;
      }
      const removed = new Set(keys);
      return current.filter((item) => !removed.has(item));
    });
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
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: packKeys.list(access), exact: true }),
        queryClient.invalidateQueries({ queryKey: packKeys.readinessReadings(access, chosenPack) }),
      ]);
      onMapped(chosenPack, completed);
    } catch (failure) {
      if (signal.aborted || onScopeFailureRef.current(failure)) return;
      if (completed.length > 0) {
        setSelectedIds(remaining);
        void Promise.all([
          queryClient.invalidateQueries({ queryKey: packKeys.list(access), exact: true }),
          queryClient.invalidateQueries({ queryKey: packKeys.readinessReadings(access, chosenPack) }),
        ]);
      }
      const code = apiErrorCode(failure);
      if (code === "pack_inactive") {
        setError("This framework pack is no longer active.");
      } else {
        setError("Could not map the requirement. Try again.");
      }
    } finally {
      if (!signal.aborted) setBusy(false);
    }
  }

  const packsError = packs.isError && !isScopeFailure(packs.error);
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
          isCompact
          headingLevel={3}
          title="No active frameworks"
          description="Activate a framework to map requirements to this control."
          actions={<Link href={workspaceHref("frameworks")} hasUnderline>Open Frameworks</Link>}
        />
      )}
      {!noActivePacks && (
        <>
          <Selector
            label="Framework"
            options={packOptions}
            value={selectedPackKey}
            onChange={handlePackChange}
            hasSearch={packOptions.length > 6}
            isDisabled={busy || packs.isPending || packOptions.length === 0}
            isLoading={packs.isPending}
            placeholder={packs.isPending ? "Loading frameworks" : "Choose an active framework"}
          />
          {chosenPack && (
            <PeekBlock title="Requirements">
              <RecordPicker
                label="Requirements"
                columns={{ record: "Requirement", result: "Coverage", date: null }}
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
                onRetry={() => setReqsAttempt((n) => n + 1)}
                hasMore={false}
                loadingMore={false}
                onLoadMore={() => undefined}
                isDisabled={busy}
                emptyText="All requirements in this framework are mapped to this control."
                noMatchText="No requirements match this search."
              />
            </PeekBlock>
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
