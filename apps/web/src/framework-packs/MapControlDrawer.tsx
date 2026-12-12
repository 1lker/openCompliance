import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { listControls, type Control } from "../controls/transport";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { DateText } from "../ui/DateText";
import { FormDrawer, FormDrawerFooterContent } from "../ui/overlay/FormDrawer";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { personName, personStatus } from "../ui/Person";
import {
  RecordPicker,
  SelectionTray,
  usePickerSelection,
  type PickerRecord,
  type TrayItem,
} from "../ui/pickers/RecordPicker";
import { mapControl, type PackKey, type Requirement } from "./transport";

export type MapStart = { requirement: string | null; controlId: string | null };

function controlReference(control: Control): string | undefined {
  if (control.owner) {
    return [personName(control.owner), personStatus(control.owner, control.ownerActive)].filter(Boolean).join(" · ");
  }
  return control.scope || undefined;
}

export default function MapControlDrawer({ access, pack, requirements, start, isOpen, onClose, onMapped, onScopeFailure }: {
  access: WorkspaceAccess;
  pack: PackKey;
  requirements: Requirement[];
  start: MapStart;
  isOpen: boolean;
  onClose: () => void;
  onMapped: (requirementIdentifier: string, mappedSummary: string) => void;
  onScopeFailure: (failure: unknown) => boolean;
}) {
  const [controls, setControls] = useState<Control[]>();
  const [loading, setLoading] = useState(false);
  const [retrying, setRetrying] = useState(false);
  const [loadError, setLoadError] = useState("");
  const [retryCursor, setRetryCursor] = useState<string | null>(null);
  const [search, setSearch] = useState("");
  const [requirementId, setRequirementId] = useState<string>();
  const { selectedIds, selectedSet, setSelectedIds, toggleOne, toggleMany, removeKey } = usePickerSelection();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const requests = useRef(new Map<string, string>());
  const lifetime = useRef<AbortController | null>(null);
  const readAbort = useRef<AbortController | null>(null);

  /** Loads every control page in turn so the record picker searches the full register without a Load more button. */
  async function loadFrom(startBefore: string | null) {
    const outer = lifetime.current?.signal;
    if (!outer || outer.aborted) return;
    readAbort.current?.abort();
    const read = new AbortController();
    readAbort.current = read;
    const signal = AbortSignal.any([outer, read.signal]);
    setLoadError("");
    setLoading(startBefore === null);
    setRetrying(startBefore !== null);
    let cursor = startBefore;
    const seenCursors = new Set<string>(cursor ? [cursor] : []);
    let loadedAny = startBefore !== null;
    try {
      while (true) {
        const pageCursor = cursor;
        const page = await listControls(access, pageCursor, withRequestTimeout(signal));
        if (signal.aborted) return;
        setControls((current) => {
          const base = pageCursor === null ? [] : current ?? [];
          const known = new Set(base.map((item) => item.id));
          return [...base, ...page.controls.filter((item) => !known.has(item.id))];
        });
        loadedAny = true;
        if (!page.nextBefore || seenCursors.has(page.nextBefore)) {
          setRetryCursor(null);
          setLoading(false);
          setRetrying(false);
          return;
        }
        seenCursors.add(page.nextBefore);
        cursor = page.nextBefore;
      }
    } catch (failure) {
      if (signal.aborted) return;
      setLoading(false);
      setRetrying(false);
      if (!onScopeFailure(failure)) {
        setRetryCursor(cursor);
        setLoadError(loadedAny ? "Could not load all controls." : "Could not load controls.");
      }
    }
  }

  useEffect(() => {
    if (!isOpen) return;
    const controller = new AbortController();
    lifetime.current = controller;
    setControls(undefined);
    setSearch("");
    setLoadError("");
    setRetrying(false);
    setRetryCursor(null);
    setRequirementId(start.requirement ?? undefined);
    setSelectedIds(start.controlId ? [start.controlId] : []);
    setError("");
    void loadFrom(null);
    return () => {
      readAbort.current?.abort();
      controller.abort();
    };
  }, [isOpen, setSelectedIds]);

  const mappable = requirements.filter((requirement) => requirement.state !== "section");
  const chosen = mappable.find((requirement) => requirement.identifier === requirementId);
  const mapped = new Set(chosen?.controls.map((control) => control.controlId));
  const requirementOptions = mappable.map((requirement) => ({
    value: requirement.identifier, label: `${requirement.identifier} ${requirement.title}`,
  }));
  const availableControls = (controls ?? []).filter((control) => !mapped.has(control.id));
  const needle = search.trim().toLowerCase();
  const visibleControls = availableControls.filter((control) => {
    if (!needle) return true;
    const owner = control.owner ? personName(control.owner) : "";
    return `${control.title} ${control.objective} ${control.scope} ${owner}`.toLowerCase().includes(needle);
  });
  const controlRecords: PickerRecord[] = visibleControls.map((control) => {
    const reviewDate = control.reviewDueOn === undefined ? control.nextReviewOn : control.reviewDueOn;
    return {
      key: control.id,
      title: control.title,
      kind: controlReference(control) ?? "",
      result: <Text color="secondary">{control.applicability === "excluded" ? "Excluded" : "Applicable"}</Text>,
      date: reviewDate
        ? <DateText value={reviewDate} />
        : <Text color="secondary">No review date</Text>,
    };
  });
  const incomplete = loading || retrying || Boolean(loadError);
  const byId = new Map((controls ?? []).map((control) => [control.id, control]));
  const loadedSelected = selectedIds
    .map((id) => byId.get(id))
    .filter((control): control is Control => control !== undefined);
  const hasUnloadedSelection = selectedIds.some((id) => !byId.has(id));
  const hasAlreadyMappedSelection = loadedSelected.some((control) => mapped.has(control.id));
  const trayItems: TrayItem[] = loadedSelected.map((control) => ({
    key: control.id,
    label: control.title,
    warning: mapped.has(control.id)
      ? <Text type="supporting" color="secondary">Already mapped to this requirement</Text>
      : undefined,
    onRemove: () => removeKey(control.id),
  }));
  const missing = !requirementId
    ? "Choose a requirement."
    : selectedIds.length === 0
      ? !incomplete && controls && controls.length > 0 && availableControls.length === 0
        ? "All controls are already mapped to this requirement."
        : "Choose at least one control."
      : hasUnloadedSelection
        ? loading || retrying
          ? ""
          : loadError
            ? "Could not load the selected control. Retry or choose another control."
            : "The selected control is not available. Choose another control."
        : hasAlreadyMappedSelection
          ? "Remove controls that are already mapped to this requirement."
          : "";

  async function submit() {
    const signal = lifetime.current?.signal;
    if (!signal || !requirementId || loadedSelected.length === 0 || hasUnloadedSelection || hasAlreadyMappedSelection || busy) return;
    setBusy(true);
    setError("");
    const mappedControls: Control[] = [];
    const remaining = [...selectedIds];
    try {
      for (const control of loadedSelected) {
        const key = `${requirementId}:${control.id}`;
        const requestId = requests.current.get(key) ?? createRequestId();
        requests.current.set(key, requestId);
        await mapControl(access, pack, requirementId, control.id, requestId, withRequestTimeout(signal));
        if (signal.aborted) return;
        requests.current.delete(key);
        mappedControls.push(control);
        const index = remaining.indexOf(control.id);
        if (index >= 0) remaining.splice(index, 1);
      }
      const summary = mappedControls.length === 1
        ? mappedControls[0]!.title
        : `${mappedControls.length} controls`;
      onMapped(requirementId, summary);
    } catch (failure) {
      if (signal.aborted) return;
      if (mappedControls.length > 0) setSelectedIds(remaining);
      if (!onScopeFailure(failure)) setError("Could not map the control. Try again.");
    } finally {
      if (!signal.aborted) setBusy(false);
    }
  }

  const startIds = start.controlId ? [start.controlId] : [];
  const selectionChanged = selectedIds.length !== startIds.length || selectedIds.some((id, idx) => id !== startIds[idx]);
  const submitLabel = loadedSelected.length > 1 ? `Map ${loadedSelected.length} controls` : "Map control";

  return (
    <FormDrawer
      isOpen={isOpen}
      title="Map control"
      size="wide"
      subtitle="Link one or more controls to the requirement they cover."
      onClose={onClose}
      onSubmit={() => void submit()}
      submitLabel={submitLabel}
      isSubmitting={busy}
      isSubmitDisabled={(loading || retrying) && hasUnloadedSelection}
      disabledReason={missing || undefined}
      isDirty={requirementId !== (start.requirement ?? undefined) || selectionChanged}
      error={error || undefined}
    >
      <Selector
        label="Requirement"
        options={requirementOptions}
        value={requirementId}
        onChange={(value) => setRequirementId(value ?? undefined)}
        hasSearch
        isDisabled={busy}
        placeholder="Choose a requirement"
      />
      <PeekBlock title="Controls">
        <RecordPicker
          label="Controls"
          columns={{ record: "Control", result: "Applicability", date: "Next review" }}
          records={controlRecords}
          selectedKeys={selectedSet}
          count={loadedSelected.length}
          onToggle={toggleOne}
          onToggleAll={toggleMany}
          search={search}
          onSearch={setSearch}
          liveSearch
          searchLabel="Search controls"
          searchDescription="Matches the control title, objective or scope."
          loading={loading || (retrying && controlRecords.length === 0)}
          error={loadError || undefined}
          onRetry={() => void loadFrom(retryCursor)}
          hasMore={false}
          loadingMore={false}
          onLoadMore={() => undefined}
          isDisabled={busy}
          emptyText={!incomplete && controls && controls.length > 0
            ? "All controls are already mapped to this requirement."
            : "No controls yet. Create a control in Controls first."}
          noMatchText="No controls match this search."
        />
      </PeekBlock>
      <FormDrawerFooterContent>
        <SelectionTray items={trayItems} count={loadedSelected.length} isDisabled={busy} />
      </FormDrawerFooterContent>
    </FormDrawer>
  );
}
