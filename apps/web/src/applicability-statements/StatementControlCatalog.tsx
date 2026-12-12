import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Selector } from "@astryxdesign/core/Selector";
import { Tab, TabList } from "@astryxdesign/core/TabList";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useCallback, useId, useMemo, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { listControlChoices } from "../controls/controlChoices";
import OlderControlRevisions from "../controls/OlderControlRevisions";
import type { Control } from "../controls/transport";
import { useScopeRecords } from "../program-scope/useScopeRecords";
import { DateText } from "../ui/DateText";
import { fieldStatus, type FieldProblem } from "../ui/feedback";
import { Actions, ContentStack, Facts } from "../ui/layout";
import { FormDrawerFooterContent } from "../ui/overlay/FormDrawer";
import { RecordPicker, SelectionTray, type PickerRecord, type TrayItem } from "../ui/pickers/RecordPicker";
import { WrittenText } from "../ui/WrittenText";
import {
  applicabilityLabels, implementationLabels, isImplementation,
  type DraftEntry, type StatementField,
} from "./transport";

export type StatementControlsTab = "controls" | "notes";

type ControlApplicability = Control["applicability"];

const APPLICABILITY_FILTER: readonly { value: ControlApplicability; label: string }[] = [
  { value: "applicable", label: applicabilityLabels.applicable },
  { value: "excluded", label: applicabilityLabels.excluded },
];

const STATUS_OPTIONS = Object.entries(implementationLabels).map(([value, label]) => ({ value, label }));

function isControlApplicability(value: string): value is ControlApplicability {
  return value === "applicable" || value === "excluded";
}

function matchesSearch(control: Control, pinned: DraftEntry | undefined, query: string) {
  if (!query) return true;
  const needle = query.toLowerCase();
  const candidates = pinned ? [control, pinned.control] : [control];
  return candidates.some((candidate) =>
    candidate.title.toLowerCase().includes(needle)
    || candidate.scope.toLowerCase().includes(needle)
    || candidate.objective.toLowerCase().includes(needle),
  );
}

/** Loads available controls page by page and keeps search and filter state across drawer steps. */
export function useStatementControlCatalog(
  access: WorkspaceAccess,
  active: boolean,
  onAccessError: (failure: unknown) => void,
) {
  const read = useMemo(
    () => active ? (before: string | null, signal: AbortSignal) => listControlChoices(access, before, signal) : null,
    [access, active],
  );
  const catalog = useScopeRecords(read, onAccessError);
  const [search, setSearch] = useState("");
  const [applicabilities, setApplicabilities] = useState<ControlApplicability[]>([]);
  const load = catalog.load;
  const page = catalog.page;
  const status = catalog.status;

  const retry = useCallback(() => {
    void load(page ? page.nextBefore : null);
  }, [load, page]);

  const loadMore = useCallback(() => {
    if (page?.nextBefore) void load(page.nextBefore);
  }, [load, page]);

  return {
    items: page?.items ?? [],
    hasPage: page !== undefined,
    hasMore: page?.nextBefore !== null && page?.nextBefore !== undefined,
    status,
    search,
    setSearch,
    applicabilities,
    setApplicabilities,
    retry,
    loadMore,
  };
}

export type StatementControlCatalogState = ReturnType<typeof useStatementControlCatalog>;

function SelectedControlEditor({
  access,
  latestControl,
  entry,
  disabled,
  problem,
  onReplaceControl,
  onEditEntry,
  onBlurRationale,
  onAccessError,
}: {
  access: WorkspaceAccess;
  latestControl: Control;
  entry: DraftEntry;
  disabled: boolean;
  problem: FieldProblem<StatementField> | null;
  onReplaceControl: (control: Control) => void;
  onEditEntry: (id: string, update: Partial<Pick<DraftEntry, "rationale" | "implementationStatus">>) => void;
  onBlurRationale: (id: string) => void;
  onAccessError: (failure: unknown) => void;
}) {
  const [showOlder, setShowOlder] = useState(entry.control.revision < latestControl.revision);
  const canChooseEarlier = latestControl.revision > 1;

  return (
    <ContentStack>
      {canChooseEarlier && (
        showOlder ? (
          <ContentStack>
            <OlderControlRevisions
              id="statement-control-revisions"
              access={access}
              control={latestControl}
              selected={entry.control}
              onSelect={onReplaceControl}
              onAccessError={onAccessError}
              disabled={disabled}
            />
            <Facts placement="stack">
              <MetadataListItem label="Control title">
                <WrittenText>{entry.control.title}</WrittenText>
              </MetadataListItem>
              <MetadataListItem label="Objective">
                <WrittenText>{entry.control.objective}</WrittenText>
              </MetadataListItem>
              <MetadataListItem label="Scope">
                <WrittenText>{entry.control.scope}</WrittenText>
              </MetadataListItem>
              <MetadataListItem label="Source applicability">
                {applicabilityLabels[entry.control.applicability]}
              </MetadataListItem>
              {entry.control.applicabilityRationale && (
                <MetadataListItem label="Control rationale">
                  <WrittenText>{entry.control.applicabilityRationale}</WrittenText>
                </MetadataListItem>
              )}
            </Facts>
          </ContentStack>
        ) : (
          <Actions>
            <Button
              type="button"
              label="Choose an earlier revision"
              variant="ghost"
              isDisabled={disabled}
              onClick={() => setShowOlder(true)}
            />
          </Actions>
        )
      )}
      <TextArea
        label="Statement rationale"
        value={entry.rationale}
        onChange={(value) => onEditEntry(entry.control.id, { rationale: value })}
        onBlur={() => onBlurRationale(entry.control.id)}
        isOptional
        isDisabled={disabled}
        rows={3}
        status={fieldStatus(problem, `rationale:${entry.control.id}`)}
      />
      <Selector
        label="Implementation status"
        value={entry.implementationStatus}
        options={STATUS_OPTIONS}
        hasClear
        isOptional
        isDisabled={disabled}
        onChange={(value) => {
          if (value === null || isImplementation(value)) {
            onEditEntry(entry.control.id, { implementationStatus: value });
          }
        }}
      />
    </ContentStack>
  );
}

export default function StatementControlCatalog({
  access,
  catalog,
  selected,
  editingId,
  activeTab,
  onTabChange,
  disabled,
  problem,
  onAccessError,
  onPin,
  onBulkPin,
  onRemove,
  onBulkRemove,
  onEditEntry,
  onBlurRationale,
  onSelectEditing,
}: {
  access: WorkspaceAccess;
  catalog: StatementControlCatalogState;
  selected: ReadonlyMap<string, DraftEntry>;
  editingId?: string;
  activeTab: StatementControlsTab;
  onTabChange: (tab: StatementControlsTab) => void;
  disabled: boolean;
  problem: FieldProblem<StatementField> | null;
  onAccessError: (failure: unknown) => void;
  onPin: (control: Control) => void;
  onBulkPin: (controls: Control[]) => void;
  onRemove: (id: string) => void;
  onBulkRemove: (ids: string[]) => void;
  onEditEntry: (id: string, update: Partial<Pick<DraftEntry, "rationale" | "implementationStatus">>) => void;
  onBlurRationale: (id: string) => void;
  onSelectEditing: (id: string | undefined) => void;
}) {
  const baseId = useId();
  const controlsTabId = `${baseId}-controls-tab`;
  const notesTabId = `${baseId}-notes-tab`;
  const controlsPanelId = `${baseId}-controls-panel`;
  const notesPanelId = `${baseId}-notes-panel`;
  const controlsById = useMemo(
    () => new Map(catalog.items.map((control) => [control.id, control])),
    [catalog.items],
  );
  const selectedKeys = useMemo(() => new Set(selected.keys()), [selected]);

  const visibleControls = useMemo(() => catalog.items.filter((control) => {
    const pinned = selected.get(control.id);
    const active = pinned?.control ?? control;
    if (catalog.applicabilities.length > 0 && !catalog.applicabilities.includes(active.applicability)) return false;
    return matchesSearch(control, pinned, catalog.search.trim());
  }), [catalog.applicabilities, catalog.items, catalog.search, selected]);

  const records: PickerRecord[] = useMemo(() => visibleControls.map((control) => {
    const pinned = selected.get(control.id);
    const active = pinned?.control ?? control;
    const revisionText = pinned && pinned.control.revision !== control.revision
      ? `Revision ${pinned.control.revision} of ${control.revision}`
      : `Revision ${active.revision}`;
    return {
      key: control.id,
      title: active.title,
      kind: revisionText,
      result: <Text>{applicabilityLabels[active.applicability]}</Text>,
      date: <DateText value={active.revisedAt} />,
    };
  }), [selected, visibleControls]);

  const selectedEntries = useMemo(() => [...selected.values()], [selected]);
  const trayItems: TrayItem[] = useMemo(() => selectedEntries.map(({ control }) => ({
    key: control.id,
    label: control.title,
    onRemove: () => onRemove(control.id),
  })), [onRemove, selectedEntries]);

  const selectedOptions = useMemo(() => selectedEntries.map(({ control, rationale, implementationStatus }) => ({
    value: control.id,
    label: control.title,
    description: [
      `Revision ${control.revision}`,
      applicabilityLabels[control.applicability],
      implementationStatus ? implementationLabels[implementationStatus] : null,
      rationale.trim() ? "Rationale added" : null,
    ].filter(Boolean).join(" · "),
  })), [selectedEntries]);

  const editingEntry = (editingId ? selected.get(editingId) : undefined) ?? selectedEntries[0];
  const latestEditingControl = editingEntry ? (controlsById.get(editingEntry.control.id) ?? editingEntry.control) : undefined;
  const loading = !catalog.hasPage && catalog.status === "loading";
  const loadingMore = catalog.hasPage && catalog.status === "loading";
  const loadError = catalog.status === "error"
    ? (catalog.hasPage ? "Could not load more controls." : "Could not load controls.")
    : undefined;

  return (
    <>
      <TabList
        role="tablist"
        value={activeTab}
        onChange={(value) => onTabChange(value === "notes" ? "notes" : "controls")}
        aria-label="Statement controls"
      >
        <Tab id={controlsTabId} value="controls" label="Select controls" panelId={controlsPanelId} />
        <Tab
          id={notesTabId}
          value="notes"
          label={selected.size > 0 ? `Notes & revisions (${selected.size})` : "Notes & revisions"}
          panelId={notesPanelId}
        />
      </TabList>
      {activeTab === "controls" ? (
        <ContentStack id={controlsPanelId} role="tabpanel" aria-labelledby={controlsTabId}>
          <RecordPicker
            label="Controls"
            columns={{ record: "Control", result: "Applicability", date: "Revised" }}
            records={records}
            selectedKeys={selectedKeys}
            count={selected.size}
            onToggle={(record, checked) => {
              if (checked) {
                const control = controlsById.get(record.key);
                if (control) onPin(control);
              } else {
                onRemove(record.key);
              }
            }}
            onToggleAll={(rows, checked) => {
              if (checked) {
                const controls = rows.flatMap((row) => controlsById.get(row.key) ?? []);
                onBulkPin(controls);
              } else {
                onBulkRemove(rows.map((row) => row.key));
              }
            }}
            search={catalog.search}
            onSearch={catalog.setSearch}
            searchLabel="Search controls"
            searchDescription="Matches control title or scope. Press Enter to search."
            filters={[{
              label: "Applicability",
              options: APPLICABILITY_FILTER,
              value: catalog.applicabilities,
              onChange: (values) => catalog.setApplicabilities(values.filter(isControlApplicability)),
            }]}
            loading={loading}
            error={loadError}
            onRetry={catalog.retry}
            hasMore={catalog.hasMore}
            loadingMore={loadingMore}
            onLoadMore={catalog.loadMore}
            isDisabled={disabled}
            emptyText="No controls are available in this workspace yet."
            noMatchText={catalog.hasMore
              ? "No loaded controls match this search. Load more controls to search further."
              : "No controls match this search."}
          />
        </ContentStack>
      ) : (
        <ContentStack id={notesPanelId} role="tabpanel" aria-labelledby={notesTabId}>
          {editingEntry && latestEditingControl ? (
            <>
              <Selector
                label="Selected control"
                placeholder="Choose a selected control"
                options={selectedOptions}
                value={editingEntry.control.id}
                hasSearch
                isOptional
                isDisabled={disabled}
                onChange={(value) => onSelectEditing(value)}
              />
              <SelectedControlEditor
                key={editingEntry.control.id}
                access={access}
                latestControl={latestEditingControl}
                entry={editingEntry}
                disabled={disabled}
                problem={problem}
                onReplaceControl={onPin}
                onEditEntry={onEditEntry}
                onBlurRationale={onBlurRationale}
                onAccessError={onAccessError}
              />
            </>
          ) : (
            <EmptyState
              isCompact
              headingLevel={3}
              title="No controls selected yet"
              description="Select controls first to add a rationale, implementation status, or earlier revision."
              actions={<Button type="button" label="Select controls" variant="secondary" onClick={() => onTabChange("controls")} />}
            />
          )}
        </ContentStack>
      )}
      <FormDrawerFooterContent>
        <SelectionTray items={trayItems} count={selected.size} isDisabled={disabled} />
      </FormDrawerFooterContent>
    </>
  );
}
