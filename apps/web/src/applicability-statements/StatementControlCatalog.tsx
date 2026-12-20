import { formatCount, formatDate } from "../ui/format";
import { auditText } from "../i18n/audit-review";
import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Selector } from "@astryxdesign/core/Selector";
import { Tab, TabList } from "@astryxdesign/core/TabList";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useCallback, useEffect, useId, useMemo, useState } from "react";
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

/** What the Notes tab changes on one selected control. */
export type EntryUpdate = Partial<Pick<DraftEntry, "rationale" | "implementationStatus" | "applicability" | "applicabilityRationale">>;

type ControlApplicability = Control["applicability"];

const APPLICABILITY_FILTER: readonly { value: ControlApplicability; label: string }[] = [
  { value: "applicable", get label() { return applicabilityLabels.applicable; } },
  { value: "excluded", get label() { return applicabilityLabels.excluded; } },
];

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

  // Read the whole workspace before choosing the initial selection.
  const nextBefore = page?.nextBefore ?? null;
  useEffect(() => {
    if (active && status === "ready" && nextBefore !== null) void load(nextBefore);
  }, [active, load, nextBefore, status]);

  const loadMore = useCallback(() => {
    if (page?.nextBefore) void load(page.nextBefore);
  }, [load, page]);

  return {
    items: page?.items ?? [],
    hasPage: page !== undefined,
    hasMore: page?.nextBefore !== null && page?.nextBefore !== undefined,
    /** Every page is read: the list is the workspace's whole control set. */
    complete: page !== undefined && page.nextBefore === null && status === "ready",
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
  onEditEntry: (id: string, update: EntryUpdate) => void;
  onBlurRationale: (id: string) => void;
  onAccessError: (failure: unknown) => void;
}) {
  const { t } = useTranslation("audit-review");
  const { t: tc } = useTranslation("controls-frameworks");
  const applicability = entry.applicability ?? entry.control.applicability;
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
              <MetadataListItem label={t("controlTitle")}>
                <WrittenText>{entry.control.title}</WrittenText>
              </MetadataListItem>
              <MetadataListItem label={t("objective")}>
                <WrittenText>{entry.control.objective}</WrittenText>
              </MetadataListItem>
              <MetadataListItem label={t("scope")}>
                <WrittenText>{entry.control.scope}</WrittenText>
              </MetadataListItem>
              <MetadataListItem label={t("sourceApplicability")}>
                {applicabilityLabels[entry.control.applicability]}
              </MetadataListItem>
              {entry.control.applicabilityRationale && (
                <MetadataListItem label={t("controlRationale")}>
                  <WrittenText>{entry.control.applicabilityRationale}</WrittenText>
                </MetadataListItem>
              )}
            </Facts>
          </ContentStack>
        ) : (
          <Actions>
            <Button
              type="button"
              label={t("chooseAnEarlierRevision")}
              variant="ghost"
              isDisabled={disabled}
              onClick={() => setShowOlder(true)}
            />
          </Actions>
        )
      )}
      {/* Applicability lives on the control: a change here revises the control when the statement is saved. */}
      <Selector
        label={tc("applicability")}
        value={applicability}
        options={APPLICABILITY_FILTER.map(({ value, label }) => ({ value, label }))}
        isDisabled={disabled}
        onChange={(value) => {
          if (value !== null && isControlApplicability(value)) onEditEntry(entry.control.id, { applicability: value });
        }}
      />
      {applicability === "excluded" && (
        <TextArea
          label={tc("applicabilityRationale")}
          value={entry.applicabilityRationale ?? entry.control.applicabilityRationale ?? ""}
          onChange={(value) => onEditEntry(entry.control.id, { applicabilityRationale: value })}
          isDisabled={disabled}
          rows={2}
          status={fieldStatus(problem, `applicability:${entry.control.id}`)}
        />
      )}
      <TextArea
        label={t("statementRationale")}
        value={entry.rationale}
        onChange={(value) => onEditEntry(entry.control.id, { rationale: value })}
        onBlur={() => onBlurRationale(entry.control.id)}
        isOptional
        isDisabled={disabled}
        rows={3}
        status={fieldStatus(problem, `rationale:${entry.control.id}`)}
      />
      <Selector
        label={t("implementationStatus")}
        value={entry.implementationStatus}
        options={Object.entries(implementationLabels).map(([value, label]) => ({ value, label }))}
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
  footerNote,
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
  footerNote: string;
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
  onEditEntry: (id: string, update: EntryUpdate) => void;
  onBlurRationale: (id: string) => void;
  onSelectEditing: (id: string | undefined) => void;
}) {
  const { t: tc } = useTranslation("controls-frameworks");
  const { t } = useTranslation("audit-review");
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
    if (catalog.applicabilities.length > 0
      && !catalog.applicabilities.includes(pinned?.applicability ?? active.applicability)) return false;
    return matchesSearch(control, pinned, catalog.search.trim());
  }), [catalog.applicabilities, catalog.items, catalog.search, selected]);

  // The Revised column says something only when the controls were revised on different days.
  const showRevised = useMemo(
    () => new Set(catalog.items.map((control) => formatDate(control.revisedAt))).size > 1,
    [catalog.items],
  );

  const showApplicability = new Set(catalog.items.map((control) => {
    const entry = selected.get(control.id);
    return entry?.applicability ?? entry?.control.applicability ?? control.applicability;
  })).size > 1;

  const records: PickerRecord[] = useMemo(() => visibleControls.map((control) => {
    const pinned = selected.get(control.id);
    const active = pinned?.control ?? control;
    const revisionText = pinned && pinned.control.revision !== control.revision
      ? auditText("revisionOf", { revision: formatCount(pinned.control.revision), total: formatCount(control.revision) })
      : active.revision > 1 ? auditText("revisionNumber", { revision: formatCount(active.revision) }) : "";
    return {
      key: control.id,
      title: active.title,
      kind: revisionText,
      result: showApplicability ? <Text>{applicabilityLabels[pinned?.applicability ?? active.applicability]}</Text> : undefined,
      date: showRevised ? <DateText value={active.revisedAt} /> : undefined,
    };
  }), [selected, showApplicability, showRevised, visibleControls]);

  const selectedEntries = useMemo(() => [...selected.values()], [selected]);
  const trayItems: TrayItem[] = useMemo(() => selectedEntries.map(({ control }) => ({
    key: control.id,
    label: control.title,
    onRemove: () => onRemove(control.id),
  })), [onRemove, selectedEntries]);

  const selectedOptions = useMemo(() => selectedEntries.map(({ control, rationale, implementationStatus, applicability }) => ({
    value: control.id,
    label: control.title,
    description: [
      control.revision > 1 ? auditText("revisionNumber", { revision: formatCount(control.revision) }) : null,
      applicabilityLabels[applicability ?? control.applicability],
      implementationStatus ? implementationLabels[implementationStatus] : null,
      rationale.trim() ? auditText("rationaleAdded") : null,
    ].filter(Boolean).join(" · "),
  })), [selectedEntries]);

  const editingEntry = (editingId ? selected.get(editingId) : undefined) ?? selectedEntries[0];
  const latestEditingControl = editingEntry ? (controlsById.get(editingEntry.control.id) ?? editingEntry.control) : undefined;
  const loading = !catalog.hasPage && catalog.status === "loading";
  const loadingMore = catalog.hasPage && catalog.status === "loading";
  const loadError = catalog.status === "error"
    ? (catalog.hasPage ? t("couldNotLoadMoreControls") : t("couldNotLoadControls"))
    : undefined;

  return (
    <>
      <TabList
        data-picker-tabs="true"
        role="tablist"
        value={activeTab}
        onChange={(value) => onTabChange(value === "notes" ? "notes" : "controls")}
        aria-label={t("statementControls")}
      >
        <Tab id={controlsTabId} value="controls" label={t("selectControls")} panelId={controlsPanelId} />
        <Tab
          id={notesTabId}
          value="notes"
          label={t("notesRevisions")}
          panelId={notesPanelId}
        />
      </TabList>
      {activeTab === "controls" ? (
        <ContentStack id={controlsPanelId} role="tabpanel" aria-labelledby={controlsTabId}>
          <RecordPicker
            label={t("controls")}
            columns={{ record: t("control"), result: showApplicability ? t("applicability") : null, date: showRevised ? t("revised") : null }}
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
            selectAllLabel={tc("selectAll")}
            compactFilters
            liveSearch
            search={catalog.search}
            onSearch={catalog.setSearch}
            searchLabel={t("searchControls")}
            searchDescription={t("matchesControlTitleOrScopePressEnterTo")}
            filters={[{
              label: t("applicability"),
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
            emptyText={t("noControlsAreAvailableInThisWorkspaceYet")}
            noMatchText={catalog.hasMore
              ? t("noLoadedControlsMatchThisSearchLoadMore")
              : t("noControlsMatchThisSearch")}
          />
        </ContentStack>
      ) : (
        <ContentStack id={notesPanelId} role="tabpanel" aria-labelledby={notesTabId}>
          {editingEntry && latestEditingControl ? (
            <>
              <Selector
                label={t("selectedControl")}
                placeholder={t("chooseASelectedControl")}
                options={selectedOptions}
                value={editingEntry.control.id}
                hasSearch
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
              title={t("noControlsSelectedYet")}
              description={t("selectControlsFirstToAddARationaleImplementation")}
              actions={<Button type="button" label={t("selectControls")} variant="secondary" onClick={() => onTabChange("controls")} />}
            />
          )}
        </ContentStack>
      )}
      <FormDrawerFooterContent>
        <SelectionTray note={footerNote} items={trayItems} count={selected.size} isDisabled={disabled} />
      </FormDrawerFooterContent>
    </>
  );
}
