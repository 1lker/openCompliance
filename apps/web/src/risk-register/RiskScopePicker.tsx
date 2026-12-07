import { Button } from "@astryxdesign/core/Button";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useMemo, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { useIsNarrow } from "../my-work/useIsNarrow";
import { listScopeEntries, scopeKinds, type ScopeEntry } from "../program-scope/transport";
import { useScopeRecords } from "../program-scope/useScopeRecords";
import { DateText } from "../ui/DateText";
import { FormDrawerFooterContent } from "../ui/overlay/FormDrawer";
import { RecordPicker, SelectionTray, type PickerRecord, type TrayItem } from "../ui/pickers/RecordPicker";
import { WrittenText } from "../ui/WrittenText";
import type { RiskScopeSelection } from "./transport";

const MAX_SCOPE_ENTRIES = 30;

const KIND_OPTIONS = Object.entries(scopeKinds).map(([value, label]) => ({ value, label }));

type PickerProps = {
  access: WorkspaceAccess;
  selected: RiskScopeSelection[];
  onChange: (selected: RiskScopeSelection[]) => void;
  onAccessError: (failure: unknown) => void;
  disabled: boolean;
};

function matchesScope(entry: ScopeEntry, query: string, kinds: readonly string[]): boolean {
  if (kinds.length > 0 && !kinds.includes(entry.kind)) return false;
  const text = query.trim().toLowerCase();
  if (!text) return true;
  return entry.name.toLowerCase().includes(text)
    || entry.description.toLowerCase().includes(text)
    || scopeKinds[entry.kind].toLowerCase().includes(text);
}

function ScopeChoices({ access, selected, onChange, onAccessError, disabled }: PickerProps) {
  const read = useCallback((before: string | null, signal: AbortSignal) => listScopeEntries(access, before, signal), [access]);
  const records = useScopeRecords(read, onAccessError);
  const [search, setSearch] = useState("");
  const [kinds, setKinds] = useState<string[]>([]);
  const cursor = records.page?.nextBefore ?? null;
  const loaded = records.page?.items ?? [];
  const visible = useMemo(
    () => loaded.filter((entry) => matchesScope(entry, search, kinds)),
    [kinds, loaded, search],
  );
  const byId = useMemo(() => new Map(loaded.map((entry) => [entry.id, entry])), [loaded]);
  const selectedKeys = useMemo(() => new Set(selected.map(({ id }) => id)), [selected]);

  const pickerRecords: PickerRecord[] = visible.map((entry) => ({
    key: entry.id,
    title: entry.name,
    kind: scopeKinds[entry.kind],
    result: <WrittenText type="supporting" color="secondary">{entry.description}</WrittenText>,
    date: <DateText value={entry.createdAt} />,
  }));

  function toggleOne(record: PickerRecord, checked: boolean) {
    if (checked) {
      if (selected.length >= MAX_SCOPE_ENTRIES || selectedKeys.has(record.key)) return;
      const entry = byId.get(record.key);
      if (entry) onChange([...selected, entry]);
    } else {
      onChange(selected.filter(({ id }) => id !== record.key));
    }
  }

  function toggleMany(rows: PickerRecord[], checked: boolean) {
    if (checked) {
      const additions: RiskScopeSelection[] = [];
      for (const row of rows) {
        if (selected.length + additions.length >= MAX_SCOPE_ENTRIES) break;
        if (selectedKeys.has(row.key)) continue;
        const entry = byId.get(row.key);
        if (entry) additions.push(entry);
      }
      if (additions.length > 0) onChange([...selected, ...additions]);
    } else {
      const removed = new Set(rows.map(({ key }) => key));
      onChange(selected.filter(({ id }) => !removed.has(id)));
    }
  }

  return (
    <RecordPicker
      label="Scope entries"
      records={pickerRecords}
      selectedKeys={selectedKeys}
      count={selected.length}
      limit={MAX_SCOPE_ENTRIES}
      onToggle={toggleOne}
      onToggleAll={toggleMany}
      search={search}
      onSearch={setSearch}
      searchLabel="Search scope entries"
      searchDescription="Matches the name, type or description. Press Enter to search."
      filters={[{ label: "Type", options: KIND_OPTIONS, value: kinds, onChange: setKinds }]}
      loading={records.status === "loading" && !records.page}
      error={records.status === "error" ? "Could not load scope entries." : undefined}
      onRetry={() => void records.load(cursor)}
      hasMore={cursor !== null}
      loadingMore={records.status === "loading" && Boolean(records.page)}
      onLoadMore={() => void records.load(cursor)}
      isDisabled={disabled}
      emptyText="No scope entries are recorded in this workspace."
      noMatchText="No scope entries match this search."
    />
  );
}

/**
 * Scope entry selector inside RiskForm: uses the shared RecordPicker and SelectionTray with names
 * and types only (no raw IDs), loading the scope catalog only when opened.
 */
export default function RiskScopePicker(props: PickerProps) {
  const [open, setOpen] = useState(false);
  const narrow = useIsNarrow();
  const { selected, onChange, disabled } = props;
  const trayItems: TrayItem[] = selected.map((entry) => ({
    key: entry.id,
    label: entry.name,
    detail: <Text type="supporting" color="secondary">{scopeKinds[entry.kind]}</Text>,
    onRemove: () => onChange(selected.filter(({ id }) => id !== entry.id)),
  }));
  const trigger = (
    <Button
      label={open ? "Hide scope choices" : "Choose scope entries"}
      variant="secondary"
      width={narrow ? "100%" : undefined}
      aria-expanded={open}
      aria-controls={open ? "risk-scope-choices" : undefined}
      isDisabled={disabled}
      onClick={() => setOpen((current) => !current)}
    />
  );

  return (
    <VStack as="section" aria-labelledby="risk-scope-heading" gap={2}>
      {narrow ? (
        <VStack gap={2}>
          <Heading id="risk-scope-heading" level={3} accessibilityLevel={2}>Scope entries</Heading>
          {trigger}
        </VStack>
      ) : (
        <HStack gap={2} justify="between" vAlign="center" wrap="wrap">
          <Heading id="risk-scope-heading" level={3} accessibilityLevel={2}>Scope entries</Heading>
          {trigger}
        </HStack>
      )}
      {!open && selected.length > 0 && (
        <SelectionTray items={trayItems} count={selected.length} limit={MAX_SCOPE_ENTRIES} isDisabled={disabled} />
      )}
      {open && (
        <VStack id="risk-scope-choices" gap={2}>
          <ScopeChoices {...props} />
          <FormDrawerFooterContent>
            <SelectionTray items={trayItems} count={selected.length} limit={MAX_SCOPE_ENTRIES} isDisabled={disabled} />
          </FormDrawerFooterContent>
        </VStack>
      )}
    </VStack>
  );
}
