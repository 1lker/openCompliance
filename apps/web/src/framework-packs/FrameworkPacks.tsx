import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { SegmentedControl, SegmentedControlItem } from "@astryxdesign/core/SegmentedControl";
import { Table } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { workspaceHref } from "../routes/paths";
import { CheckTimestamp } from "../WorkspaceOverview";
import { WorkspacePending } from "../WorkspaceFeedback";
import GapView from "./GapView";
import { ActiveSince, OriginLabel, PackStatus, packHref, packSearch } from "./pack-display";
import { listPacks, newRequestId, packKey, parsePackKey, setActivation, type PackSummary } from "./transport";
import { useFrameworkResource, useIsNarrow } from "./useFrameworkPacks";
import "./framework-packs.css";
import { useActionToast } from "../ui/feedback";

type Props = {
  access: WorkspaceAccess;
  search: string;
  onNavigateSearch: (nextSearch: string, options?: { replace?: boolean }) => void;
  onAccessChange: (error?: ApiError) => void;
};

type StateFilter = "all" | "active" | "inactive";

export default function FrameworkPacks({ access, search, onNavigateSearch, onAccessChange }: Props) {
  const params = new URLSearchParams(search);
  const selected = parsePackKey(params.get("pack"));
  if (selected) {
    return (
      <GapView access={access} pack={selected} requirement={params.get("requirement")}
        onNavigateSearch={onNavigateSearch} onAccessChange={onAccessChange} />
    );
  }
  return <PackCatalogue access={access} onNavigateSearch={onNavigateSearch} onAccessChange={onAccessChange} />;
}

function resultCount(shown: number, total: number) {
  const noun = total === 1 ? "framework" : "frameworks";
  return shown === total ? `${total} ${noun}` : `${shown} of ${total} ${noun}`;
}

function PackCatalogue({ access, onNavigateSearch, onAccessChange }: Omit<Props, "search">) {
  const read = useCallback((signal: AbortSignal) => listPacks(access, signal), [access]);
  const packs = useFrameworkResource(read, onAccessChange);
  const narrow = useIsNarrow();
  const [query, setQuery] = useState("");
  const [stateFilter, setStateFilter] = useState<StateFilter>("all");
  const [busyKey, setBusyKey] = useState<string>();
  const toast = useActionToast();
  const requests = useRef(new Map<string, string>());

  /** Activating opens the framework unless `stay` is set, as for Undo, which leaves the person where they were. */
  async function toggle(pack: PackSummary, stay = false) {
    const signal = packs.signal();
    if (!signal || busyKey) return;
    const key = `${packKey(pack)}:${!pack.active}`;
    const requestId = requests.current.get(key) ?? newRequestId();
    requests.current.set(key, requestId);
    setBusyKey(packKey(pack));
    try {
      const updated = await setActivation(access, pack, !pack.active, requestId, signal);
      requests.current.delete(key);
      if (updated.active) {
        toast.done(`${updated.name} activated.`);
        if (stay) await packs.load();
        else onNavigateSearch(packSearch(updated));
      } else {
        toast.done(`${updated.name} deactivated.`, { undo: () => void toggle(updated, true) });
        await packs.load();
      }
    } catch (failure) {
      if (!packs.rejectScope(failure)) {
        toast.failed(`Could not ${pack.active ? "deactivate" : "activate"} ${pack.name}.`, { retry: () => void toggle(pack, stay) });
      }
    } finally {
      setBusyKey(undefined);
    }
  }

  if (packs.status === "unavailable") {
    return <EmptyState title="Frameworks unavailable" headingLevel={2}
      actions={<Button label="Recheck access" variant="secondary" onClick={() => onAccessChange()} />} />;
  }
  if (!packs.data) {
    return packs.status === "error" ? (
      <Banner status="error" role="alert" title="Could not load frameworks."
        endContent={<Button label="Retry" variant="secondary" onClick={() => void packs.load()} />} />
    ) : <WorkspacePending view="frameworks" />;
  }

  const all = packs.data.value;
  const needle = query.trim().toLowerCase();
  const rows = all
    .filter((pack) => stateFilter === "all" || (stateFilter === "active") === pack.active)
    .filter((pack) => !needle || `${pack.name} ${pack.edition}`.toLowerCase().includes(needle))
    .map((pack) => ({ ...pack, key: packKey(pack) }));
  const clearFilters = () => { setQuery(""); setStateFilter("all"); };

  const nameCell = (pack: PackSummary) => (
    <VStack gap={1}>
      {pack.active ? <Link href={packHref(pack)} hasUnderline>{pack.name}</Link> : <Text weight="semibold">{pack.name}</Text>}
      <OriginLabel pack={pack} />
      {narrow && <Text type="supporting">{pack.edition} edition · {pack.requirementCount} requirements</Text>}
      {narrow && <PackStatus pack={pack} />}
    </VStack>
  );
  const actionCell = (pack: PackSummary) => (
    <Button label={pack.active ? "Deactivate" : "Activate"} aria-label={`${pack.active ? "Deactivate" : "Activate"} ${pack.name}`}
      variant="secondary" size="sm" isLoading={busyKey === packKey(pack)} isDisabled={busyKey !== undefined}
      onClick={() => void toggle(pack)} />
  );
  const columns = narrow
    ? [
      { key: "name", header: "Framework", renderCell: nameCell },
      { key: "action", header: "Action", renderCell: actionCell },
    ]
    : [
      { key: "name", header: "Framework", renderCell: nameCell },
      { key: "edition", header: "Edition", renderCell: (pack: PackSummary) => <Text>{pack.edition}</Text> },
      { key: "requirementCount", header: "Requirements", renderCell: (pack: PackSummary) => <Text className="framework-count">{pack.requirementCount}</Text> },
      {
        key: "active", header: "Status",
        renderCell: (pack: PackSummary) => (
          <VStack gap={1}>
            <PackStatus pack={pack} />
            <ActiveSince pack={pack} />
          </VStack>
        ),
      },
      { key: "action", header: "Action", renderCell: actionCell },
    ];

  return (
    <VStack gap={4} className="framework-packs">
      <Text type="supporting">Activate a framework to see which requirements have no control.</Text>
      <Link href={workspaceHref("connector-coverage")} hasUnderline>What each connector would test</Link>
      {packs.status === "error" && (
        <Banner status="error" role="alert" title="Could not refresh frameworks."
          description={<>Showing results loaded <CheckTimestamp value={packs.data.loadedAt.toISOString()} />.</>}
          endContent={<Button label="Retry" variant="secondary" onClick={() => void packs.load()} />} />
      )}
      <HStack gap={3} wrap="wrap" vAlign="end" className="framework-filters">
        <TextInput label="Search frameworks" value={query} onChange={setQuery} />
        <SegmentedControl label="Framework status" value={stateFilter} onChange={(value) => setStateFilter(value as StateFilter)}>
          <SegmentedControlItem value="all" label="All" />
          <SegmentedControlItem value="active" label="Active" />
          <SegmentedControlItem value="inactive" label="Not active" />
        </SegmentedControl>
        <Text type="supporting" role="status" className="framework-result-count">{resultCount(rows.length, all.length)}</Text>
      </HStack>
      <Table
        data={rows}
        idKey="key"
        columns={columns}
        emptyState={<EmptyState title="No frameworks match" isCompact
          actions={<Button label="Clear filters" variant="secondary" onClick={clearFilters} />} />}
      />
    </VStack>
  );
}
