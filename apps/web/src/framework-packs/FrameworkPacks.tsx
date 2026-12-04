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
import { CheckTimestamp } from "../WorkspaceOverview";
import { WorkspacePending } from "../WorkspaceFeedback";
import { ActivateFrameworksDialog } from "./ActivateFrameworksDialog";
import { FrameworkCoverage } from "./FrameworkCoverage";
import GapView from "./GapView";
import { ActiveSince, OriginLabel, PackStatus, packHref } from "./pack-display";
import { activatePacks, listPacks, newRequestId, packKey, parsePackKey, setActivation, type PackSummary } from "./transport";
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
  return <PackCatalogue access={access} onAccessChange={onAccessChange} />;
}

function resultCount(shown: number, total: number) {
  const noun = total === 1 ? "framework" : "frameworks";
  return shown === total ? `${total} ${noun}` : `${shown} of ${total} ${noun}`;
}

/** What the page says about the frameworks as they stand, so it never tells someone to activate one they already did. */
export function frameworksSummary(all: readonly Pick<PackSummary, "active">[]) {
  const active = all.filter((pack) => pack.active).length;
  if (active === 0) return "No framework is active. Activate one to see which requirements have no control.";
  const noun = all.length === 1 ? "framework" : "frameworks";
  return `${active} of ${all.length} ${noun} active. Open one to see which requirements have no control.`;
}

function PackCatalogue({ access, onAccessChange }: Omit<Props, "search" | "onNavigateSearch">) {
  const read = useCallback((signal: AbortSignal) => listPacks(access, signal), [access]);
  const packs = useFrameworkResource(read, onAccessChange);
  const narrow = useIsNarrow();
  const [query, setQuery] = useState("");
  const [stateFilter, setStateFilter] = useState<StateFilter>("all");
  const [busyKey, setBusyKey] = useState<string>();
  const [activating, setActivating] = useState<{ pack: PackSummary; error?: string }>();
  const toast = useActionToast();
  const requests = useRef(new Map<string, string>());
  const activationRequests = useRef(new Map<string, string>());

  /** Activation stays on the list: the toast links to the framework, and nobody is moved into its requirement tree. */
  async function activate(pack: PackSummary) {
    const signal = packs.signal();
    if (!signal || busyKey) return;
    setBusyKey(packKey(pack));
    try {
      const [updated] = await activatePacks(access, [pack], activationRequests.current, signal);
      setActivating(undefined);
      toast.done(`${updated.name} activated.`, { href: packHref(updated) });
      await packs.load();
    } catch (failure) {
      if (!packs.rejectScope(failure)) {
        setActivating((current) => current && { ...current, error: `Could not activate ${pack.name}. Nothing was changed.` });
      }
    } finally {
      setBusyKey(undefined);
    }
  }

  async function deactivate(pack: PackSummary) {
    const signal = packs.signal();
    if (!signal || busyKey) return;
    const key = `${packKey(pack)}:false`;
    const requestId = requests.current.get(key) ?? newRequestId();
    requests.current.set(key, requestId);
    setBusyKey(packKey(pack));
    try {
      const updated = await setActivation(access, pack, false, requestId, signal);
      requests.current.delete(key);
      toast.done(`${updated.name} deactivated.`, { undo: () => void activate(updated) });
      await packs.load();
    } catch (failure) {
      if (!packs.rejectScope(failure)) {
        toast.failed(`Could not deactivate ${pack.name}.`, { retry: () => void deactivate(pack) });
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
      {narrow && <FrameworkCoverage pack={pack} />}
    </VStack>
  );
  const actionCell = (pack: PackSummary) => (
    <Button label={pack.active ? "Deactivate" : "Activate"} aria-label={`${pack.active ? "Deactivate" : "Activate"} ${pack.name}`}
      variant="secondary" size="sm" isLoading={busyKey === packKey(pack)} isDisabled={busyKey !== undefined}
      onClick={() => (pack.active ? void deactivate(pack) : setActivating({ pack }))} />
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
      { key: "coverage", header: "Coverage", renderCell: (pack: PackSummary) => <FrameworkCoverage pack={pack} /> },
      { key: "action", header: "Action", renderCell: actionCell },
    ];

  return (
    <VStack gap={4} className="framework-packs">
      <Text type="supporting">{frameworksSummary(all)}</Text>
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
      {activating && (
        <ActivateFrameworksDialog names={[activating.pack.name]} isBusy={busyKey !== undefined} error={activating.error}
          onConfirm={() => void activate(activating.pack)} onCancel={() => setActivating(undefined)} />
      )}
    </VStack>
  );
}
