import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { SegmentedControl, SegmentedControlItem } from "@astryxdesign/core/SegmentedControl";
import { proportional, Table } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { workspaceHref } from "../routes/paths";
import { CheckTimestamp } from "../WorkspaceOverview";
import { WorkspacePending } from "../WorkspaceFeedback";
import { bounded } from "../program-scope/useScopeRecords";
import { starterKeys } from "../starter-controls/queries";
import { ActivateFrameworksDialog } from "./ActivateFrameworksDialog";
import { FrameworkCoverage, FrameworkCoverageFacts } from "./FrameworkCoverage";
import GapView from "./GapView";
import { parseMissingPart, readinessWords } from "./Readiness";
import { ActiveSince, OriginLabel, PackStatus, packHref } from "./pack-display";
import { packKeys, packsQuery } from "./queries";
import { newRequestId, packKey, parsePackKey, setActivation, type PackSummary } from "./transport";
import { isScopeFailure, useIsBelowWide, useIsNarrow } from "./useFrameworkPacks";
import "./framework-packs.css";
import { useActionToast } from "../ui/feedback";
import { Fact } from "../ui/Fact";
import { Mark } from "../ui/marks/Mark";
import { PageHeaderDescription } from "../ui/PageHeader";

type Props = {
  access: WorkspaceAccess;
  search: string;
  onNavigateSearch: (nextSearch: string, options?: { replace?: boolean }) => void;
  onAccessChange: (error?: ApiError) => void;
  /** Opens the starter controls flow, as the requirement gaps offer it. */
  onAddStarter: () => void;
  /** Changes when the starter flow added controls, so a framework's requirements are read again. */
  additions: number;
};

type StateFilter = "all" | "active" | "inactive";

export default function FrameworkPacks({ access, search, onNavigateSearch, onAccessChange, onAddStarter, additions }: Props) {
  const params = new URLSearchParams(search);
  const selected = parsePackKey(params.get("pack"));
  if (selected) {
    return (
      <GapView access={access} pack={selected} requirement={params.get("requirement")} missing={parseMissingPart(params.get("missing"))}
        period={params.get("period")}
        onNavigateSearch={onNavigateSearch} onAccessChange={onAccessChange} onAddStarter={onAddStarter} additions={additions} />
    );
  }
  // A link that names a framework in a form no framework has says so, instead of showing the list as if none were named.
  if (params.has("pack")) {
    return <EmptyState title="Framework unavailable" headingLevel={2}
      description="This framework is not available in the current workspace."
      actions={<Link href={workspaceHref("frameworks")} hasUnderline>All frameworks</Link>} />;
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
  if (active === 0) return "No framework is active. Activate one to see how ready you are and which requirements have no control.";
  return `${active} of ${all.length} ${all.length === 1 ? "framework" : "frameworks"} active. Open one to see what is left before it is ready.`;
}

/** An active framework's readiness as the list and Home show it: the percentage, always with its count. */
export function ReadinessCell({ pack }: { pack: Pick<PackSummary, "active" | "readiness"> }) {
  if (!pack.active || !pack.readiness) return null;
  return <Text hasTabularNumbers>{readinessWords(pack.readiness, "short")}</Text>;
}

function PackCatalogue({ access, onAccessChange }: Pick<Props, "access" | "onAccessChange">) {
  const queryClient = useQueryClient();
  const packs = useQuery(packsQuery(access));
  const narrow = useIsNarrow();
  const belowWide = useIsBelowWide();
  const [query, setQuery] = useState("");
  const [stateFilter, setStateFilter] = useState<StateFilter>("all");
  const [activating, setActivating] = useState<PackSummary>();
  const toast = useActionToast();
  const requests = useRef(new Map<string, string>());

  const scopeFailure = packs.error && isScopeFailure(packs.error) ? packs.error : undefined;
  useEffect(() => {
    if (scopeFailure) onAccessChange(scopeFailure instanceof ApiError ? scopeFailure : undefined);
  }, [scopeFailure, onAccessChange]);

  /** One pack's new activation goes into the list it belongs to; the starter library derives its `active` flags from it. */
  const setActive = useMutation({
    mutationFn: ({ pack, active }: { pack: PackSummary; active: boolean }) => {
      const key = `${packKey(pack)}:${active}`;
      const requestId = requests.current.get(key) ?? newRequestId();
      requests.current.set(key, requestId);
      return setActivation(access, pack, active, requestId, bounded(new AbortController().signal));
    },
    onSuccess: (updated, { pack, active }) => {
      requests.current.delete(`${packKey(pack)}:${active}`);
      queryClient.setQueryData<PackSummary[]>(packKeys.list(access), (current) =>
        current?.map((candidate) => (packKey(candidate) === packKey(updated) ? updated : candidate)));
      void queryClient.invalidateQueries({ queryKey: starterKeys.library(access), exact: true });
    },
    onError: (failure) => {
      if (!isScopeFailure(failure)) return;
      setActivating(undefined);
      onAccessChange(failure instanceof ApiError ? failure : undefined);
    },
  });
  const busyKey = setActive.isPending && setActive.variables ? packKey(setActive.variables.pack) : undefined;

  /** Activation stays on the list: the toast links to the framework, and nobody is moved into its requirement tree. */
  function activate(pack: PackSummary) {
    setActive.mutate({ pack, active: true }, {
      onSuccess: (updated) => {
        setActivating(undefined);
        toast.done(`${updated.name} activated.`, { href: packHref(updated) });
      },
    });
  }

  function deactivate(pack: PackSummary) {
    setActive.mutate({ pack, active: false }, {
      onSuccess: (updated) => toast.done(`${updated.name} deactivated.`, { undo: () => activate(updated) }),
      onError: (failure) => {
        if (!isScopeFailure(failure)) toast.failed(`Could not deactivate ${pack.name}.`, { retry: () => deactivate(pack) });
      },
    });
  }

  if (scopeFailure) {
    return <EmptyState title="Frameworks unavailable" headingLevel={2}
      actions={<Button label="Recheck access" variant="secondary" onClick={() => onAccessChange()} />} />;
  }
  if (!packs.data) {
    return packs.isError ? (
      <Banner status="error" role="alert" title="Could not load frameworks."
        endContent={<Button label="Retry" variant="secondary" onClick={() => void packs.refetch()} />} />
    ) : <WorkspacePending view="frameworks" />;
  }

  const all = packs.data;
  const needle = query.trim().toLowerCase();
  const rows = all
    .filter((pack) => stateFilter === "all" || (stateFilter === "active") === pack.active)
    .filter((pack) => !needle || `${pack.name} ${pack.edition}`.toLowerCase().includes(needle))
    .map((pack) => ({ ...pack, key: packKey(pack) }));
  const clearFilters = () => { setQuery(""); setStateFilter("all"); };

  const name = (pack: PackSummary) => (
    <Mark kind="framework" id={pack.framework}>
      {pack.active
        ? <Text type="body"><Link href={packHref(pack)} hasUnderline>{pack.name}</Link></Text>
        : <Text weight="semibold">{pack.name}</Text>}
    </Mark>
  );
  const supporting = (pack: PackSummary) => (
    <Text type="supporting" className="oc-facts-line">
      <Fact><OriginLabel pack={pack} /></Fact>
      <Fact>{pack.edition} edition</Fact>
      <Fact>{pack.requirementCount} requirements</Fact>
    </Text>
  );
  const actionButton = (pack: PackSummary, width?: "100%") => (
    <Button label={pack.active ? "Deactivate" : "Activate"} aria-label={`${pack.active ? "Deactivate" : "Activate"} ${pack.name}`}
      variant="secondary" size="sm" width={width} isLoading={busyKey === packKey(pack)} isDisabled={busyKey !== undefined}
      onClick={() => (pack.active ? deactivate(pack) : setActivating(pack))} />
  );
  /**
   * Below 768 px a row is one column of three layers (DESIGN.md 4.3): the name, one supporting line, then one line of
   * the status, the readiness at body size and the coverage, wrapping as one line. The row's action sits under them
   * at full width (pattern 4).
   */
  const nameCell = (pack: PackSummary) => (
    narrow ? (
      <VStack gap={2}>
        <VStack gap={1}>
          {name(pack)}
          {supporting(pack)}
          <Text className="oc-facts-line">
            <Fact><PackStatus pack={pack} /></Fact>
            {pack.active && pack.readiness && (
              <Fact><Text hasTabularNumbers>Readiness {readinessWords(pack.readiness, "short")}</Text></Fact>
            )}
            <FrameworkCoverageFacts pack={pack} />
          </Text>
        </VStack>
        {actionButton(pack, "100%")}
      </VStack>
    ) : belowWide ? (
      <VStack gap={1}>{name(pack)}{supporting(pack)}</VStack>
    ) : (
      <VStack gap={1}>{name(pack)}<OriginLabel pack={pack} /></VStack>
    )
  );
  const status = {
    key: "active", header: "Status",
    renderCell: (pack: PackSummary) => (
      <VStack gap={1}>
        <PackStatus pack={pack} />
        <ActiveSince pack={pack} />
      </VStack>
    ),
  };
  const readiness = { key: "readiness", header: "Readiness", renderCell: (pack: PackSummary) => <ReadinessCell pack={pack} /> };
  const coverage = { key: "coverage", header: "Coverage", renderCell: (pack: PackSummary) => <FrameworkCoverage pack={pack} /> };
  const action = { key: "action", header: "Action", renderCell: (pack: PackSummary) => actionButton(pack) };
  // Below 768 px the action sits in the name's cell. From 768 to 1023 px the edition and size join the name's supporting
  // line, and the name keeps the double share of the row it has at full width, so every mark stays beside its name.
  const columns = narrow
    ? [{ key: "name", header: "Framework", renderCell: nameCell }]
    : belowWide
      ? [{ key: "name", header: "Framework", width: proportional(2), renderCell: nameCell }, status, readiness, coverage, action]
      : [
        { key: "name", header: "Framework", width: proportional(2), renderCell: nameCell },
        { key: "edition", header: "Edition", renderCell: (pack: PackSummary) => <Text>{pack.edition}</Text> },
        { key: "requirementCount", header: "Requirements", renderCell: (pack: PackSummary) => <Text className="framework-count">{pack.requirementCount}</Text> },
        status, readiness, coverage, action,
      ];

  return (
    <VStack gap={4} className="framework-packs">
      <PageHeaderDescription>{frameworksSummary(all)}</PageHeaderDescription>
      <Link href={workspaceHref("connector-coverage")} hasUnderline>What each connector would test</Link>
      {packs.isError && (
        <Banner status="error" role="alert" title="Could not refresh frameworks."
          description={<>Showing results loaded <CheckTimestamp value={new Date(packs.dataUpdatedAt).toISOString()} />.</>}
          endContent={<Button label="Retry" variant="secondary" onClick={() => void packs.refetch()} />} />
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
        <ActivateFrameworksDialog names={[activating.name]} isBusy={setActive.isPending}
          error={setActive.isError && !isScopeFailure(setActive.error) ? `Could not activate ${activating.name}. Nothing was changed.` : undefined}
          onConfirm={() => activate(activating)} onCancel={() => { setActivating(undefined); setActive.reset(); }} />
      )}
    </VStack>
  );
}
