import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { SegmentedControl, SegmentedControlItem } from "@astryxdesign/core/SegmentedControl";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { connectorCoverageKeys } from "../connector-coverage/queries";
import { workspaceHref } from "../routes/paths";
import { CheckTimestamp } from "../WorkspaceOverview";
import { WorkspacePending } from "../WorkspaceFeedback";
import { ApiError, isAuthError } from "../shared/apiError";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { starterKeys } from "../starter-controls/queries";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import { ActivateFrameworksDialog, DeactivateFrameworkDialog } from "./ActivateFrameworksDialog";
import { frameworkApplicabilityHref, WorkspaceApplicabilitySection } from "./FrameworkApplicabilitySection";
import { FrameworkCoverage, frameworkCoverageFactItems } from "./FrameworkCoverage";
import { FrameworkNotFound } from "./FrameworkNotFound";
import FrameworkPageShell, { isIso27001Pack } from "./FrameworkPageShell";
import { FrameworkPreviewPeek } from "./FrameworkPreviewPeek";
import { readinessWords } from "./Readiness";
import { ActiveSince, formatPackEdition, OriginLabel, PackStatus, packHref } from "./pack-display";
import { packKeys, packsQuery } from "./queries";
import { packKey, parsePackKey, setActivation, type PackSummary } from "./transport";
import { isScopeFailure } from "./useFrameworkPacks";
import { useIsCompact } from "../ui/breakpoints";
import { useActionToast } from "../ui/feedback";
import { useDebouncedSearch } from "../ui/forms/useDebouncedSearch";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { AreaNav, ContentStack, FilterBar, InlineFacts, Page, PageFailure, RegisterTable, TightStack } from "../ui/layout";
import { PageHostProvider } from "../ui/layout/PageHostContext";
import { Mark } from "../ui/marks/Mark";
import { isPlainLinkClick } from "../ui/plainLinkClick";

type Props = {
  access: WorkspaceAccess;
  search: string;
  onNavigateSearch: (nextSearch: string, options?: NavigateSearchOptions) => void;
  onAccessChange: (error?: ApiError) => void;
  /** Opens the starter controls flow, as the requirement gaps offer it. */
  onAddStarter: () => void;
  /** Changes when the starter flow added controls, so a framework's requirements are read again. */
  additions: number;
};

type StateFilter = "all" | "active" | "inactive";
type PackRow = PackSummary & { key: string };

const PEEK_PACK_PREFIX = "pack:";

function parseStateFilter(value: string | null): StateFilter {
  return value === "active" || value === "inactive" ? value : "all";
}

function catalogueSearch(q: string, state: StateFilter, peekPack?: string): string {
  const params = new URLSearchParams({ view: "frameworks" });
  if (state !== "all") params.set("state", state);
  if (q.trim()) params.set("q", q.trim());
  if (peekPack) params.set("peek", `${PEEK_PACK_PREFIX}${peekPack}`);
  return `?${params}`;
}

/** Holds the summary line's place while the frameworks load or cannot be read, so the header and its tabs stay put. */
const SUMMARY_PLACEHOLDER = "\u00a0";

/**
 * Named column widths for the Frameworks register (DESIGN.md 4.3). Setting `minWidth: 0` on
 * proportional columns prevents Astryx's default per-column minimum from overflowing the table,
 * while `actions` keeps fixed room for the row menu or ghost Activate button at every width.
 */
const COLUMN_WIDTHS = {
  title: proportional(2.9, { minWidth: 0 }),
  edition: proportional(1.45, { minWidth: 0 }),
  number: proportional(1.25, { minWidth: 0 }),
  status: proportional(1.5, { minWidth: 0 }),
  readiness: proportional(1.3, { minWidth: 0 }),
  coverage: proportional(1.9, { minWidth: 0 }),
  actions: pixel(128),
} as const;

export default function FrameworkPacks({ access, search, onNavigateSearch, onAccessChange, onAddStarter, additions }: Props) {
  const params = new URLSearchParams(search);
  const selected = parsePackKey(params.get("pack"));
  if (selected) {
    return (
      <FrameworkPageShell
        access={access}
        pack={selected}
        search={search}
        onNavigateSearch={onNavigateSearch}
        onAccessChange={onAccessChange}
        onAddStarter={onAddStarter}
        additions={additions}
      />
    );
  }
  // A link that names a framework in a form no framework has renders the exact same not-found page as an unknown key.
  if (params.has("pack")) {
    return <FrameworkNotFound />;
  }
  const activeTab: "frameworks" | "applicability" =
    params.get("tab") === "applicability" ? "applicability" : "frameworks";
  const viewingStatement = activeTab === "applicability" && params.has("statement");
  const frameworksTabs = (
    <AreaNav
      label="Frameworks sections"
      currentId={activeTab}
      hasDivider={false}
      items={[
        { id: "frameworks", label: "All frameworks", href: workspaceHref("frameworks") },
        { id: "applicability", label: "Applicability statements", href: frameworkApplicabilityHref() },
      ]}
    />
  );

  if (activeTab === "applicability") {
    return (
      <PageHostProvider
        areaTabs={viewingStatement ? undefined : frameworksTabs}
        areaBreadcrumbs={[
          { label: "Program" },
          { label: "Frameworks", href: workspaceHref("frameworks") },
        ]}
      >
        <WorkspaceApplicabilitySection
          access={access}
          search={search}
          onNavigateSearch={onNavigateSearch}
          onAccessChange={onAccessChange}
        />
      </PageHostProvider>
    );
  }

  return (
    <PageHostProvider areaTabs={frameworksTabs}>
      <PackCatalogue access={access} search={search} onNavigateSearch={onNavigateSearch} onAccessChange={onAccessChange} />
    </PageHostProvider>
  );
}

function resultCount(shown: number, total: number) {
  const noun = total === 1 ? "framework" : "frameworks";
  return shown === total ? `${total} ${noun}` : `${shown} of ${total} ${noun}`;
}

/** The header's one line: how many frameworks are active, short enough to stay one line at every width. */
export function frameworksSummary(all: readonly Pick<PackSummary, "active">[]) {
  const active = all.filter((pack) => pack.active).length;
  if (active === 0) return "No framework is active.";
  return `${active} of ${all.length} ${all.length === 1 ? "framework" : "frameworks"} active.`;
}

/** An active framework's readiness as the list shows it: the percentage, always with its count. */
export function ReadinessCell({ pack }: { pack: Pick<PackSummary, "active" | "readiness"> }) {
  if (!pack.active) return <Text color="secondary">—</Text>;
  if (!pack.readiness) return <Text color="secondary">Not available</Text>;
  return <Text hasTabularNumbers>{readinessWords(pack.readiness, "short")}</Text>;
}

function PackCatalogue({ access, search, onNavigateSearch, onAccessChange }: Pick<Props, "access" | "search" | "onNavigateSearch" | "onAccessChange">) {
  const queryClient = useQueryClient();
  const packs = useQuery(packsQuery(access));
  const belowWide = useIsCompact();
  const urlParams = useMemo(() => new URLSearchParams(search), [search]);
  const committedQuery = urlParams.get("q") ?? "";
  const stateFilter = parseStateFilter(urlParams.get("state"));
  const rawPeek = urlParams.get("peek") ?? "";
  const peekedPackKey = rawPeek.startsWith(PEEK_PACK_PREFIX) ? rawPeek.slice(PEEK_PACK_PREFIX.length) : "";
  const [activating, setActivating] = useState<PackSummary>();
  const [deactivating, setDeactivating] = useState<PackSummary>();
  const toast = useActionToast();
  const requests = useRef(new Map<string, string>());
  const toastFrame = useRef<number | null>(null);

  const commitQuery = useCallback((nextQuery: string) => {
    onNavigateSearch(catalogueSearch(nextQuery, stateFilter, peekedPackKey || undefined), { replace: true });
  }, [onNavigateSearch, peekedPackKey, stateFilter]);
  const searchField = useDebouncedSearch(committedQuery, commitQuery);

  useEffect(() => () => {
    if (toastFrame.current !== null) window.cancelAnimationFrame(toastFrame.current);
  }, []);

  /** Shows a confirmation toast on the next frame, once the closing AlertDialog has unmounted from the top layer. */
  function showToastAfterDialogClose(show: () => void) {
    if (toastFrame.current !== null) window.cancelAnimationFrame(toastFrame.current);
    toastFrame.current = window.requestAnimationFrame(() => {
      toastFrame.current = null;
      show();
    });
  }

  const scopeFailure = packs.error && isScopeFailure(packs.error) ? packs.error : undefined;
  useEffect(() => {
    if (scopeFailure && !isAuthError(scopeFailure)) {
      onAccessChange(scopeFailure instanceof ApiError ? scopeFailure : undefined);
    }
  }, [scopeFailure, onAccessChange]);

  /** One pack's new activation goes into the list it belongs to; the starter library derives its `active` flags from it. */
  const setActive = useMutation({
    mutationFn: ({ pack, active }: { pack: PackSummary; active: boolean }) => {
      const key = `${packKey(pack)}:${active}`;
      const requestId = requests.current.get(key) ?? createRequestId();
      requests.current.set(key, requestId);
      return setActivation(access, pack, active, requestId, withRequestTimeout());
    },
    onSuccess: (updated, { pack, active }) => {
      requests.current.delete(`${packKey(pack)}:${active}`);
      queryClient.setQueryData<PackSummary[]>(packKeys.list(access), (current) =>
        current?.map((candidate) => (packKey(candidate) === packKey(updated) ? updated : candidate)));
      void queryClient.invalidateQueries({ queryKey: starterKeys.library(access), exact: true });
      void queryClient.invalidateQueries({ queryKey: connectorCoverageKeys.view(access), exact: true });
    },
    onError: (failure) => {
      if (!isScopeFailure(failure)) return;
      setActivating(undefined);
      setDeactivating(undefined);
      if (!isAuthError(failure)) onAccessChange(failure instanceof ApiError ? failure : undefined);
    },
  });
  const busyKey = setActive.isPending && setActive.variables ? packKey(setActive.variables.pack) : undefined;

  /** Activation stays on the list: the toast links to the framework, and nobody is moved into its requirement tree. */
  function activate(pack: PackSummary) {
    setActive.mutate({ pack, active: true }, {
      onSuccess: (updated) => {
        setActivating(undefined);
        if (peekedPackKey === packKey(updated)) {
          onNavigateSearch(catalogueSearch(searchField.takeCommittedDraft(), stateFilter), { replace: true });
        }
        showToastAfterDialogClose(() => toast.done(`${updated.name} activated.`, { href: packHref(updated) }));
      },
    });
  }

  /** Re-activation from a deactivation Undo toast runs in place and reports failure with a retry toast. */
  function reactivate(pack: PackSummary) {
    setActive.mutate({ pack, active: true }, {
      onSuccess: (updated) => {
        toast.done(`${updated.name} activated.`, { href: packHref(updated) });
      },
      onError: (failure) => {
        if (!isScopeFailure(failure)) toast.failed(`Could not activate ${pack.name}.`, { retry: () => reactivate(pack) });
      },
    });
  }

  function deactivate(pack: PackSummary) {
    setActive.mutate({ pack, active: false }, {
      onSuccess: (updated) => {
        setDeactivating(undefined);
        showToastAfterDialogClose(() => toast.done(`${updated.name} deactivated.`, { undo: () => reactivate(updated) }));
      },
    });
  }

  if (scopeFailure) {
    return (
      <Page type="register" description={SUMMARY_PLACEHOLDER}>
        <EmptyState title="Frameworks unavailable" headingLevel={2}
          description="Recheck access to reload, or ask a workspace administrator to confirm your access."
          actions={<Button label="Recheck access" variant="secondary" onClick={() => onAccessChange()} />} />
      </Page>
    );
  }
  if (!packs.data) {
    return packs.isError ? (
      <Page type="register" description={SUMMARY_PLACEHOLDER}>
        <PageFailure
          kind="load"
          headingLevel={2}
          title="Could not load frameworks."
          onRetry={() => void packs.refetch()}
        />
      </Page>
    ) : (
      <PageHostProvider description={SUMMARY_PLACEHOLDER}>
        <WorkspacePending view="frameworks" />
      </PageHostProvider>
    );
  }

  const all = packs.data;
  const needle = searchField.draft.trim().toLowerCase();
  const rows: PackRow[] = all
    .filter((pack) => stateFilter === "all" || (stateFilter === "active") === pack.active)
    .filter((pack) => !needle || `${pack.name} ${pack.edition} ${formatPackEdition(pack)}`.toLowerCase().includes(needle))
    .map((pack) => ({ ...pack, key: packKey(pack) }));
  const peekedPack = peekedPackKey
    ? all.find((pack) => packKey(pack) === peekedPackKey && !pack.active)
    : undefined;
  const updateStateFilter = (nextState: StateFilter) => {
    const q = searchField.takeCommittedDraft();
    onNavigateSearch(catalogueSearch(q, nextState, peekedPackKey || undefined), { replace: true });
  };
  const clearFilters = () => {
    searchField.reset("");
    onNavigateSearch(catalogueSearch("", "all", peekedPackKey || undefined), { replace: true });
  };
  const openPreview = (pack: PackSummary) => {
    const q = searchField.takeCommittedDraft();
    onNavigateSearch(catalogueSearch(q, stateFilter, packKey(pack)), { settled: true });
  };
  const closePreview = () => {
    const q = searchField.takeCommittedDraft();
    onNavigateSearch(catalogueSearch(q, stateFilter), { replace: true });
  };

  const name = (pack: PackSummary) => (
    <Mark kind="framework" id={pack.framework}>
      <Text>
        <Link
          href={packHref(pack)}
          aria-current={peekedPack && packKey(peekedPack) === packKey(pack) ? "true" : undefined}
          onClick={!pack.active ? (event) => {
            if (!isPlainLinkClick(event)) return;
            event.preventDefault();
            openPreview(pack);
          } : undefined}
        >
          {pack.name}
        </Link>
      </Text>
    </Mark>
  );
  const supporting = (pack: PackSummary) => (
    <InlineFacts
      items={[
        <OriginLabel key="origin" pack={pack} />,
        formatPackEdition(pack),
        `${pack.requirementCount} requirements`,
      ]}
    />
  );
  /**
   * Routine activation is a ghost in-row action; deactivation is destructive and sits in a MoreMenu
   * behind confirmation (DESIGN.md 1.8 and pattern 11).
   */
  const rowAction = (pack: PackSummary) => pack.active ? (
    <MoreMenu
      label={`Actions for ${pack.name}`}
      alignment="end"
      isDisabled={busyKey !== undefined}
      items={[
        {
          label: "Deactivate",
          variant: "destructive",
          onClick: () => { toast.clearFailures(); setActive.reset(); setDeactivating(pack); },
        },
      ]}
    />
  ) : (
    <Button
      label="Activate"
      aria-label={`Activate ${pack.name}`}
      variant="ghost"
      isLoading={busyKey === packKey(pack)}
      isDisabled={busyKey !== undefined}
      onClick={() => { toast.clearFailures(); setActive.reset(); setActivating(pack); }}
    />
  );
  /**
   * Below 640 px a row is three layers at most (DESIGN.md 4.3): the name with its mark, one supporting
   * line, then one line of the status, the readiness and the coverage. The row action stays in its own
   * end-aligned column so every framework name starts at the same horizontal position.
   */
  const narrowNameCell = (pack: PackSummary) => (
    <TightStack>
      {name(pack)}
      {supporting(pack)}
      <InlineFacts
        tone="body"
        items={[
          <PackStatus key="status" pack={pack} />,
          pack.active && pack.readiness && (
            <Text key="readiness" hasTabularNumbers>Readiness {readinessWords(pack.readiness, "short")}</Text>
          ),
          ...frameworkCoverageFactItems(pack),
        ]}
      />
    </TightStack>
  );
  const desktopNameCell = (pack: PackSummary) => (
    belowWide
      ? <TightStack>{name(pack)}{supporting(pack)}</TightStack>
      : <TightStack>{name(pack)}<OriginLabel pack={pack} /></TightStack>
  );
  const status: TableColumn<PackRow> = {
    key: "active", header: "Status", width: COLUMN_WIDTHS.status,
    renderCell: (pack) => (
      <TightStack>
        <PackStatus pack={pack} />
        <ActiveSince pack={pack} />
      </TightStack>
    ),
  };
  const readiness: TableColumn<PackRow> = {
    key: "readiness", header: "Readiness", width: COLUMN_WIDTHS.readiness,
    renderCell: (pack) => <ReadinessCell pack={pack} />,
  };
  const coverage: TableColumn<PackRow> = {
    key: "coverage", header: "Coverage", width: COLUMN_WIDTHS.coverage,
    renderCell: (pack) => <FrameworkCoverage pack={pack} />,
  };
  const actions: TableColumn<PackRow> = {
    key: "action", header: "Actions", width: COLUMN_WIDTHS.actions, align: "end",
    renderCell: (pack) => rowAction(pack),
  };
  const narrowColumns: TableColumn<PackRow>[] = [
    { key: "name", header: "Framework", width: COLUMN_WIDTHS.title, renderCell: narrowNameCell },
    actions,
  ];
  const columns: TableColumn<PackRow>[] = belowWide
    ? [{ key: "name", header: "Framework", width: COLUMN_WIDTHS.title, renderCell: desktopNameCell }, status, readiness, coverage, actions]
    : [
      { key: "name", header: "Framework", width: COLUMN_WIDTHS.title, renderCell: desktopNameCell },
      { key: "edition", header: "Edition", width: COLUMN_WIDTHS.edition, renderCell: (pack) => <Text>{formatPackEdition(pack)}</Text> },
      { key: "requirementCount", header: "Requirements", width: COLUMN_WIDTHS.number, renderCell: (pack) => <Text hasTabularNumbers>{pack.requirementCount}</Text> },
      status, readiness, coverage, actions,
    ];

  const notice = packs.isError ? (
    <PageFailure
      kind="refresh"
      headingLevel={2}
      title="Could not refresh frameworks."
      description={<>Showing results loaded <CheckTimestamp value={new Date(packs.dataUpdatedAt).toISOString()} />.</>}
      onRetry={() => void packs.refetch()}
    />
  ) : undefined;

  const toolbar = (
    <FilterBar
      label="Filter frameworks"
      count={resultCount(rows.length, all.length)}
    >
      <TextInput
        label="Search frameworks"
        isLabelHidden
        placeholder="Search frameworks"
        startIcon="search"
        hasClear
        value={searchField.draft}
        onChange={searchField.onChange}
        onKeyDown={searchField.onKeyDown}
      />
      <SegmentedControl label="Framework status" value={stateFilter} onChange={(value) => updateStateFilter(value as StateFilter)}>
        <SegmentedControlItem value="all" label="All" />
        <SegmentedControlItem value="active" label="Active" />
        <SegmentedControlItem value="inactive" label="Not active" />
      </SegmentedControl>
    </FilterBar>
  );

  const overlays = (
    <>
      <OverlayPresence value={peekedPack ?? null}>
        {(previewPack) => (
          <FrameworkPreviewPeek
            access={access}
            pack={previewPack}
            isOpen
            isActivating={busyKey === packKey(previewPack)}
            onActivate={(target) => {
              toast.clearFailures();
              setActive.reset();
              setActivating(target);
            }}
            onAccessChange={onAccessChange}
            onClose={closePreview}
          />
        )}
      </OverlayPresence>
      <OverlayPresence value={activating ?? null}>
        {(activePack) => (
          <ActivateFrameworksDialog
            names={[activePack.name]}
            requirementCount={activePack.requirementCount}
            isIso={isIso27001Pack(activePack)}
            isBusy={setActive.isPending}
            error={setActive.isError && !isScopeFailure(setActive.error) ? `Could not activate ${activePack.name}. Nothing was changed.` : undefined}
            onConfirm={() => activate(activePack)}
            onCancel={() => { setActivating(undefined); setActive.reset(); }}
          />
        )}
      </OverlayPresence>
      <OverlayPresence value={deactivating ?? null}>
        {(activePack) => (
          <DeactivateFrameworkDialog name={activePack.name} isBusy={setActive.isPending}
            error={setActive.isError && !isScopeFailure(setActive.error) ? `Could not deactivate ${activePack.name}. Nothing was changed.` : undefined}
            onConfirm={() => deactivate(activePack)} onCancel={() => { setDeactivating(undefined); setActive.reset(); }} />
        )}
      </OverlayPresence>
    </>
  );

  return (
    <Page
      type="register"
      description={frameworksSummary(all)}
      toolbar={toolbar}
      notice={notice}
      overlays={overlays}
    >
      <ContentStack as="section" aria-label="All frameworks">
        <RegisterTable
          aria-label="Frameworks"
          data={rows}
          idKey="key"
          columns={columns}
          narrowColumns={narrowColumns}
          emptyState={<EmptyState title="No frameworks match" headingLevel={3} isCompact
            description="Change or clear the search and filters to see more frameworks."
            actions={<Button label="Clear filters" variant="secondary" onClick={clearFilters} />} />}
        />
      </ContentStack>
    </Page>
  );
}
