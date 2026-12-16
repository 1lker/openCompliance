import { Button } from "@astryxdesign/core/Button";
import { Link } from "@astryxdesign/core/Link";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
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
import { libraryQuery, starterKeys } from "../starter-controls/queries";
import type { StarterOpenTarget } from "../starter-controls/starterRoute";
import { libraryPackKey } from "../starter-controls/transport";
import { ADOPT_STARTER_CONTROLS_REQUIRES, meets } from "../workspace-session/capabilities";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import { ActivateFrameworksDialog, DeactivateFrameworkDialog } from "./ActivateFrameworksDialog";
import { frameworkApplicabilityHref, WorkspaceApplicabilitySection } from "./FrameworkApplicabilitySection";
import { FrameworkCatalogue, matchesCatalogue, parseCategory } from "./FrameworkCatalogue";
import { FrameworkEditor } from "./FrameworkEditor";
import { FrameworkNotFound } from "./FrameworkNotFound";
import FrameworkPageShell, { isIso27001Pack } from "./FrameworkPageShell";
import { ActiveFrameworkPeek, FrameworkPreviewPeek } from "./FrameworkPreviewPeek";
import { formatPackEdition, OriginLabel, PackStatus, packHref } from "./pack-display";
import { readinessFigureFacts, readinessWords } from "./Readiness";
import { packKeys, packsQuery } from "./queries";
import { packKey, parsePackKey, setActivation, type PackSummary } from "./transport";
import { isScopeFailure } from "./useFrameworkPacks";
import { useIsNarrow } from "../ui/breakpoints";
import { useActionToast } from "../ui/feedback";
import { useDebouncedSearch } from "../ui/forms/useDebouncedSearch";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import {
  AreaNav,
  ContentStack,
  EmptyState,
  FilterBar,
  InlineFacts,
  Page,
  PageFailure,
  ProgressFigure,
  Region,
  RegisterTable,
  RowSummary,
  RowWithAction,
  ViewTabs,
} from "../ui/layout";
import { PageHostProvider } from "../ui/layout/PageHostContext";
import { Mark } from "../ui/marks/Mark";
import { isPlainLinkClick } from "../ui/plainLinkClick";
import { PageUnavailable } from "../routes/ViewUnavailable";

type Props = {
  access: WorkspaceAccess;
  search: string;
  onNavigateSearch: (nextSearch: string, options?: NavigateSearchOptions) => void;
  onAccessChange: (error?: ApiError) => void;
  /** Opens the starter controls flow, as the requirement gaps and mapping updates offer it. */
  onAddStarter: (target?: StarterOpenTarget) => void;
  /** Changes when the starter flow added controls, so a framework's requirements are read again. */
  additions: number;
};

type PackRow = PackSummary & { key: string };

const PEEK_PACK_PREFIX = "pack:";

function catalogueSearch(q: string, category: ReturnType<typeof parseCategory>, peekPack?: string): string {
  const params = new URLSearchParams({ view: "frameworks" });
  if (category) params.set("state", category.toLowerCase());
  if (q.trim()) params.set("q", q.trim());
  if (peekPack) params.set("peek", `${PEEK_PACK_PREFIX}${peekPack}`);
  return `?${params}`;
}

/** The list column, and the readiness figure column beside it on wide screens. */
const COLUMN_WIDTHS = {
  title: proportional(3.2, { minWidth: 0 }),
  readiness: proportional(1.2, { minWidth: 0 }),
} as const;

/** What an active framework's bar counts: the label over the bar on wide screens. */
const REQUIREMENTS_MET = "Requirements met";

/** The same figure as text on a stacked row, where a bar does not fit: "9% · 3 of 33 met". */
function stackedFigure(figure: NonNullable<PackSummary["readiness"]>) {
  const words = readinessWords(figure, "short");
  return figure.percent === null || figure.percent === undefined ? words : `${words} met`;
}

function nextStep(pack: PackSummary) {
  if (pack.readiness?.notMet) {
    return <Link href={packHref(pack, undefined, "requirements")}>Review gaps</Link>;
  }
  if (!pack.superseded && pack.mappedRequirementCount < pack.requirementCount) {
    return <Link href={workspaceHref("frameworks", { pack: packKey(pack), state: "no_control" })}>Map controls</Link>;
  }
  return <Link href={workspaceHref("frameworks", { pack: packKey(pack), tab: "requirements" })}>Review requirements</Link>;
}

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
  const frameworksTabs = (
    <AreaNav
      label="Frameworks sections"
      currentId={activeTab}
      hasDivider={false}
      items={frameworksSections()}
    />
  );

  if (activeTab === "applicability") {
    return (
      <PageHostProvider
        areaBreadcrumbs={[
          { label: "Program" },
          { label: "Frameworks", href: workspaceHref("frameworks") },
        ]}
      >
        <WorkspaceApplicabilitySection
          access={access}
          tabs={APPLICABILITY_TABS}
          search={search}
          onNavigateSearch={onNavigateSearch}
          onAccessChange={onAccessChange}
        />
      </PageHostProvider>
    );
  }

  return (
    <PageHostProvider areaTabs={frameworksTabs}>
      <PackCatalogue access={access} search={search} onNavigateSearch={onNavigateSearch} onAccessChange={onAccessChange}
        onAddStarter={onAddStarter} />
    </PageHostProvider>
  );
}

/** The two tabs of the Frameworks page: the catalogue and the workspace's applicability statements. */
function frameworksSections() {
  return [
    { id: "frameworks", label: "All frameworks", href: workspaceHref("frameworks") },
    { id: "applicability", label: "Applicability statements", href: frameworkApplicabilityHref() },
  ];
}

const APPLICABILITY_TABS = { label: "Frameworks sections", items: frameworksSections(), currentId: "applicability" };

function formatNameList(names: readonly string[]): string {
  if (names.length <= 1) return names[0] ?? "";
  if (names.length === 2) return `${names[0]} and ${names[1]}`;
  return `${names.slice(0, -1).join(", ")} and ${names[names.length - 1]}`;
}

function resultCount(shown: number, total: number, active: number) {
  const noun = total === 1 ? "framework" : "frameworks";
  const base = shown === total ? `${total} ${noun}` : `${shown} of ${total} ${noun}`;
  return `${base}, ${active} active`;
}

function PackCatalogue({ access, search, onNavigateSearch, onAccessChange, onAddStarter }: Pick<Props, "access" | "search" | "onNavigateSearch" | "onAccessChange" | "onAddStarter">) {
  const queryClient = useQueryClient();
  const narrow = useIsNarrow();
  const packs = useQuery(packsQuery(access));
  const canAdoptStarter = meets(access, ADOPT_STARTER_CONTROLS_REQUIRES);
  const starterLibrary = useQuery({
    ...libraryQuery(access),
    enabled: canAdoptStarter,
    retry: false,
    meta: { shellBackground: true },
  });
  const urlParams = useMemo(() => new URLSearchParams(search), [search]);
  const committedQuery = urlParams.get("q") ?? "";
  const category = parseCategory(urlParams.get("state"));
  const rawPeek = urlParams.get("peek") ?? "";
  const peekedPackKey = rawPeek.startsWith(PEEK_PACK_PREFIX) ? rawPeek.slice(PEEK_PACK_PREFIX.length) : "";
  const [editing, setEditing] = useState(false);
  const [activating, setActivating] = useState<PackSummary>();
  const [deactivating, setDeactivating] = useState<PackSummary>();
  const toast = useActionToast();
  const requests = useRef(new Map<string, string>());
  const toastFrame = useRef<number | null>(null);

  const commitQuery = useCallback((nextQuery: string) => {
    onNavigateSearch(catalogueSearch(nextQuery, category, peekedPackKey || undefined), { replace: true, settled: true });
  }, [onNavigateSearch, peekedPackKey, category]);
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
          onNavigateSearch(catalogueSearch(searchField.takeCommittedDraft(), category), { unwindPeek: true, settled: true });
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
      <Page type="register">
        <PageUnavailable />
      </Page>
    );
  }
  if (!packs.data) {
    return packs.isError ? (
      <Page type="register">
        <PageFailure
          kind="load"
          headingLevel={2}
          title="Could not load frameworks."
          onRetry={() => void packs.refetch()}
        />
      </Page>
    ) : (
      <WorkspacePending view="frameworks" />
    );
  }

  const all = packs.data;
  const needle = searchField.draft.trim().toLowerCase();
  const rows: PackRow[] = all.filter((pack) => pack.active).map((pack) => ({ ...pack, key: packKey(pack) }));
  const available = all.filter((pack) => !pack.active && matchesCatalogue(pack, category, needle));
  const filtered = Boolean(needle || category);
  const peekedPack = peekedPackKey
    ? all.find((pack) => packKey(pack) === peekedPackKey)
    : undefined;
  const updateCategory = (nextState: ReturnType<typeof parseCategory>) => {
    const q = searchField.takeCommittedDraft();
    onNavigateSearch(catalogueSearch(q, nextState, peekedPackKey || undefined), { replace: true, settled: true });
  };
  const clearFilters = () => {
    searchField.reset("");
    onNavigateSearch(catalogueSearch("", undefined, peekedPackKey || undefined), { replace: true, settled: true });
  };
  const openPreview = (pack: PackSummary) => {
    const q = searchField.takeCommittedDraft();
    onNavigateSearch(catalogueSearch(q, category, packKey(pack)), {
      replace: Boolean(peekedPackKey),
      settled: true,
    });
  };
  const closePreview = () => {
    const q = searchField.takeCommittedDraft();
    onNavigateSearch(catalogueSearch(q, category), { unwindPeek: true, settled: true });
  };

  const name = (pack: PackSummary) => (
    <Mark kind="framework" id={pack.framework}>
      <Text>
        <Link
          href={packHref(pack)}
          color="inherit"
          aria-current={peekedPack && packKey(peekedPack) === packKey(pack) ? "true" : undefined}
          onClick={(event) => {
            // On a phone an active framework opens its page, as a control opens its record there.
            if (!isPlainLinkClick(event) || (narrow && pack.active)) return;
            event.preventDefault();
            openPreview(pack);
          }}
        >
          {pack.name}
        </Link>
      </Text>
    </Mark>
  );
  const startActivation = (pack: PackSummary) => {
    toast.clearFailures();
    setActive.reset();
    setActivating(pack);
  };
  const meta = (pack: PackSummary) => (
    <InlineFacts items={[
      formatPackEdition(pack),
      pack.requirementCount > 0 ? `${pack.mappedRequirementCount} of ${pack.requirementCount} have a control` : "0 requirements",
      (pack.origin === "custom" || pack.assignedIdentifiers) && <OriginLabel key="origin" pack={pack} />,
    ]} />
  );
  const rowAction = (pack: PackSummary) => (
    <MoreMenu
      label={`Actions for ${pack.name}`}
      alignment="end"
      isDisabled={busyKey !== undefined}
      items={[{
        label: "Deactivate",
        variant: "destructive",
        onClick: () => { toast.clearFailures(); setActive.reset(); setDeactivating(pack); },
      }]}
    />
  );
  /**
   * An active framework's bar with its label shown, or the words when no requirement applies. The row's meta counts
   * requirements that have a control, so this figure names what it counts too: requirements met.
   */
  const readinessFigure = (pack: PackSummary) => {
    if (!pack.active || !pack.readiness) return null;
    if (pack.readiness.percent === null || pack.readiness.percent === undefined) {
      return <Text type="supporting" color="secondary">{readinessWords(pack.readiness, "short")}</Text>;
    }
    return (
      <ProgressFigure
        label={REQUIREMENTS_MET}
        value={pack.readiness.met}
        max={Math.max(pack.readiness.applicable, 1)}
        facts={readinessFigureFacts(pack.readiness)}
      />
    );
  };
  const summary = (pack: PackSummary, stacked: boolean) => (
    <RowSummary
      title={name(pack)}
      status={<PackStatus pack={pack} />}
      meta={meta(pack)}
      date={stacked && pack.active && pack.readiness ? stackedFigure(pack.readiness) : undefined}
      action={nextStep(pack)}
      menu={rowAction(pack)}
    />
  );
  const columns: TableColumn<PackRow>[] = [
    { key: "name", header: "Framework", width: COLUMN_WIDTHS.title, renderCell: (pack) => summary(pack, false) },
    { key: "readiness", header: "Readiness", width: COLUMN_WIDTHS.readiness, renderCell: readinessFigure },
  ];
  const narrowColumns: TableColumn<PackRow>[] = [
    { key: "name", header: "Framework", width: COLUMN_WIDTHS.title, renderCell: (pack) => summary(pack, true) },
  ];

  const staleNotice = packs.isError ? (
    <PageFailure
      kind="refresh"
      headingLevel={2}
      title="Could not refresh frameworks."
      description={<>Showing results loaded <CheckTimestamp value={new Date(packs.dataUpdatedAt).toISOString()} />.</>}
      onRetry={() => void packs.refetch()}
    />
  ) : undefined;
  const mappingUpdates = starterLibrary.data?.mappingUpdates ?? [];
  const mappableFrameworkNames = starterLibrary.data
    ? [...new Set(mappingUpdates.flatMap((update) => update.requirements.map((req) => {
      const key = libraryPackKey(req);
      return starterLibrary.data.packs.find((pack) => libraryPackKey(pack) === key)?.name ?? req.framework;
    })))]
    : [];
  const mappingsNotice = mappingUpdates.length > 0 ? (
    <RowWithAction
      summary={(
        <Text color="secondary">
          {mappingUpdates.length === 1 ? "1 control already in this workspace" : `${mappingUpdates.length} controls already in this workspace`} can be mapped to {formatNameList(mappableFrameworkNames)}.
        </Text>
      )}
      action={<Button label="Review mappings" variant="secondary" onClick={() => onAddStarter("mappings")} />}
    />
  ) : undefined;
  const notice = staleNotice && mappingsNotice ? (
    <ContentStack>
      {staleNotice}
      {mappingsNotice}
    </ContentStack>
  ) : (staleNotice ?? mappingsNotice);

  const filters = (
    <FilterBar
      label="Filter frameworks"
      count={resultCount(filtered ? available.length : all.length, all.length, rows.length)}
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
    </FilterBar>
  );
  const tabsRow = (
    <ViewTabs label="Frameworks sections" tabs={frameworksSections()} currentId="frameworks" />
  );

  const overlays = (
    <>
      {editing && <FrameworkEditor access={access} onAccessChange={onAccessChange} onClose={() => setEditing(false)} />}
      <OverlayPresence value={peekedPack ?? null}>
        {(previewPack) => previewPack.active ? (
          <ActiveFrameworkPeek pack={previewPack} isIso={isIso27001Pack(previewPack)} isOpen onClose={closePreview} />
        ) : (
          <FrameworkPreviewPeek
            access={access}
            pack={previewPack}
            isOpen
            isActivating={busyKey === packKey(previewPack)}
            onActivate={startActivation}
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
    <PageHostProvider areaTabs={tabsRow}>
      <Page
        type="register"
        notice={notice}
        overlays={overlays}
      >
        <ContentStack as="section" aria-label="All frameworks">
          <Region title="Active" actions={
            <Button variant="secondary" label="Custom frameworks" onClick={() => setEditing(true)} />
          }>
            <RegisterTable
              aria-label="Frameworks"
              data={rows}
              idKey="key"
              columns={columns}
              narrowColumns={narrowColumns}
              isOneColumnList
              emptyState={<EmptyState variant="first-use" placement="region" hint="Choose View below to preview and activate a framework.">
                No active frameworks
              </EmptyState>}
            />
          </Region>
          <FrameworkCatalogue
            packs={available}
            search={filters}
            category={category}
            onCategory={updateCategory}
            onClear={clearFilters}
            filtered={filtered}
            onPreview={openPreview}
          />
        </ContentStack>
      </Page>
    </PageHostProvider>
  );
}
