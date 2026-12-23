import { useTranslation } from "react-i18next";
import { formatInlineCount, translate } from "../i18n/controlsFrameworks";
import { Button } from "@astryxdesign/core/Button";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useMemo, useRef, useState, type MouseEvent } from "react";
import type { WorkspaceAccess } from "../api";
import { connectorCoverageKeys } from "../connector-coverage/queries";
import { myWorkKeys } from "../my-work/queries";
import { testSelectionKeys } from "../settings/testSelection";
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
import { ActivateFamilyDialog, ActivateFrameworksDialog, DeactivateFrameworkDialog } from "./ActivateFrameworksDialog";
import { ActiveFrameworks } from "./ActiveFrameworks";
import {
  frameworkEntries, frameworkGroup, isEntryActive, packListName, type FamilyEntry, type FrameworkEntry,
} from "./frameworkFamilies";
import { frameworkApplicabilityHref, WorkspaceApplicabilitySection } from "./FrameworkApplicabilitySection";
import { FrameworkCatalogue, matchesCatalogue } from "./FrameworkCatalogue";
import { FrameworkEditor } from "./FrameworkEditor";
import { FrameworkNotFound } from "./FrameworkNotFound";
import FrameworkPageShell, { isIso27001Pack } from "./FrameworkPageShell";
import { ActiveFrameworkPeek, FrameworkPreviewPeek } from "./FrameworkPreviewPeek";
import { packHref } from "./pack-display";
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
  FilterBar,
  FilterFooter,
  Page,
  PageFailure,
  Region,
  RowWithAction,
  ViewTabs,
} from "../ui/layout";
import { PageHostProvider } from "../ui/layout/PageHostContext";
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

const PEEK_PACK_PREFIX = "pack:";

function catalogueSearch(q: string, peekPack?: string): string {
  const params = new URLSearchParams({ view: "frameworks" });
  if (q.trim()) params.set("q", q.trim());
  if (peekPack) params.set("peek", `${PEEK_PACK_PREFIX}${peekPack}`);
  return `?${params}`;
}

export default function FrameworkPacks({ access, search, onNavigateSearch, onAccessChange, onAddStarter, additions }: Props) {
  const { t } = useTranslation("controls-frameworks");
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
      label={t("frameworksSections")}
      currentId={activeTab}
      items={frameworksSections()}
    />
  );

  if (activeTab === "applicability") {
    return (
      <PageHostProvider
        areaBreadcrumbs={[
          { label: t("program") },
          { label: t("frameworks"), href: workspaceHref("frameworks") },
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
    { id: "frameworks", label: translate("allFrameworks"), href: workspaceHref("frameworks") },
    { id: "applicability", label: translate("applicabilityStatements"), href: frameworkApplicabilityHref() },
  ];
}

const APPLICABILITY_TABS = { get label() { return translate("frameworksSections"); }, get items() { return frameworksSections(); }, currentId: "applicability" };

function formatNameList(names: readonly string[]): string {
  if (names.length <= 1) return names[0] ?? "";
  if (names.length === 2) return translate("joinNames", { value: names[0], second: names[1] });
  return translate("joinNames", { value: names.slice(0, -1).join(", "), second: names[names.length - 1] });
}

/**
 * The count beside the search only while a search narrows the list: unfiltered, the Active section and the categories
 * already show what is there, so a count would say it again.
 */
function resultCount(shown: number, total: number) {
  return shown === total ? undefined : translate("filteredFrameworks", { count: total, value: formatInlineCount(total), shown: formatInlineCount(shown) });
}

function PackCatalogue({ access, search, onNavigateSearch, onAccessChange, onAddStarter }: Pick<Props, "access" | "search" | "onNavigateSearch" | "onAccessChange" | "onAddStarter">) {
  const { t } = useTranslation("controls-frameworks");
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
  const rawPeek = urlParams.get("peek") ?? "";
  const peekedPackKey = rawPeek.startsWith(PEEK_PACK_PREFIX) ? rawPeek.slice(PEEK_PACK_PREFIX.length) : "";
  const [editing, setEditing] = useState(false);
  const [activating, setActivating] = useState<PackSummary>();
  const [deactivating, setDeactivating] = useState<PackSummary>();
  const [activatingFamily, setActivatingFamily] = useState<FamilyEntry>();
  const [deactivatingFamily, setDeactivatingFamily] = useState<FamilyEntry>();
  const toast = useActionToast();
  const requests = useRef(new Map<string, string>());
  const toastFrame = useRef<number | null>(null);

  const commitQuery = useCallback((nextQuery: string) => {
    onNavigateSearch(catalogueSearch(nextQuery, peekedPackKey || undefined), { replace: true, settled: true });
  }, [onNavigateSearch, peekedPackKey]);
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
      void queryClient.invalidateQueries({ queryKey: packKeys.activation(access), exact: true });
      void queryClient.invalidateQueries({ queryKey: starterKeys.library(access), exact: true });
      void queryClient.invalidateQueries({ queryKey: connectorCoverageKeys.view(access), exact: true });
      void queryClient.invalidateQueries({ queryKey: testSelectionKeys.read(access), exact: true });
      void queryClient.invalidateQueries({ queryKey: myWorkKeys.all(access) });
    },
    onError: (failure) => {
      if (!isScopeFailure(failure)) return;
      setActivating(undefined);
      setDeactivating(undefined);
      if (!isAuthError(failure)) onAccessChange(failure instanceof ApiError ? failure : undefined);
    },
  });
  /** A family's parts switched together, one after another; each answer goes into the list as it comes. */
  const setFamily = useMutation({
    mutationFn: async ({ packs: targets, active }: { packs: PackSummary[]; active: boolean }) => {
      const updated: PackSummary[] = [];
      for (const pack of targets) {
        const result = await setActivation(access, pack, active, createRequestId(), withRequestTimeout());
        updated.push(result);
        queryClient.setQueryData<PackSummary[]>(packKeys.list(access), (current) =>
          current?.map((candidate) => (packKey(candidate) === packKey(result) ? result : candidate)));
      }
      return updated;
    },
    onSettled: () => {
      void queryClient.invalidateQueries({ queryKey: packKeys.list(access) });
      void queryClient.invalidateQueries({ queryKey: starterKeys.library(access), exact: true });
      void queryClient.invalidateQueries({ queryKey: connectorCoverageKeys.view(access), exact: true });
      void queryClient.invalidateQueries({ queryKey: testSelectionKeys.read(access), exact: true });
      void queryClient.invalidateQueries({ queryKey: myWorkKeys.all(access) });
    },
    onError: (failure) => {
      if (!isScopeFailure(failure)) return;
      setActivatingFamily(undefined);
      setDeactivatingFamily(undefined);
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
          onNavigateSearch(catalogueSearch(searchField.takeCommittedDraft()), { unwindPeek: true, settled: true });
        }
        showToastAfterDialogClose(() => toast.done(t("recordActivated", { value: packListName(updated) }), { href: packHref(updated) }));
      },
    });
  }

  /** Re-activation from a deactivation Undo toast runs in place and reports failure with a retry toast. */
  function reactivate(pack: PackSummary) {
    setActive.mutate({ pack, active: true }, {
      onSuccess: (updated) => {
        toast.done(t("recordActivated", { value: packListName(updated) }), { href: packHref(updated) });
      },
      onError: (failure) => {
        if (!isScopeFailure(failure)) toast.failed(t("couldNotActivate1", { value: packListName(pack) }), { retry: () => reactivate(pack) });
      },
    });
  }

  function activateFamily(entry: FamilyEntry, optional: string[]) {
    const targets = entry.members
      .filter((member) => member.pack && !member.pack.active && (member.required || optional.includes(member.framework)))
      .map((member) => member.pack as PackSummary);
    setFamily.mutate({ packs: targets, active: true }, {
      onSuccess: () => {
        setActivatingFamily(undefined);
        showToastAfterDialogClose(() => toast.done(t("recordActivated", { value: entry.family.name }), entry.base ? { href: packHref(entry.base) } : undefined));
      },
    });
  }

  function deactivateFamily(entry: FamilyEntry) {
    const targets = entry.active.map((member) => member.pack as PackSummary);
    setFamily.mutate({ packs: targets, active: false }, {
      onSuccess: () => {
        setDeactivatingFamily(undefined);
        showToastAfterDialogClose(() => toast.done(t("recordDeactivated", { value: entry.family.name })));
      },
    });
  }

  function deactivate(pack: PackSummary) {
    setActive.mutate({ pack, active: false }, {
      onSuccess: (updated) => {
        setDeactivating(undefined);
        showToastAfterDialogClose(() => toast.done(t("recordDeactivated", { value: packListName(updated) }), { undo: () => reactivate(updated) }));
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
          title={t("couldNotLoadFrameworks")}
          onRetry={() => void packs.refetch()}
        />
      </Page>
    ) : (
      <WorkspacePending view="frameworks" />
    );
  }

  const all = packs.data;
  const needle = searchField.draft.trim().toLowerCase();
  const entries = frameworkEntries(all);
  const activeEntries = entries.filter(isEntryActive);
  const available = entries.filter((entry) => !isEntryActive(entry) && matchesCatalogue(entry, needle));
  const filtered = needle !== "";
  const peekedPack = peekedPackKey
    ? all.find((pack) => packKey(pack) === peekedPackKey)
    : undefined;
  const clearFilters = () => {
    searchField.reset("");
    onNavigateSearch(catalogueSearch("", peekedPackKey || undefined), { replace: true, settled: true });
  };
  const openPreview = (pack: PackSummary) => {
    const q = searchField.takeCommittedDraft();
    onNavigateSearch(catalogueSearch(q, packKey(pack)), {
      replace: Boolean(peekedPackKey),
      settled: true,
    });
  };
  const closePreview = () => {
    const q = searchField.takeCommittedDraft();
    onNavigateSearch(catalogueSearch(q), { unwindPeek: true, settled: true });
  };

  const startActivation = (pack: PackSummary) => {
    toast.clearFailures();
    setActive.reset();
    setActivating(pack);
  };
  const openFromName = (pack: PackSummary, event: MouseEvent<HTMLAnchorElement | HTMLButtonElement>) => {
    // On a phone an active framework opens its page, as a control opens its record there.
    if (!isPlainLinkClick(event) || (narrow && pack.active)) return;
    event.preventDefault();
    openPreview(pack);
  };
  const addEntry = (entry: FrameworkEntry) => {
    toast.clearFailures();
    if (entry.kind === "pack") { openPreview(entry.pack); return; }
    setFamily.reset();
    setActivatingFamily(entry);
  };

  const staleNotice = packs.isError ? (
    <PageFailure
      kind="refresh"
      headingLevel={2}
      title={t("couldNotRefreshFrameworks")}
      description={<>{t("showingResultsLoaded")} <CheckTimestamp value={new Date(packs.dataUpdatedAt).toISOString()} />.</>}
      onRetry={() => void packs.refetch()}
    />
  ) : undefined;
  const mappingUpdates = starterLibrary.data?.mappingUpdates ?? [];
  const mappableFrameworkNames = starterLibrary.data
    ? [...new Set(mappingUpdates.flatMap((update) => update.requirements.map((req) => {
      const key = libraryPackKey(req);
      const pack = starterLibrary.data.packs.find((candidate) => libraryPackKey(candidate) === key);
      return pack ? frameworkGroup(pack.framework, pack.name).name : req.framework;
    })))]
    : [];
  const mappingsNotice = mappingUpdates.length > 0 ? (
    <RowWithAction
      summary={(
        <Text color="secondary">
          {t("availableMappings", { value: t("existingControls", { count: mappingUpdates.length, value: formatInlineCount(mappingUpdates.length) }), second: formatNameList(mappableFrameworkNames) })}
        </Text>
      )}
      action={<Button label={t("reviewMappings")} variant="secondary" onClick={() => onAddStarter("mappings")} />}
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
      label={t("filterFrameworks")}
      count={resultCount(filtered ? available.length : entries.length, entries.length)}
    >
      <TextInput
        label={t("searchFrameworks")}
        isLabelHidden
        placeholder={t("searchFrameworks")}
        startIcon="search"
        hasClear
        value={searchField.draft}
        onChange={searchField.onChange}
        onKeyDown={searchField.onKeyDown}
      />
    </FilterBar>
  );
  const tabsRow = (
    <ViewTabs label={t("frameworksSections")} tabs={frameworksSections()} currentId="frameworks" />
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
            names={[packListName(activePack)]}
            requirementCount={activePack.requirementCount}
            isIso={isIso27001Pack(activePack)}
            isBusy={setActive.isPending}
            error={setActive.isError && !isScopeFailure(setActive.error) ? t("couldNotActivate1NothingWasChanged", { value: packListName(activePack) }) : undefined}
            onConfirm={() => activate(activePack)}
            onCancel={() => { setActivating(undefined); setActive.reset(); }}
          />
        )}
      </OverlayPresence>
      <OverlayPresence value={activatingFamily ?? null}>
        {(entry) => (
          <ActivateFamilyDialog
            family={entry.family}
            available={entry.members.filter((member) => !member.required && member.pack)}
            isBusy={setFamily.isPending}
            error={setFamily.isError && !isScopeFailure(setFamily.error) ? t("couldNotActivate1ActivateItAgainTo", { value: entry.family.name }) : undefined}
            onConfirm={(optional) => activateFamily(entry, optional)}
            onCancel={() => { setActivatingFamily(undefined); setFamily.reset(); }}
          />
        )}
      </OverlayPresence>
      <OverlayPresence value={deactivatingFamily ?? null}>
        {(entry) => (
          <DeactivateFrameworkDialog name={entry.family.name} isBusy={setFamily.isPending}
            description={t("turnsOff1YourControlsAndMappingsStay", { value: formatNameList(entry.active.map((member) => member.label)), second: entry.family.name })}
            error={setFamily.isError && !isScopeFailure(setFamily.error) ? t("couldNotDeactivate1", { value: entry.family.name }) : undefined}
            onConfirm={() => deactivateFamily(entry)} onCancel={() => { setDeactivatingFamily(undefined); setFamily.reset(); }} />
        )}
      </OverlayPresence>
      <OverlayPresence value={deactivating ?? null}>
        {(activePack) => (
          <DeactivateFrameworkDialog name={packListName(activePack)} isBusy={setActive.isPending}
            error={setActive.isError && !isScopeFailure(setActive.error) ? t("couldNotDeactivate1NothingWasChanged", { value: packListName(activePack) }) : undefined}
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
        <ContentStack as="section" aria-label={t("allFrameworks")}>
          <Region title={t("active")} description={t("metWhenMappedControlsHaveCurrentEvidencePassing")} actions={
            <Button variant="secondary" label={t("customFrameworks")} onClick={() => setEditing(true)} />
          }>
            <ActiveFrameworks
              entries={activeEntries}
              peekedPack={peekedPack}
              isBusy={busyKey !== undefined || setFamily.isPending}
              onOpen={openFromName}
              onDeactivate={(entry) => {
                toast.clearFailures();
                if (entry.kind === "pack") { setActive.reset(); setDeactivating(entry.pack); return; }
                setFamily.reset();
                setDeactivatingFamily(entry);
              }}
              onAddPart={(member) => member.pack && startActivation(member.pack)}
              onRemovePart={(member) => { if (member.pack) { toast.clearFailures(); setActive.reset(); setDeactivating(member.pack); } }}
            />
          </Region>
          <FrameworkCatalogue
            entries={available}
            search={filters}
            onClear={clearFilters}
            isSearching={filtered}
            foldCategories={activeEntries.length > 0}
            onPreview={openPreview}
            onAdd={addEntry}
          />
          <FilterFooter total={entries.length - activeEntries.length} matching={available.length}
            onClear={available.length ? clearFilters : undefined} />
        </ContentStack>
      </Page>
    </PageHostProvider>
  );
}
