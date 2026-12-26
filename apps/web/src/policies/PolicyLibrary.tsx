import OutstandingPolicies, { AssignmentSearch, useAssignmentView } from "../policy-acknowledgements/OutstandingPolicies";
import { useIncompletePdf } from "../pdf-characters/useIncompletePdf";
import { personOption, type PersonOption } from "../ui/people/personOption";
import { usePageGroups } from "../ui/layout/GroupedRegister";
import { SignatureRequests } from "./SignatureRequests";
import { InfoDrawer } from "../ui/overlay/InfoDrawer";
import { useTranslation } from "react-i18next";
import { translate, formatInlineCount } from "../i18n/policiesRisksChecks";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Text } from "@astryxdesign/core/Text";
import { useCallback, useEffect, useId, useLayoutEffect, useMemo, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { useCommentCounts } from "../comments/queries";
import { OwnerBatchDialog, type OwnerBatchRegister } from "../controls/BulkReassignOwnerDialog";
import { SECTION_PREVIEW_ROWS } from "../controls/controlSections";
import { skippedNoticeDescription, skippedNoticeTitle, type SkippedOwnerItem } from "../controls/ownerBatch";
import { ControlScopeError } from "../controls/transport";
import { sessionScopeKey } from "../data/queryClient";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { hrefForViewSearch, viewForPath } from "../routes/paths";
import { BULK_SELECTION_MAX, REGISTER_PAGE_SIZE, TITLE_MAX } from "../shared/limits";
import { apiErrorCode, isServerBusyError } from "../shared/apiError";
import { LARGE_DOWNLOAD_TIMEOUT_MS, withRequestTimeout } from "../shared/timeouts";
import { translate as commonText } from "../i18n/common";
import StarterControlsDrawer from "../starter-controls/StarterControlsDrawer";
import { starterKeys } from "../starter-controls/queries";
import { readLibrary } from "../starter-controls/transport";
import { useIsAutoHeightViewport, useIsNarrow } from "../ui/breakpoints";
import { useActionToast } from "../ui/feedback";
import { useDebouncedSearch } from "../ui/forms/useDebouncedSearch";
import {
  Page,
  PageFailure,
  PageHeaderMenu,
  RecordPages,
  SelectionToolbarFrame,
  SelectionToolbarSlot,
  useBulkSelection,
  ViewTabs,
} from "../ui/layout";
import { useRecentlySavedRow } from "../ui/motion/useRecentlySavedRow";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { personName } from "../ui/personName";
import { WorkspacePending } from "../WorkspaceFeedback";
import { reachesSection } from "../workspace-session/capabilities";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import LinkControlsDrawer, { type LinkStart } from "./LinkControlsDrawer";
import PolicyBatchDecisionDialog, {
  batchSummary,
  inBatchScope,
  NO_REVISIONS_READ,
  readRevisionsInReview,
  type ReadRevisions,
  type PolicyBatchKind,
  type PolicyBatchOutcome,
} from "./PolicyBatchDecisionDialog";
import PolicyImportDialog, { importSummary, type PolicyImportOutcome } from "./PolicyImportDialog";
import { policyCount, type BatchNotice } from "./batchNotice";
import { listRequiredPolicies } from "./linksTransport";
import PolicyDraftForm from "./PolicyDraftForm";
import {
  clearOpenedPolicy,
  peekOpenedPolicy,
  rememberOpenedPolicy,
  setPolicyRecordHandoff,
} from "./policyHandoff";
import PolicyPeek from "./PolicyPeek";
import PolicyRegister, { PolicyFilterBar, type PolicySectionView } from "./PolicyRegister";
import { NO_POLICY_FACETS, parsePoliciesRoute, policyListSearch, policyListTab, policyRecordSearch, withNewPolicyEditor, type PolicyFacets, type PolicyListTab } from "./policyRoute";
import { usePolicyEditorRoute } from "./usePolicyEditorRoute";
import { policySections, policySection, useRemainingPolicyPages, wholeLibrary, type PolicySectionKey } from "./policySections";
import { policyLinkKeys, useLinkQuery } from "./queries";
import { shippedPlaceholders } from "./templatePlaceholders";
import RequiredPolicies, { requiredCounts, type CreatedFromRow, type RequiredPoliciesState } from "./RequiredPolicies";
import TemplateDrawer from "./TemplateDrawer";
import { entryOfControl, templateForEntry } from "./templatePlan";
import { listPolicyTemplates } from "./templatesTransport";
import { downloadPoliciesInForce, reassignPolicyOwners, type BulkPolicyOwnerOutcome, type Policy } from "./transport";
import { usePolicyLibrary } from "./usePolicyLibrary";
import { saveBlob } from "../shared/download";

type BulkTarget = { id: string; title: string };

const EMPTY_POLICIES: Policy[] = [];
const POLICY_NOUN = {
  get one() { return translate("policies.policyNoun"); },
  get many() { return translate("policies.policiesNoun"); },
};
const policyOwnerBatch: OwnerBatchRegister<BulkPolicyOwnerOutcome> = {
  noun: POLICY_NOUN,
  requestPrefix: "policy-owner",
  describe: (count) => translate("policies.ownerDescription", { count, value: formatInlineCount(count) }),
  reassign: reassignPolicyOwners,
};


/** Below this many rows in the groups that ask for work, the In force group starts open too. */
const FEW_WORK_ROWS = 10;
export default function PolicyLibrary({
  access,
  sessionKey,
  search,
  onNavigateSearch,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  sessionKey: string;
  search: string;
  onNavigateSearch: (nextSearch: string, options?: NavigateSearchOptions) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("policies-risks-checks");
  const commentCounts = useCommentCounts(access, "policy").data;
  const route = useMemo(() => parsePoliciesRoute(search), [search]);
  const routeQuery = route.kind === "list" ? route.q : "";
  const routeTab: PolicyListTab = route.kind === "list" ? route.tab : "all";
  const canManagePolicies = reachesSection(access, "managePolicies");
  const tab: PolicyListTab = canManagePolicies ? routeTab : "all";
  const pending = tab === "acknowledgements";
  const routeCreating = route.kind === "list" && route.creating;
  /**
   * The list's address, held back while the new policy editor is open. The editor's history entry sits right above
   * the list's, and the two must differ only by the editor's name for Back to stay inside the verified view and ask
   * about unsaved text. So a search, a filter or a page that settles under the open editor changes the list at once
   * and the address once the editor has closed.
   */
  const heldListSearch = useRef<string | null>(null);
  /** The editor is open. On Back with unsaved text the address drops the editor's name for a moment while it stays open. */
  const editorOpenRef = useRef(false);
  const navigateList = useCallback((next: string) => {
    if (routeCreating || editorOpenRef.current) heldListSearch.current = next;
    else onNavigateSearch(next, { replace: true, settled: true });
  }, [onNavigateSearch, routeCreating]);
  // The state, owner and review filters live in the URL beside the page, so a reload, Back or a copied link shows the
  // same list.
  const facets = route.kind === "list" ? route.facets : NO_POLICY_FACETS;
  const { state: stateFilter, owner: ownerFilter, review: reviewFilter } = facets;
  const [activeQuery, setActiveQuery] = useState(() => routeQuery.trim());
  const [peekId, setPeekId] = useState<string | null>(null);
  const prevRouteQuery = useRef(routeQuery);

  useEffect(() => {
    if (prevRouteQuery.current === routeQuery) return;
    prevRouteQuery.current = routeQuery;
    setActiveQuery(routeQuery.trim());
  }, [routeQuery]);

  const searchBox = useDebouncedSearch(
    activeQuery,
    (committed) => {
      setActiveQuery(committed);
      navigateList(policyListSearch(committed, routeTab, 1, facets));
    },
    { maxLength: TITLE_MAX },
  );

  const hasFacetFilters = stateFilter.length > 0 || ownerFilter.length > 0 || reviewFilter.length > 0;
  const hasAnyFilter = activeQuery !== "" || hasFacetFilters;

  // The state, owner and review filters narrow the list in place: a change starts it again on page 1.
  function changeFacets(next: Partial<PolicyFacets>) {
    setPeekId(null);
    const q = searchBox.takeCommittedDraft();
    setActiveQuery(q);
    navigateList(policyListSearch(q, routeTab, 1, { ...facets, ...next }));
  }
  const assignmentView = useAssignmentView(search, navigateList);
  const routePage = route.kind === "list" ? route.page : 1;
  const toPage = useCallback((page: number) => {
    navigateList(policyListSearch(activeQuery, routeTab, page, facets));
  }, [activeQuery, facets, navigateList, routeTab]);
  const paging = useMemo(() => ({ page: routePage, onPageChange: toPage }), [routePage, toPage]);
  // Only the visible list owns the page number and may correct it in the URL.
  const vm = usePolicyLibrary(access, onAccessChange, {
    q: activeQuery,
    state: stateFilter,
    owner: ownerFilter,
    review: reviewFilter,
  }, pending ? undefined : paging, !pending);
  const { records } = vm;
  // The editor is closed and its name has left the address (Back with unsaved text leaves the address first, and the
  // editor then puts it back): the held list address is written now.
  const editorOpen = vm.creating;
  editorOpenRef.current = editorOpen;
  useEffect(() => {
    if (routeCreating || editorOpen || heldListSearch.current === null) return;
    const held = heldListSearch.current;
    heldListSearch.current = null;
    onNavigateSearch(held, { replace: true, settled: true });
  }, [editorOpen, onNavigateSearch, routeCreating]);
  // The new policy editor has an address of its own (`/policies?new=policy`): Back closes it, a reload and a link open it.
  const leftForNewPolicy = useRef(false);
  const openNewPolicy = () => {
    if (vm.canChoose && !vm.creating) onNavigateSearch(withNewPolicyEditor(search, true), { replace: false, settled: true });
  };
  usePolicyEditorRoute<"policy">({
    wanted: route.kind === "list" && route.creating ? "policy" : undefined,
    open: vm.creating ? "policy" : undefined,
    ready: vm.canChoose && !vm.creating,
    busy: vm.writing,
    allowed: () => canManagePolicies,
    start: vm.create,
    cancel: vm.cancel,
    navigate: (editor, unwind) => {
      // A saved new policy opens its record in place of the editor's entry; there is nothing left here to drop.
      if (leftForNewPolicy.current) return;
      onNavigateSearch(
        withNewPolicyEditor(search, editor !== undefined),
        editor === undefined ? (unwind ? { back: true, settled: true } : { replace: true, settled: true }) : { replace: false, settled: true },
      );
    },
  });
  const canBulkReassign = reachesSection(access, "reassignPolicyOwners");
  const canApprove = reachesSection(access, "reviewPolicy");
  const canPutInForce = reachesSection(access, "publishPolicy");
  const canSelect = canBulkReassign || canApprove || canPutInForce;
  const isAutoHeight = useIsAutoHeightViewport();
  const narrow = useIsNarrow();
  const required = useLinkQuery(
    policyLinkKeys.required(access),
    (signal) => listRequiredPolicies(access, signal),
    undefined,
    canManagePolicies,
  );
  const canUseTemplates = reachesSection(access, "policyTemplates");
  const templates = useLinkQuery(policyLinkKeys.templates(access), (signal) => listPolicyTemplates(access, signal), undefined, canUseTemplates);
  const placeholders = useMemo(() => shippedPlaceholders(templates.data), [templates.data]);
  const library = useLinkQuery(starterKeys.library(access), (signal) => readLibrary(access, signal), undefined, canUseTemplates);
  const toast = useActionToast();
  const filterKey = JSON.stringify([activeQuery, stateFilter, ownerFilter, reviewFilter]);
  const { recentlySavedRowId, markSaved, clearSaved } = useRecentlySavedRow(`${sessionKey}:${filterKey}`);
  const [linkStart, setLinkStart] = useState<LinkStart>();
  /** Set while the template drawer is open; `id` is the template a required-policy row started it on. */
  const [templateStart, setTemplateStart] = useState<{ id?: string }>();
  const [starterEntry, setStarterEntry] = useState<string>();
  /** The control a row's flow created and the starter entry that row stood for. */
  const [createdFromRow, setCreatedFromRow] = useState<CreatedFromRow>();
  const [returnFocusId] = useState(() => peekOpenedPolicy(sessionKey));
  const [bulkTargets, setBulkTargets] = useState<BulkTarget[] | null>(null);
  const bulkTargetIds = useMemo(() => bulkTargets?.map((target) => target.id) ?? null, [bulkTargets]);
  /** What the last batch skipped and why, until it is dismissed or another batch runs. */
  const [skippedNotice, setSkippedNotice] = useState<BatchNotice | null>(null);
  /** Set while a batch approval or putting in force is open, with the policies selected when it opened. */
  const [batch, setBatch] = useState<{ kind: PolicyBatchKind; targets: Policy[]; read: ReadRevisions } | null>(null);
  const [readingOwn, setReadingOwn] = useState(false);
  const [signaturesOpen, setSignaturesOpen] = useState(false);
  const [importing, setImporting] = useState(false);
  const [downloading, setDownloading] = useState(false);
  const incompletePdf = useIncompletePdf();
  const actionsUnavailableId = useId();
  const newButton = useRef<HTMLButtonElement>(null);
  const policiesTableRef = useRef<HTMLTableElement>(null);
  const rows = useRef(new Map<string, HTMLAnchorElement | null>());
  const focusedReturn = useRef(false);
  const wasCreating = useRef(false);
  const pendingTableFocus = useRef(false);
  const scopeKey = sessionScopeKey(access).join("\0");
  const loadedScopeRef = useRef<string | null>(null);
  if (records.page !== undefined) loadedScopeRef.current = scopeKey;
  const hasLoadedOnce = loadedScopeRef.current === scopeKey;
  const policies = records.page?.items ?? EMPTY_POLICIES;

  // Combine workspace-wide policy owners from the server with owners observed on loaded rows so
  // page-2+ owners stay selectable on page 1 and direct empty-search URLs still show the Owner filter.
  const [knownOwners, setKnownOwners] = useState<{ scope: string; entries: Map<string, string> }>(() => ({
    scope: scopeKey,
    entries: new Map(),
  }));
  useEffect(() => {
    setKnownOwners((previous) => {
      const base = previous.scope === scopeKey ? previous.entries : new Map<string, string>();
      let changed = previous.scope !== scopeKey;
      const next = new Map(base);
      for (const owner of vm.owners) {
        const label = personName(owner);
        if (next.get(owner.id) !== label) {
          next.set(owner.id, label);
          changed = true;
        }
      }
      for (const policy of policies) {
        const label = policy.owner ? personName(policy.owner) : policy.ownerMemberId;
        if (next.get(policy.ownerMemberId) !== label) {
          next.set(policy.ownerMemberId, label);
          changed = true;
        }
      }
      return changed ? { scope: scopeKey, entries: next } : previous;
    });
  }, [policies, scopeKey, vm.owners]);

  const ownerOptions: PersonOption[] = useMemo(() => {
    const map = new Map<string, string>(knownOwners.scope === scopeKey ? knownOwners.entries : undefined);
    for (const owner of vm.owners) {
      map.set(owner.id, personName(owner));
    }
    for (const policy of policies) {
      map.set(policy.ownerMemberId, policy.owner ? personName(policy.owner) : policy.ownerMemberId);
    }
    const options = [...map.entries()]
      .map(([value, label]) => personOption(value, label))
      .sort((left, right) => left.label.localeCompare(right.label));
    // An owner the URL names that no policy or member list shows (a member who owns no policy, or a link from another
    // workspace) keeps a label of its own, never the member ID.
    for (const owner of ownerFilter) {
      if (!map.has(owner)) options.push({ value: owner, label: t("policies.selectedOwner") });
    }
    return options;
  }, [knownOwners, ownerFilter, policies, scopeKey, vm.owners, t]);

  /** Whether the workspace has a policy at all; no search says it has none. Unknown until the unsearched list is read. */
  const hasPolicies = vm.hasPolicies === true;
  const requiredState: RequiredPoliciesState = required.data ? { status: "ready", ...required.data }
    : required.status === "error" || required.status === "unavailable" ? { status: "error" } : { status: "loading" };

  const selectionScopeKey = JSON.stringify([
    access.workspaceId,
    access.memberId,
    access.role,
    canBulkReassign,
    canApprove,
    canPutInForce,
    activeQuery,
    stateFilter,
    ownerFilter,
    reviewFilter,
  ]);
  const [shownSelectionScope, setShownSelectionScope] = useState(selectionScopeKey);
  if (shownSelectionScope !== selectionScopeKey) {
    setShownSelectionScope(selectionScopeKey);
    setBulkTargets(null);
    setSkippedNotice(null);
    setBatch(null);
  }

  // Without a state or review filter, the first page is grouped by state over the whole library: the pages after it
  // are read with the same search and owners (the API filters the list and pages it by id, it does not group it).
  const groupsByState = tab === "all" && routePage === 1 && stateFilter.length === 0 && reviewFilter.length === 0;
  const firstPage = groupsByState && records.pageNumber === 1 ? records.page : undefined;
  const wholeFilters = useMemo(() => ({ q: activeQuery, owner: ownerFilter }), [activeQuery, ownerFilter]);
  const remainingPages = useRemainingPolicyPages(
    access,
    groupsByState ? wholeFilters : null,
    firstPage?.nextBefore ?? null,
  );
  const remainingFailed = remainingPages.isError && (!remainingPages.data || remainingPages.isPlaceholderData);
  const currentWhole = useMemo(() => {
    if (!firstPage) return undefined;
    if (firstPage.nextBefore === null) return firstPage.items;
    if (!remainingPages.data || remainingPages.isPlaceholderData) return undefined;
    return wholeLibrary(firstPage.items, remainingPages.data);
  }, [firstPage, remainingPages.data, remainingPages.isPlaceholderData]);
  // While the later pages are read again, the groups keep the last whole library they showed for the same search.
  const wholeKey = JSON.stringify([scopeKey, activeQuery, ownerFilter]);
  const [lastWhole, setLastWhole] = useState<{ key: string; policies: Policy[] } | null>(null);
  if (currentWhole && (lastWhole?.policies !== currentWhole || lastWhole.key !== wholeKey)) {
    setLastWhole({ key: wholeKey, policies: currentWhole });
  }
  if (!groupsByState && lastWhole) setLastWhole(null);
  const keptWhole = lastWhole?.key === wholeKey ? lastWhole.policies : undefined;
  const wholePolicies = groupsByState && !remainingFailed ? (currentWhole ?? keptWhole ?? null) : null;
  const groupsPending = groupsByState && !remainingFailed && !currentWhole;
  const searchingLibrary = activeQuery !== "";
  const sections = useMemo(() => {
    if (!wholePolicies) return null;
    const groups = policySections(t)
      .map((section) => ({ ...section, rows: wholePolicies.filter((policy) => policySection(policy) === section.key) }))
      .filter((section) => section.rows.length > 0);
    // One group says nothing a plain list does not: the library stays one paged list.
    if (groups.length < 2) return null;
    // In force starts folded only when the groups that ask for work fill the page; under a few rows of work the page
    // would open nearly empty, with the policies in force hidden behind one band.
    const workRows = groups.filter((section) => section.isOpen).reduce((sum, section) => sum + section.rows.length, 0);
    return groups.map((section) => ({
      ...section,
      startsOpen: searchingLibrary || section.isOpen || (section.key === "in_force" && workRows < FEW_WORK_ROWS),
      foldKey: searchingLibrary ? `search:${section.key}` : section.key,
    }));
  }, [searchingLibrary, wholePolicies, t]);
  const { groupOpen, toggle: toggleGroup, setOpen } = usePageGroups(access, "policies");
  const openFoldKeys = useMemo(
    () => new Set((sections ?? []).filter(({ foldKey, startsOpen }) => groupOpen(foldKey, startsOpen)).map(({ foldKey }) => foldKey)),
    [groupOpen, sections],
  );
  const firstOpenFoldKey = sections?.find(({ foldKey }) => openFoldKeys.has(foldKey))?.foldKey;
  const [shownInFull, setShownInFull] = useState<ReadonlySet<PolicySectionKey>>(() => new Set());
  const sectionRows = useCallback(
    (section: { key: PolicySectionKey; rows: Policy[] }) => (
      // A group never hides a single row behind "Show all": one more row takes less room than the link.
      shownInFull.has(section.key) || section.rows.length <= SECTION_PREVIEW_ROWS + 1
        ? section.rows
        : section.rows.slice(0, SECTION_PREVIEW_ROWS)
    ),
    [shownInFull],
  );
  // The rows on screen, in order: the shown rows of the open groups, or the page. Selection and the peek's previous
  // and next follow them.
  const listedPolicies = useMemo(
    () => (sections ? sections.filter(({ foldKey }) => openFoldKeys.has(foldKey)).flatMap(sectionRows) : policies),
    [openFoldKeys, policies, sectionRows, sections],
  );
  /** Every policy the register has read for this list: the whole library while it is grouped, else the page. */
  const knownPolicies = wholePolicies ?? policies;
  // Coming back from a policy's record opens the group that holds it, in full when it is past the group's first rows.
  const returnSection = sections && returnFocusId
    ? sections.find(({ rows }) => rows.some((policy) => policy.id === returnFocusId))
    : undefined;
  const openedForReturn = useRef(false);
  useEffect(() => {
    if (!returnSection || openedForReturn.current) return;
    openedForReturn.current = true;
    if (!openFoldKeys.has(returnSection.foldKey)) setOpen(returnSection.foldKey, true);
    if (!sectionRows(returnSection).some((policy) => policy.id === returnFocusId)) {
      setShownInFull((current) => new Set(current).add(returnSection.key));
    }
  }, [openFoldKeys, returnFocusId, returnSection, sectionRows, setOpen]);
  const sectionTables = useRef(new Map<PolicySectionKey, HTMLTableElement>());
  const focusAfterShowAll = useRef<PolicySectionKey | null>(null);
  useLayoutEffect(() => {
    const key = focusAfterShowAll.current;
    if (!key) return;
    focusAfterShowAll.current = null;
    // The `Show all` button goes away with the click; the first row it added takes focus.
    sectionTables.current.get(key)
      ?.querySelectorAll("tbody tr")[SECTION_PREVIEW_ROWS]
      ?.querySelector<HTMLElement>("a[href]")
      ?.focus();
  }, [shownInFull]);

  useLayoutEffect(() => {
    if (!pendingTableFocus.current || bulkTargets !== null || batch !== null) return;
    const table = policiesTableRef.current;
    if (table) {
      pendingTableFocus.current = false;
      table.focus({ preventScroll: true });
    }
  }, [batch, bulkTargets]);

  const bulkSelection = useBulkSelection({
    rows: listedPolicies,
    idKey: "id",
    getLabel: (policy) => policy.title,
    limit: BULK_SELECTION_MAX,
    // A filter, a search or another page starts a new selection, as the list's own rows change.
    scopeKey: JSON.stringify([selectionScopeKey, routePage]),
  });
  const selectedKeys = bulkSelection.state.selectedKeys;
  const tablePlugins = useMemo(
    () => (canSelect && !narrow ? { selection: bulkSelection.plugin } : undefined),
    [canSelect, narrow, bulkSelection.plugin],
  );

  const rowRef = useCallback((id: string) => (link: HTMLAnchorElement | null) => {
    rows.current.set(id, link);
  }, []);

  useEffect(() => {
    if (!returnFocusId) return;
    if (records.status === "error" || records.status === "unavailable") {
      clearOpenedPolicy(sessionKey, returnFocusId);
    }
  }, [records.status, returnFocusId, sessionKey]);

  useEffect(() => () => {
    if (returnFocusId && viewForPath(window.location.pathname) !== "policies") {
      clearOpenedPolicy(sessionKey, returnFocusId);
    }
  }, [returnFocusId, sessionKey]);

  useLayoutEffect(() => {
    if (!returnFocusId || focusedReturn.current || vm.creating) return;
    if (!records.page || (tab === "required" && requiredState.status === "loading")) return;
    // The row comes back once the groups are drawn and the group that holds it is open.
    if (groupsPending || (returnSection && !listedPolicies.some((policy) => policy.id === returnFocusId))) return;
    focusedReturn.current = true;
    clearOpenedPolicy(sessionKey, returnFocusId);
    const row = rows.current.get(returnFocusId);
    (row ?? newButton.current)?.focus();
  }, [tab, records.page, requiredState.status, returnFocusId, sessionKey, vm.creating, groupsPending, returnSection, listedPolicies]);

  useLayoutEffect(() => {
    if (!vm.creating && wasCreating.current) {
      newButton.current?.focus();
    }
    wasCreating.current = vm.creating;
  }, [vm.creating]);

  const handleClearFilters = () => {
    searchBox.reset("");
    setActiveQuery("");
    setPeekId(null);
    onNavigateSearch(policyListSearch("", tab), { replace: true, settled: true });
  };

  function openBulkReassign() {
    const chosen = bulkSelection.items.map(({ id, label }) => ({ id, title: label }));
    if (chosen.length === 0) return;
    setBulkTargets(chosen);
  }

  function handleBulkReassignSuccess(outcome: BulkPolicyOwnerOutcome) {
    const titleById = new Map<string, string>();
    for (const policy of knownPolicies) titleById.set(policy.id, policy.title);
    for (const target of bulkTargets ?? []) titleById.set(target.id, target.title);
    const skipped: SkippedOwnerItem[] = outcome.skipped.map((item) => ({
      id: item.id,
      title: titleById.get(item.id) ?? t("policies.aPolicy"),
      reason: item.reason,
    }));
    pendingTableFocus.current = true;
    bulkSelection.clear();
    setBulkTargets(null);
    const notice = { updatedCount: outcome.updated.length, skipped };
    setSkippedNotice(
      skipped.length > 0
        ? { title: skippedNoticeTitle(notice, POLICY_NOUN), description: skippedNoticeDescription(skipped, POLICY_NOUN) }
        : null,
    );
    if (outcome.updated.length === 1) {
      markSaved(outcome.updated[0]!.id);
    }
    if (outcome.updated.length > 0) {
      toast.done(t("policies.reassigned", { count: outcome.updated.length, value: formatInlineCount(outcome.updated.length) }));
    }
    vm.refreshAfterBulk();
  }

  async function openBatch(kind: PolicyBatchKind) {
    const targets = knownPolicies.filter((policy) => selectedKeys.has(policy.id));
    if (targets.length === 0 || readingOwn) return;
    toast.clearFailures();
    if (kind === "publish") {
      setBatch({ kind, targets, read: NO_REVISIONS_READ });
      return;
    }
    setReadingOwn(true);
    try {
      setBatch({ kind, targets, read: await readRevisionsInReview(access, targets, withRequestTimeout()) });
    } catch (failure: unknown) {
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) onAccessChange(failure);
      else if (failure instanceof ControlScopeError) onAccessChange();
      else toast.failed(t("policies.readSelectedFailed"), { retry: () => void openBatch(kind) });
    } finally {
      setReadingOwn(false);
    }
  }

  function handleBatchDone(outcome: PolicyBatchOutcome) {
    pendingTableFocus.current = true;
    bulkSelection.clear();
    setBatch(null);
    if (outcome.updated.length === 1) markSaved(outcome.updated[0]!);
    showSummary(batchSummary(outcome));
    vm.refreshAfterBulk();
  }

  function handleImported(outcome: PolicyImportOutcome) {
    setImporting(false);
    if (outcome.drafts.length === 1) markSaved(outcome.drafts[0]!.policyId);
    showSummary(importSummary(outcome));
    vm.refreshAfterBulk();
  }

  /** A toast for what a batch did, and the notice above every tab's content for what it skipped, as reassigning owners does. */
  function showSummary({ message, notice }: { message: string | null; notice: BatchNotice | null }) {
    setSkippedNotice(notice);
    if (message) toast.done(message);
  }

  async function downloadInForce(allowMissingCharacters = false) {
    if (downloading) return;
    setDownloading(true);
    try {
      const file = await downloadPoliciesInForce(withRequestTimeout(undefined, LARGE_DOWNLOAD_TIMEOUT_MS), allowMissingCharacters);
      if (file) saveBlob(file.blob, file.filename);
      // The last policy in force was retired since the library was read: read it again, and the item turns off.
      else vm.refreshAfterBulk();
    } catch (failure: unknown) {
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) onAccessChange(failure);
      else if (!incompletePdf.offer(failure, () => void downloadInForce(true))) {
        toast.failed(isServerBusyError(failure) ? commonText("download.serverBusy")
          : apiErrorCode(failure) === "export_too_large" ? t("policies.downloadInForceTooLarge")
          : t("policies.downloadInForceFailed"));
      }
    } finally {
      setDownloading(false);
    }
  }

  const templateOf = (target: { controlId: string } | { starterEntryId: string }) => {
    if (!templates.data || !library.data) return undefined;
    const entryId = "starterEntryId" in target ? target.starterEntryId : entryOfControl(library.data, target.controlId);
    return templateForEntry(templates.data, entryId)?.id;
  };
  const openTemplates = (opener?: HTMLButtonElement | null, id?: string) => {
    // WebKit does not focus a clicked button, and the drawer returns focus to what had it.
    opener?.focus();
    toast.clearFailures();
    setPeekId(null);
    setTemplateStart({ id });
  };
  const selectPolicy = (policy: Policy) => {
    if (!vm.canChoose) return;
    setPeekId(null);
    const publication = policy.latestPublishedRevision !== null && policy.lastPublishedAt !== null
      ? { revision: policy.latestPublishedRevision, publishedAt: policy.lastPublishedAt }
      : undefined;
    setPolicyRecordHandoff(sessionKey, policy.id, {
      title: policy.title,
      minimum: policy.currentRevision,
      publication,
    });
    rememberOpenedPolicy(sessionKey, policy.id, activeQuery);
    onNavigateSearch(policyRecordSearch(policy.id), { replace: false, settled: true });
  };

  // The peek steps through the rows on screen; it stays open on its policy when the group that holds it folds.
  const peekIndex = peekId ? listedPolicies.findIndex((policy) => policy.id === peekId) : -1;
  const peekPolicy = !narrow && peekId ? (knownPolicies.find((policy) => policy.id === peekId) ?? null) : null;
  const previousPeekId = peekIndex > 0 ? listedPolicies[peekIndex - 1]!.id : null;
  const nextPeekId = peekIndex >= 0 && peekIndex + 1 < listedPolicies.length ? listedPolicies[peekIndex + 1]!.id : null;

  if (records.status === "unavailable") {
    return (
      <Page type="register">
        <EmptyState
          title={t("policies.policiesUnavailable")}
          headingLevel={2}
          description={t("policies.accessDenied")}
        />
      </Page>
    );
  }
  const initialWaiting = !hasLoadedOnce && !hasAnyFilter && !records.page && (
    records.status === "loading" || (tab === "required" && requiredState.status === "loading")
  );
  if (!pending && initialWaiting) return <WorkspacePending view="policies" />;

  const policiesLoadFailed = !records.page && records.status === "error";
  const bothSectionsFailed = policiesLoadFailed && !hasAnyFilter && (!canManagePolicies || requiredState.status === "error");

  const actionsUnavailableText = canUseTemplates && canManagePolicies
    ? t("policies.actionsUntilLoaded")
    : canManagePolicies
      ? t("policies.createUntilLoaded")
      : canUseTemplates
        ? t("policies.templateUntilLoaded")
        : undefined;
  const loadFailureDescription = actionsUnavailableText ? (
    <Text as="span" id={actionsUnavailableId}>{actionsUnavailableText}</Text>
  ) : undefined;

  const headerActions = (
    <>
      <Button variant="secondary" label={t("policies.signatureRequests")} onClick={() => { setPeekId(null); setSignaturesOpen(true); }} />
      {canUseTemplates && (
        <Button
          label={t("policies.startFromTemplate")}
          variant="secondary"
          isDisabled={!vm.canChoose}
          aria-describedby={policiesLoadFailed ? actionsUnavailableId : undefined}
          onClick={(event) => openTemplates(event.currentTarget)}
        />
      )}
      {canManagePolicies && (
        <Button
          data-create-action="true" data-command-id="create-policy"
          label={t("policies.newPolicy")}
          variant="primary"
          ref={newButton}
          isDisabled={!vm.canChoose}
          aria-describedby={policiesLoadFailed ? actionsUnavailableId : undefined}
          onClick={() => { setPeekId(null); openNewPolicy(); }}
        />
      )}
      <PageHeaderMenu
        label={t("policies.morePolicyActions")}
        items={[
          ...(canManagePolicies ? [{
            label: t("policies.importPoliciesMenu"),
            isDisabled: !vm.canChoose,
            onClick: () => {
              toast.clearFailures();
              setPeekId(null);
              setImporting(true);
            },
          }] : []),
          {
            label: t("policies.downloadInForcePDF"),
            isDisabled: downloading || vm.hasInForce === false,
            description: vm.hasInForce === false ? t("policies.noPolicyIsInForceYet") : undefined,
            onClick: () => void downloadInForce(),
          },
        ]}
      />
    </>
  );

  // The bulk bar offers a decision only when the selection holds a policy it applies to.
  const selectedPolicies = knownPolicies.filter((policy) => selectedKeys.has(policy.id));
  const offersApprove = canApprove && selectedPolicies.some((policy) => inBatchScope("approve", policy));
  const offersPutInForce = canPutInForce && selectedPolicies.some((policy) => inBatchScope("publish", policy));
  const selectionToolbar = canSelect && bulkSelection.state.hasSelection ? (
    <SelectionToolbarFrame
      aria-label={t("policies.bulkPolicyActions")}
      selection={bulkSelection.state}
      label={t("policies.selectedPolicies")}
      clearLabel={t("policies.unselectAll")}
      renderSelectionLabel={(count) => bulkSelection.countLabel(count)}
      startContent={(
        <>
          {offersApprove && <Button label={t("policies.approve")} variant="secondary" isLoading={readingOwn} onClick={() => void openBatch("approve")} />}
          {offersPutInForce && <Button label={t("policies.putInForce")} variant="secondary" onClick={() => void openBatch("publish")} />}
          {canBulkReassign && <Button label={t("policies.reassignOwner")} variant="secondary" onClick={openBulkReassign} />}
        </>
      )}
    />
  ) : undefined;

  // A search on its way has no page yet: the box being typed in stays, or it would lose the focus and the next letters.
  const showFilters = hasAnyFilter || searchBox.draft.trim().length > 0 || policies.length > 0
    || (hasLoadedOnce && !records.page && records.status === "loading");
  const listedCount = sections && wholePolicies ? wholePolicies.length : policies.length;
  const countText = !records.page
    ? undefined
    : sections && groupsPending
      ? t("policies.loadingPolicies")
      : policyCount(listedCount);
  const counts = requiredCounts(requiredState);
  const viewEnd = pending ? <AssignmentSearch view={assignmentView} navigate={navigateList} /> : tab === "all" ? (showFilters ? (
    <PolicyFilterBar
      query={searchBox.draft}
      activeQuery={activeQuery}
      stateFilter={stateFilter}
      ownerFilter={ownerFilter}
      reviewFilter={reviewFilter}
      ownerOptions={ownerOptions}
      count={countText}
      onQueryChange={searchBox.onChange}
      onQueryKeyDown={searchBox.onKeyDown}
      onStateFilterChange={(next) => changeFacets({ state: next })}
      onOwnerFilterChange={(next) => changeFacets({ owner: next })}
      onReviewFilterChange={(next) => changeFacets({ review: next })}
      onRecentlySavedEnd={clearSaved}
    />
  ) : undefined) : tab === "required" && counts && counts.listed > 0 ? (
    <Text type="supporting" color="secondary" hasTabularNumbers>
      {counts.missing > 0
        ? t("policies.missingCount", { missing: formatInlineCount(counts.missing), total: formatInlineCount(counts.listed) })
        : t("policies.requiredCount", { value: formatInlineCount(counts.listed) })}
    </Text>
  ) : undefined;
  const viewTabs = [
    ...(canManagePolicies ? (["all", "required", "acknowledgements"] as const).map((id) => ({
      id,
      label: id === "all" ? t("policies.all") : id === "required" ? t("policies.required") : t(narrow ? "ack.pending" : "ack.outstanding"),
      href: hrefForViewSearch(policyListSearch(activeQuery, id, 1, facets)),
    })) : []),
  ];
  const viewsRow = viewTabs.length > 0 || viewEnd ? (
    <ViewTabs
      label={t("policies.policyViews")}
      tabs={viewTabs}
      currentId={tab}
      onSelect={(id) => {
        setPeekId(null);
        onNavigateSearch(policyListSearch(activeQuery, policyListTab(id), 1, facets), { replace: false, settled: true });
      }}
      end={viewEnd}
    />
  ) : undefined;
  const toolbar = viewsRow || (tab === "all" && !isAutoHeight && selectionToolbar) ? (
    <SelectionToolbarSlot filterBar={viewsRow} selectionToolbar={tab === "all" ? selectionToolbar : undefined} />
  ) : undefined;

  const skippedBanner = skippedNotice ? (
    <Banner
      status="info"
      role="status"
      title={skippedNotice.title}
      description={skippedNotice.description}
      isDismissable
      onDismiss={() => setSkippedNotice(null)}
    />
  ) : undefined;

  const peekOverlay = (
    <OverlayPresence value={!vm.creating && !templateStart && !linkStart && !starterEntry && !bulkTargetIds && !batch && !importing ? peekPolicy : null}>
      {(activePolicy) => (
        <PolicyPeek
          access={access}
          policy={activePolicy}
          isOpen
          canManage={canManagePolicies}
          focusKey={activePolicy.id}
          hasNavigation={listedPolicies.length > 1}
          onPrevious={previousPeekId ? () => setPeekId(previousPeekId) : undefined}
          onNext={nextPeekId ? () => setPeekId(nextPeekId) : undefined}
          onClose={() => setPeekId(null)}
          onOpenFullRecord={selectPolicy}
          onOwnerChanged={() => {
            markSaved(activePolicy.id);
            vm.refreshAfterBulk();
          }}
          onAuthFailure={records.rejectScope}
        />
      )}
    </OverlayPresence>
  );

  const overlays = (
    <>
      {incompletePdf.dialog}
      {peekOverlay}
      <OverlayPresence value={signaturesOpen}>
        <InfoDrawer isOpen={signaturesOpen} title={t("seals.panel")} onClose={() => setSignaturesOpen(false)}>
          <SignatureRequests access={access} onAuthFailure={canManagePolicies ? records.rejectScope : undefined} />
        </InfoDrawer>
      </OverlayPresence>
      <OverlayPresence value={canApprove || canPutInForce ? batch : null}>
        {(activeBatch) => (
          <PolicyBatchDecisionDialog
            kind={activeBatch.kind}
            access={access}
            targets={activeBatch.targets}
            read={activeBatch.read}
            onClose={() => setBatch(null)}
            onDone={handleBatchDone}
            onAccessChange={onAccessChange}
            returnFocusFallbackRef={policiesTableRef}
          />
        )}
      </OverlayPresence>
      <OverlayPresence value={canManagePolicies && importing}>
        <PolicyImportDialog
          access={access}
          onClose={() => setImporting(false)}
          onDone={handleImported}
          onAccessChange={onAccessChange}
          returnFocusFallbackRef={newButton}
        />
      </OverlayPresence>
      {(canManagePolicies || canUseTemplates) && (
        <>
          <OverlayPresence value={canBulkReassign ? bulkTargetIds : null}>
            {(activeTargetIds) => (
              <OwnerBatchDialog
                register={policyOwnerBatch}
                isOpen
                access={access}
                selectedIds={activeTargetIds}
                onClose={() => setBulkTargets(null)}
                onSuccess={handleBulkReassignSuccess}
                onUnconfirmed={vm.refreshAfterBulk}
                onAccessChange={onAccessChange}
                returnFocusFallbackRef={policiesTableRef}
              />
            )}
          </OverlayPresence>
          <OverlayPresence value={canManagePolicies ? (linkStart ?? null) : null}>
            {(activeStart) => (
              <LinkControlsDrawer access={access} isOpen
                start={activeStart} onClose={() => setLinkStart(undefined)} onScopeFailure={required.rejectScope}
                onLinked={(links) => {
                  setLinkStart(undefined);
                  markSaved(links[0]?.policy.policyId);
                  toast.done(t("policies.policyLinked", {
                    count: links.length, value: formatInlineCount(links.length),
                    title: links[0]?.policy.title ?? t("policies.policy"), control: links[0]?.controlTitle,
                  }));
                }} />
            )}
          </OverlayPresence>
          <OverlayPresence value={canManagePolicies ? (starterEntry ?? null) : null}>
            {(activeEntryId) => (
              <StarterControlsDrawer access={access} search={search} openOn="controls"
                entryId={activeEntryId}
                onClose={({ controlIds }) => {
                  if (controlIds[0] !== undefined) setCreatedFromRow({ controlId: controlIds[0], entryId: activeEntryId });
                  setStarterEntry(undefined);
                  required.refetch();
                }}
                onNavigateSearch={onNavigateSearch} onAccessChange={onAccessChange} />
            )}
          </OverlayPresence>
          <OverlayPresence value={canUseTemplates ? (templateStart ?? null) : null}>
            {(activeTemplate) => (
              <TemplateDrawer access={access} isOpen initialId={activeTemplate.id}
                templates={templates} library={library} onClose={() => setTemplateStart(undefined)} onScopeFailure={required.rejectScope}
                onSaved={() => void records.load(null)}
                onCreated={(draft) => {
                  setTemplateStart(undefined);
                  setPolicyRecordHandoff(sessionKey, draft.revision.policyId, {
                    title: draft.revision.title,
                    minimum: draft.revision.revision,
                    receipt: { revision: draft.revision, message: t("policies.templateSaved", { title: draft.template.title }) },
                    templateDraft: draft,
                  });
                  rememberOpenedPolicy(sessionKey, draft.revision.policyId, activeQuery);
                  onNavigateSearch(policyRecordSearch(draft.revision.policyId), { replace: false, settled: true });
                }} />
            )}
          </OverlayPresence>
          <OverlayPresence value={canManagePolicies && vm.creating}>
            <PolicyDraftForm
              access={access}
              busy={vm.writing}
              error={vm.error}
              onCancel={vm.cancel}
              returnFocusFallbackRef={newButton}
              placeholders={placeholders}
              onSave={(draft) => {
                vm.createDraft(draft, (revision) => {
                  setPolicyRecordHandoff(sessionKey, revision.policyId, {
                    title: revision.title,
                    minimum: revision.revision,
                    receipt: { revision, message: t("policies.draftSaved", { value: formatInlineCount(revision.revision) }) },
                  });
                  rememberOpenedPolicy(sessionKey, revision.policyId, activeQuery);
                  leftForNewPolicy.current = true;
                  onNavigateSearch(policyRecordSearch(revision.policyId), { replace: true, settled: true });
                });
              }}
            />
          </OverlayPresence>
        </>
      )}
    </>
  );

  const sectionViews: PolicySectionView[] | null = sections ? sections.map((section) => ({
    key: section.key,
    label: section.label,
    count: section.rows.length,
    rows: sectionRows(section),
    isOpen: openFoldKeys.has(section.foldKey),
    onOpenChange: (open) => toggleGroup(section.foldKey, open),
    onShowAll: () => {
      focusAfterShowAll.current = section.key;
      setShownInFull((current) => new Set(current).add(section.key));
    },
    tableRef: (table) => {
      if (table) sectionTables.current.set(section.key, table);
      else sectionTables.current.delete(section.key);
      // Focus comes back to the first open group's rows after a bulk action or a dialog.
      if (table && section.foldKey === firstOpenFoldKey) policiesTableRef.current = table;
    },
  })) : null;

  if (!pending && bothSectionsFailed) {
    return (
      <Page
        type="register"
        actions={headerActions}
        notice={skippedBanner}
        overlays={overlays}
      >
        <PageFailure
          kind="load"
          headingLevel={2}
          title={t("policies.couldNotLoadPolicies")}
          description={loadFailureDescription}
          onRetry={() => {
            records.load(null);
            if (canManagePolicies && requiredState.status === "error") required.refetch();
          }}
        />
      </Page>
    );
  }

  return (
    <Page
      type="register"
      actions={headerActions}
      toolbar={toolbar}
      notice={skippedBanner}
      overlays={overlays}
    >
      {pending ? (
        <OutstandingPolicies access={access} onScopeError={records.rejectScope} page={routePage} view={assignmentView}
          navigate={navigateList} onOpenPolicy={(id) => onNavigateSearch(policyRecordSearch(id, { tab: "acknowledgements" }), { replace: false, settled: true })} />
      ) : tab === "required" ? (
        <RequiredPolicies state={requiredState} actionLabel={hasPolicies ? t("policies.linkPolicy") : t("policies.newPolicy")}
          canAct={vm.canChoose && records.page !== undefined && vm.hasPolicies !== undefined}
          onAct={(row) => (hasPolicies ? setLinkStart({ controls: [{ id: row.controlId, title: row.controlTitle }] }) : openNewPolicy())}
          createdFromRow={createdFromRow}
          templateOf={canUseTemplates ? templateOf : () => undefined}
          onUseTemplate={(id, opener) => openTemplates(opener, id)}
          onAddStarter={(entryId, opener) => {
            // WebKit does not focus a clicked button, and the drawer returns focus to what had it.
            opener.focus();
            toast.clearFailures();
            setStarterEntry(entryId);
          }}
          onRetry={required.refetch} />
      ) : (
        <>
          {(records.page || hasAnyFilter || hasLoadedOnce) && (
            <PolicyRegister
              commentCounts={commentCounts}
              policies={policies}
              hasPage={records.page !== undefined}
              searching={records.status === "loading" && !records.page}
              query={searchBox.draft}
              activeQuery={activeQuery}
              stateFilter={stateFilter}
              ownerFilter={ownerFilter}
              reviewFilter={reviewFilter}
              onClearFilters={handleClearFilters}
              canOpen={vm.canChoose}
              canManage={canManagePolicies}
              peekId={peekPolicy?.id ?? null}
              onPeek={(policy) => { if (vm.canChoose) setPeekId(policy.id); }}
              onOpen={(policy) => selectPolicy(policy)}
              rowRef={rowRef}
              recentlySavedRowId={recentlySavedRowId}
              onRecentlySavedEnd={clearSaved}
              tablePlugins={tablePlugins}
              tableRef={policiesTableRef}
              selectionToolbar={selectionToolbar}
              isAutoHeight={isAutoHeight}
              sections={sectionViews}
              selectAll={bulkSelection.selectAll}
              sectionsBusy={groupsPending}
              pagination={(
                <RecordPages label={t("policies.policyPages")} page={records.pageNumber} hasMore={records.hasNext}
                  pageSize={REGISTER_PAGE_SIZE} itemCount={policies.length}
                  isDisabled={records.busy || vm.writing || vm.creating} onChange={records.goTo}
                  failure={records.pageFailed
                    ? { title: t("policies.couldNotLoadThisPageOfPolicies"), onRetry: records.retryPage, isRetrying: records.busy }
                    : undefined} />
              )}
            />
          )}
          {records.status === "error" ? (
            <PageFailure kind="load" headingLevel={2} title={t("policies.couldNotLoadPolicies")}
              description={policiesLoadFailed ? loadFailureDescription : undefined}
              action={<Button type="button" label={t("policies.retry")} variant="secondary"
                isDisabled={vm.writing || vm.creating} onClick={() => void records.load()} />} />
          ) : records.status === "loading" && (records.page || !(hasAnyFilter || hasLoadedOnce)) && (
            <RegionSkeleton label={t("policies.loadingPolicies")} rows={2} />
          )}
        </>
      )}
    </Page>
  );
}
