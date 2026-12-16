import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { TableSelectionToolbar, useTableSelection, useTableSelectionState } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { useCallback, useEffect, useId, useLayoutEffect, useMemo, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { OwnerBatchDialog, type OwnerBatchRegister } from "../controls/BulkReassignOwnerDialog";
import { skippedNoticeDescription, skippedNoticeTitle, type SkippedOwnerItem, type SkippedOwnerNotice } from "../controls/ownerBatch";
import { ControlScopeError } from "../controls/transport";
import { sessionScopeKey } from "../data/queryClient";
import { ScopePageActions } from "../program-scope/ScopeRecords";
import { peopleSearch } from "../people-register/route";
import { hrefForViewSearch, viewForPath, workspaceHref } from "../routes/paths";
import { REGISTER_PAGE_SIZE, TITLE_MAX } from "../shared/limits";
import { withRequestTimeout } from "../shared/timeouts";
import StarterControlsDrawer from "../starter-controls/StarterControlsDrawer";
import { starterKeys } from "../starter-controls/queries";
import { readLibrary } from "../starter-controls/transport";
import { useIsAutoHeightViewport, useIsNarrow } from "../ui/breakpoints";
import { useActionToast } from "../ui/feedback";
import { useDebouncedSearch } from "../ui/forms/useDebouncedSearch";
import { Page, PageFailure, PageHeaderMenu, RecordPages, SelectionToolbarFrame, SelectionToolbarSlot, ViewTabs } from "../ui/layout";
import { useRecentlySavedRow } from "../ui/motion/useRecentlySavedRow";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { personName } from "../ui/personName";
import { WorkspacePending } from "../WorkspaceFeedback";
import { lacksViewCapability, reachesSection } from "../workspace-session/capabilities";
import { isRoleRestricted } from "../workspace-session/selectors";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import LinkControlsDrawer, { type LinkStart } from "./LinkControlsDrawer";
import PolicyBatchDecisionDialog, {
  batchSummary,
  inBatchScope,
  readOwnRevisions,
  type OwnRevisions,
  type PolicyBatchKind,
  type PolicyBatchOutcome,
} from "./PolicyBatchDecisionDialog";
import PolicyImportDialog, { importSummary, type PolicyImportOutcome } from "./PolicyImportDialog";
import SkippedItemsDialog, { type SkippedItems } from "./SkippedItemsDialog";
import { listRequiredPolicies } from "./linksTransport";
import PolicyDraftForm from "./PolicyDraftForm";
import {
  clearOpenedPolicy,
  peekOpenedPolicy,
  rememberOpenedPolicy,
  setPolicyRecordHandoff,
} from "./policyHandoff";
import PolicyPeek from "./PolicyPeek";
import PolicyRegister, { PolicyFilterBar, type PolicyOwnerOption } from "./PolicyRegister";
import { NO_POLICY_FACETS, parsePoliciesRoute, policyListSearch, policyRecordSearch, type PolicyFacets, type PolicyListTab } from "./policyRoute";
import { policyLinkKeys, useLinkQuery } from "./queries";
import { shippedPlaceholders } from "./templatePlaceholders";
import RequiredPolicies, { requiredCounts, type CreatedFromRow, type RequiredPoliciesState } from "./RequiredPolicies";
import TemplateDrawer from "./TemplateDrawer";
import { entryOfControl, templateForEntry } from "./templatePlan";
import { listPolicyTemplates } from "./templatesTransport";
import {
  downloadPoliciesInForce,
  reassignPolicyOwners,
  triggerBlobDownload,
  type BulkPolicyOwnerOutcome,
  type Policy,
} from "./transport";
import { usePolicyLibrary } from "./usePolicyLibrary";

type BulkTarget = { id: string; title: string };

const EMPTY_POLICIES: Policy[] = [];
const POLICY_NOUN = { one: "policy", many: "policies" };
const policyOwnerBatch: OwnerBatchRegister<BulkPolicyOwnerOutcome> = {
  noun: POLICY_NOUN,
  requestPrefix: "policy-owner",
  describe: (count) => count === 1
    ? "Choose a new owner for 1 selected policy. If this member already owns it or it is retired, it will be left unchanged."
    : `Choose a new owner for ${count} selected policies. Policies already owned by this member or retired are left unchanged.`,
  reassign: reassignPolicyOwners,
};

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
  const route = useMemo(() => parsePoliciesRoute(search), [search]);
  const routeQuery = route.kind === "list" ? route.q : "";
  const routeTab: PolicyListTab = route.kind === "list" ? route.tab : "all";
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
      onNavigateSearch(policyListSearch(committed, routeTab, 1, facets), { replace: true, settled: true });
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
    onNavigateSearch(policyListSearch(q, routeTab, 1, { ...facets, ...next }), { replace: true, settled: true });
  }
  const routePage = route.kind === "list" ? route.page : 1;
  const toPage = useCallback((page: number) => {
    onNavigateSearch(policyListSearch(activeQuery, routeTab, page, facets), { replace: true, settled: true });
  }, [activeQuery, facets, onNavigateSearch, routeTab]);
  const paging = useMemo(() => ({ page: routePage, onPageChange: toPage }), [routePage, toPage]);
  const vm = usePolicyLibrary(access, onAccessChange, {
    q: activeQuery,
    state: stateFilter,
    owner: ownerFilter,
    review: reviewFilter,
  }, paging);
  const { records } = vm;
  const canManagePolicies = reachesSection(access, "managePolicies");
  const canOpenPeople = !isRoleRestricted(access, "people") && !lacksViewCapability(access, "people");
  /** The Required view is the policy manager's; anyone else sees every policy. */
  const tab: PolicyListTab = canManagePolicies ? routeTab : "all";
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
  const [selectedKeys, setSelectedKeys] = useState<Set<string>>(() => new Set());
  const [bulkTargets, setBulkTargets] = useState<BulkTarget[] | null>(null);
  const bulkTargetIds = useMemo(() => bulkTargets?.map((target) => target.id) ?? null, [bulkTargets]);
  const [skippedNotice, setSkippedNotice] = useState<SkippedOwnerNotice | null>(null);
  /** Set while a batch approval or putting in force is open, with the policies selected when it opened. */
  const [batch, setBatch] = useState<{ kind: PolicyBatchKind; targets: Policy[]; own: OwnRevisions } | null>(null);
  const [readingOwn, setReadingOwn] = useState(false);
  const [importing, setImporting] = useState(false);
  /** What a batch skipped, while its toast's "Show skipped" list is open. */
  const [skippedShown, setSkippedShown] = useState<SkippedItems | null>(null);
  const [downloading, setDownloading] = useState(false);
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

  const ownerOptions: PolicyOwnerOption[] = useMemo(() => {
    const map = new Map<string, string>(knownOwners.scope === scopeKey ? knownOwners.entries : undefined);
    for (const owner of vm.owners) {
      map.set(owner.id, personName(owner));
    }
    for (const policy of policies) {
      map.set(policy.ownerMemberId, policy.owner ? personName(policy.owner) : policy.ownerMemberId);
    }
    const options = [...map.entries()]
      .map(([value, label]) => ({ value, label }))
      .sort((left, right) => left.label.localeCompare(right.label));
    // An owner the URL names that no policy or member list shows (a member who owns no policy, or a link from another
    // workspace) keeps a label of its own, never the member ID.
    for (const owner of ownerFilter) {
      if (!map.has(owner)) options.push({ value: owner, label: "Selected owner" });
    }
    return options;
  }, [knownOwners, ownerFilter, policies, scopeKey, vm.owners]);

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
    setSelectedKeys(new Set());
    setBulkTargets(null);
    setSkippedNotice(null);
    setBatch(null);
    setSkippedShown(null);
  }

  useEffect(() => {
    if (!records.page) return;
    setSelectedKeys((previous) => {
      if (previous.size === 0) return previous;
      const visible = new Set(policies.map((policy) => policy.id));
      let changed = false;
      const next = new Set<string>();
      for (const key of previous) {
        if (visible.has(key)) next.add(key);
        else changed = true;
      }
      return changed ? next : previous;
    });
  }, [records.page, policies]);

  useLayoutEffect(() => {
    if (!pendingTableFocus.current || bulkTargets !== null || batch !== null) return;
    const table = policiesTableRef.current;
    if (table) {
      pendingTableFocus.current = false;
      table.focus({ preventScroll: true });
    }
  }, [batch, bulkTargets]);

  const { selectionConfig, selectionState } = useTableSelectionState({
    data: policies,
    idKey: "id",
    selectedKeys,
    setSelectedKeys,
  });
  const selection = useTableSelection({
    ...selectionConfig,
    getRowLabel: (policy) => policy.title,
    hasRowHighlight: false,
  });
  const tablePlugins = useMemo(
    () => (canSelect && !narrow ? { selection } : undefined),
    [canSelect, narrow, selection],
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
    focusedReturn.current = true;
    clearOpenedPolicy(sessionKey, returnFocusId);
    const row = rows.current.get(returnFocusId);
    (row ?? newButton.current)?.focus();
  }, [tab, records.page, requiredState.status, returnFocusId, sessionKey, vm.creating]);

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
    const chosen = policies
      .filter((policy) => selectedKeys.has(policy.id))
      .map(({ id, title }) => ({ id, title }));
    if (chosen.length === 0) return;
    setBulkTargets(chosen);
  }

  function handleBulkReassignSuccess(outcome: BulkPolicyOwnerOutcome) {
    const titleById = new Map<string, string>();
    for (const policy of policies) titleById.set(policy.id, policy.title);
    for (const target of bulkTargets ?? []) titleById.set(target.id, target.title);
    const skipped: SkippedOwnerItem[] = outcome.skipped.map((item) => ({
      id: item.id,
      title: titleById.get(item.id) ?? "A policy",
      reason: item.reason,
    }));
    pendingTableFocus.current = true;
    setSelectedKeys(new Set());
    setBulkTargets(null);
    setSkippedNotice(
      skipped.length > 0
        ? { updatedCount: outcome.updated.length, skipped }
        : null,
    );
    if (outcome.updated.length === 1) {
      markSaved(outcome.updated[0]!.id);
    }
    if (outcome.updated.length > 0) {
      toast.done(
        outcome.updated.length === 1
          ? "1 policy reassigned."
          : `${outcome.updated.length} policies reassigned.`,
      );
    }
    vm.refreshAfterBulk();
  }

  async function openBatch(kind: PolicyBatchKind) {
    const targets = policies.filter((policy) => selectedKeys.has(policy.id));
    if (targets.length === 0 || readingOwn) return;
    toast.clearFailures();
    if (kind === "publish") {
      setBatch({ kind, targets, own: new Map() });
      return;
    }
    setReadingOwn(true);
    try {
      setBatch({ kind, targets, own: await readOwnRevisions(access, targets, withRequestTimeout()) });
    } catch (failure: unknown) {
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) onAccessChange(failure);
      else if (failure instanceof ControlScopeError) onAccessChange();
      else toast.failed("Could not read the selected policies. Try again.", { retry: () => void openBatch(kind) });
    } finally {
      setReadingOwn(false);
    }
  }

  function handleBatchDone(outcome: PolicyBatchOutcome) {
    pendingTableFocus.current = true;
    setSelectedKeys(new Set());
    setBatch(null);
    setSkippedNotice(null);
    if (outcome.updated.length === 1) markSaved(outcome.updated[0]!);
    showSummary(batchSummary(outcome));
    vm.refreshAfterBulk();
  }

  function handleImported(outcome: PolicyImportOutcome) {
    setImporting(false);
    setSkippedNotice(null);
    if (outcome.drafts.length === 1) markSaved(outcome.drafts[0]!.policyId);
    showSummary(importSummary(outcome));
    vm.refreshAfterBulk();
  }

  /** One toast for a batch; when it skipped any, its "Show skipped" lists them with why. */
  function showSummary({ message, skipped }: { message: string; skipped: SkippedItems }) {
    toast.done(message, skipped.items.length > 0
      ? { details: { label: "Show skipped", open: () => setSkippedShown(skipped) } }
      : undefined);
  }

  async function downloadInForce() {
    if (downloading) return;
    setDownloading(true);
    try {
      const file = await downloadPoliciesInForce(withRequestTimeout());
      if (file) triggerBlobDownload(file.blob, file.filename);
      else toast.failed("No policy is in force yet, so there is nothing to download.");
    } catch (failure: unknown) {
      if (failure instanceof ApiError && (failure.status === 401 || failure.status === 403)) onAccessChange(failure);
      else toast.failed("Could not download the policies in force. Try again.");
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

  const peekIndex = peekId ? policies.findIndex((policy) => policy.id === peekId) : -1;
  const peekPolicy = !narrow && peekIndex >= 0 ? policies[peekIndex]! : null;
  const previousPeekId = peekIndex > 0 ? policies[peekIndex - 1]!.id : null;
  const nextPeekId = peekIndex >= 0 && peekIndex + 1 < policies.length ? policies[peekIndex + 1]!.id : null;

  if (records.status === "unavailable") {
    return (
      <Page type="register">
        <EmptyState
          title="Policies unavailable"
          headingLevel={2}
          description="Policies are not available for your current workspace access. Ask a workspace administrator if you need access."
        />
      </Page>
    );
  }
  const initialWaiting = !hasLoadedOnce && !hasAnyFilter && !records.page && (
    records.status === "loading" || (tab === "required" && requiredState.status === "loading")
  );
  if (initialWaiting) return <WorkspacePending view="policies" />;

  const policiesLoadFailed = !records.page && records.status === "error";
  const bothSectionsFailed = policiesLoadFailed && !hasAnyFilter && (!canManagePolicies || requiredState.status === "error");

  const actionsUnavailableText = canUseTemplates && canManagePolicies
    ? "Start from template and New policy are unavailable until the register loads."
    : canManagePolicies
      ? "New policy is unavailable until the register loads."
      : canUseTemplates
        ? "Start from template is unavailable until the register loads."
        : undefined;
  const loadFailureDescription = actionsUnavailableText ? (
    <Text as="span" id={actionsUnavailableId}>{actionsUnavailableText}</Text>
  ) : undefined;

  const headerActions = (
    <>
      {canUseTemplates && (
        <Button
          label="Start from template"
          variant="secondary"
          isDisabled={!vm.canChoose}
          aria-describedby={policiesLoadFailed ? actionsUnavailableId : undefined}
          onClick={(event) => openTemplates(event.currentTarget)}
        />
      )}
      {canManagePolicies && (
        <Button
          label="New policy"
          variant="primary"
          ref={newButton}
          isDisabled={!vm.canChoose}
          aria-describedby={policiesLoadFailed ? actionsUnavailableId : undefined}
          onClick={() => { setPeekId(null); vm.create(); }}
        />
      )}
      <PageHeaderMenu
        label="More policy actions"
        items={[
          ...(canManagePolicies ? [{
            label: "Import policies",
            isDisabled: !vm.canChoose,
            onClick: () => {
              toast.clearFailures();
              setPeekId(null);
              setImporting(true);
            },
          }] : []),
          {
            label: "Download policies in force (PDF)",
            isDisabled: downloading,
            onClick: () => void downloadInForce(),
          },
        ]}
      />
    </>
  );

  // The bulk bar offers a decision only when the selection holds a policy it applies to.
  const selectedPolicies = policies.filter((policy) => selectedKeys.has(policy.id));
  const offersApprove = canApprove && selectedPolicies.some((policy) => inBatchScope("approve", policy));
  const offersPutInForce = canPutInForce && selectedPolicies.some((policy) => inBatchScope("publish", policy));
  const selectionToolbar = canSelect && selectionState.hasSelection ? (
    <SelectionToolbarFrame aria-label="Bulk policy actions">
      <TableSelectionToolbar
        selection={selectionState}
        label="Selected policies"
        clearLabel="Unselect all"
        renderSelectionLabel={(count) => `${count} selected`}
        startContent={(
          <>
            {offersApprove && <Button label="Approve" variant="secondary" isLoading={readingOwn} onClick={() => void openBatch("approve")} />}
            {offersPutInForce && <Button label="Put in force" variant="secondary" onClick={() => void openBatch("publish")} />}
            {canBulkReassign && <Button label="Reassign owner" variant="secondary" onClick={openBulkReassign} />}
          </>
        )}
      />
    </SelectionToolbarFrame>
  ) : undefined;

  const showFilters = records.page !== undefined
    && (policies.length > 0 || hasAnyFilter || searchBox.draft.trim().length > 0);
  const countText = !records.page
    ? undefined
    : `${policies.length} ${policies.length === 1 ? "policy" : "policies"}`;
  const counts = requiredCounts(requiredState);
  const viewEnd = tab === "all" ? (showFilters ? (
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
  ) : undefined) : counts && counts.listed > 0 ? (
    <Text type="supporting" color="secondary" hasTabularNumbers>
      {counts.missing > 0 ? `${counts.missing} missing of ${counts.listed}` : `${counts.listed} required`}
    </Text>
  ) : undefined;
  const viewTabs = [
    ...(canManagePolicies ? (["all", "required"] as const).map((id) => ({
      id,
      label: id === "all" ? "All" : "Required",
      href: hrefForViewSearch(policyListSearch(activeQuery, id, 1, facets)),
    })) : []),
    // The people policies apply to, with their trainings: People shares the Policies rail item.
    ...(canManagePolicies && canOpenPeople ? [{ id: "people", label: "People", href: workspaceHref("people") }] : []),
  ];
  const viewsRow = viewTabs.length > 0 || viewEnd ? (
    <ViewTabs
      label="Policy views"
      tabs={viewTabs}
      currentId={tab}
      onSelect={(id) => {
        setPeekId(null);
        onNavigateSearch(id === "people"
          ? peopleSearch({})
          : policyListSearch(activeQuery, id === "required" ? "required" : "all", 1, facets), { replace: false, settled: true });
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
      title={skippedNoticeTitle(skippedNotice, POLICY_NOUN)}
      description={skippedNoticeDescription(skippedNotice.skipped, POLICY_NOUN)}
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
          hasNavigation={policies.length > 1}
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
      {peekOverlay}
      <OverlayPresence value={canApprove || canPutInForce ? batch : null}>
        {(activeBatch) => (
          <PolicyBatchDecisionDialog
            kind={activeBatch.kind}
            access={access}
            targets={activeBatch.targets}
            own={activeBatch.own}
            onClose={() => setBatch(null)}
            onDone={handleBatchDone}
            onAccessChange={onAccessChange}
            returnFocusFallbackRef={policiesTableRef}
          />
        )}
      </OverlayPresence>
      <OverlayPresence value={skippedShown}>
        {(shown) => (
          <SkippedItemsDialog skipped={shown} onClose={() => setSkippedShown(null)} returnFocusFallbackRef={policiesTableRef} />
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
                  toast.done(`${links[0]?.policy.title ?? "Policy"} linked to ${links.length === 1 ? links[0]?.controlTitle : `${links.length} controls`}.`);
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
                    receipt: { revision: draft.revision, message: `${draft.template.title} draft saved.` },
                    templateDraft: draft,
                  });
                  rememberOpenedPolicy(sessionKey, draft.revision.policyId, activeQuery);
                  onNavigateSearch(policyRecordSearch(draft.revision.policyId), { replace: false, settled: true });
                }} />
            )}
          </OverlayPresence>
          <OverlayPresence value={canManagePolicies && vm.creating}>
            <PolicyDraftForm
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
                    receipt: { revision, message: `Draft revision ${revision.revision} saved.` },
                  });
                  rememberOpenedPolicy(sessionKey, revision.policyId, activeQuery);
                  onNavigateSearch(policyRecordSearch(revision.policyId), { replace: false, settled: true });
                });
              }}
            />
          </OverlayPresence>
        </>
      )}
    </>
  );

  if (bothSectionsFailed) {
    return (
      <Page
        type="register"
        description="Policy versions with their approvals, effective dates and review dates."
        actions={headerActions}
        overlays={overlays}
      >
        <PageFailure
          kind="load"
          headingLevel={2}
          title="Could not load policies."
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
      description="Policy versions with their approvals, effective dates and review dates."
      actions={headerActions}
      toolbar={toolbar}
      overlays={overlays}
    >
      {tab === "required" ? (
        <RequiredPolicies state={requiredState} actionLabel={hasPolicies ? "Link policy" : "New policy"}
          canAct={vm.canChoose && records.page !== undefined && vm.hasPolicies !== undefined}
          onAct={(row) => (hasPolicies ? setLinkStart({ controls: [{ id: row.controlId, title: row.controlTitle }] }) : vm.create())}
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
              notice={skippedBanner}
              pagination={(
                <RecordPages label="Policy pages" page={records.pageNumber} hasMore={records.hasNext}
                  pageSize={REGISTER_PAGE_SIZE} itemCount={policies.length}
                  isDisabled={records.busy || vm.writing || vm.creating} onChange={records.goTo}
                  failure={records.pageFailed
                    ? { title: "Could not load this page of policies.", onRetry: records.retryPage, isRetrying: records.busy }
                    : undefined} />
              )}
            />
          )}
          {!(records.status === "loading" && !records.page && (hasAnyFilter || hasLoadedOnce)) && (
            <ScopePageActions
              label="policies"
              status={records.status}
              hasOlder={false}
              disabled={vm.writing || vm.creating}
              headingLevel={2}
              description={policiesLoadFailed ? loadFailureDescription : undefined}
              load={() => void records.load()}
            />
          )}
        </>
      )}
    </Page>
  );
}
