import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { TableSelectionToolbar, useTableSelection, useTableSelectionState } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { useCallback, useEffect, useId, useLayoutEffect, useMemo, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../data/queryClient";
import { ScopePageActions } from "../program-scope/ScopeRecords";
import { viewForPath } from "../routes/paths";
import { SEARCH_DEBOUNCE_MS } from "../shared/limits";
import StarterControlsDrawer from "../starter-controls/StarterControlsDrawer";
import { starterKeys } from "../starter-controls/queries";
import { readLibrary } from "../starter-controls/transport";
import { useIsAutoHeightViewport } from "../ui/breakpoints";
import { useActionToast } from "../ui/feedback";
import { Page, PageFailure, Region, SelectionToolbarFrame } from "../ui/layout";
import { useRecentlySavedRow } from "../ui/motion/useRecentlySavedRow";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { WorkspacePending } from "../WorkspaceFeedback";
import { reachesSection } from "../workspace-session/capabilities";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import BulkReassignPolicyOwnerDialog from "./BulkReassignPolicyOwnerDialog";
import LinkControlsDrawer, { type LinkStart } from "./LinkControlsDrawer";
import { listRequiredPolicies } from "./linksTransport";
import PolicyDraftForm from "./PolicyDraftForm";
import {
  clearOpenedPolicy,
  peekOpenedPolicy,
  rememberOpenedPolicy,
  setPolicyRecordHandoff,
} from "./policyHandoff";
import PolicyRegister from "./PolicyRegister";
import { capPolicySearchQuery, parsePoliciesRoute, policyListSearch, policyRecordSearch } from "./policyRoute";
import { policyLinkKeys, useLinkQuery } from "./queries";
import RequiredPolicies, { type CreatedFromRow, type RequiredPoliciesState } from "./RequiredPolicies";
import TemplateDrawer from "./TemplateDrawer";
import { entryOfControl, templateForEntry } from "./templatePlan";
import { listPolicyTemplates } from "./templatesTransport";
import type { BulkPolicyOwnerOutcome, Policy, SkippedPolicyOwner } from "./transport";
import { usePolicyLibrary } from "./usePolicyLibrary";

type BulkTarget = { id: string; title: string };
type SkippedItem = { id: string; title: string; reason: SkippedPolicyOwner["reason"] };
type SkippedNotice = { updatedCount: number; skipped: SkippedItem[] };

/** Matches existing 5-item inline preview cap (`ControlRegister.tsx:85`). */
const NAMED_SKIPPED_LIMIT = 5;
const EMPTY_POLICIES: Policy[] = [];

function formatSkippedNames(items: readonly SkippedItem[]): string {
  const shown = items.slice(0, NAMED_SKIPPED_LIMIT).map((item) => item.title);
  const remaining = items.length - shown.length;
  return remaining > 0 ? `${shown.join(", ")}, and ${remaining} more` : shown.join(", ");
}

function skippedNoticeTitle({ updatedCount, skipped }: SkippedNotice): string {
  const count = skipped.length;
  const allUnchanged = skipped.every((item) => item.reason === "unchanged");
  const allRetired = skipped.every((item) => item.reason === "retired");
  if (updatedCount === 0) {
    if (allUnchanged) {
      return count === 1
        ? "1 policy already has that owner"
        : `All ${count} selected policies already have that owner`;
    }
    if (allRetired) {
      return count === 1
        ? "1 retired policy was left unchanged"
        : `All ${count} selected policies are retired`;
    }
    return `All ${count} selected policies were left unchanged`;
  }
  return `${count} ${count === 1 ? "policy" : "policies"} left unchanged`;
}

function skippedNoticeDescription(skipped: readonly SkippedItem[]): string {
  const unchanged = skipped.filter((item) => item.reason === "unchanged");
  const retired = skipped.filter((item) => item.reason === "retired");
  const parts: string[] = [];
  if (unchanged.length > 0) parts.push(`Already had that owner: ${formatSkippedNames(unchanged)}.`);
  if (retired.length > 0) parts.push(`Retired policies cannot change owner: ${formatSkippedNames(retired)}.`);
  return parts.join(" ");
}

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
  const [searchInput, setSearchInput] = useState(routeQuery);
  const [activeQuery, setActiveQuery] = useState(() => routeQuery.trim());
  const prevRouteQuery = useRef(routeQuery);
  const debounceTimer = useRef<number | null>(null);

  useEffect(() => {
    if (prevRouteQuery.current === routeQuery) return;
    prevRouteQuery.current = routeQuery;
    if (debounceTimer.current !== null) {
      window.clearTimeout(debounceTimer.current);
      debounceTimer.current = null;
    }
    setSearchInput(routeQuery);
    setActiveQuery(routeQuery.trim());
  }, [routeQuery]);

  useEffect(() => () => {
    if (debounceTimer.current !== null) {
      window.clearTimeout(debounceTimer.current);
      debounceTimer.current = null;
    }
  }, []);

  const vm = usePolicyLibrary(access, onAccessChange, activeQuery);
  const { records } = vm;
  const canManagePolicies = reachesSection(access, "managePolicies");
  const canBulkReassign = reachesSection(access, "reassignPolicyOwners");
  const isAutoHeight = useIsAutoHeightViewport();
  const required = useLinkQuery(
    policyLinkKeys.required(access),
    (signal) => listRequiredPolicies(access, signal),
    undefined,
    canManagePolicies,
  );
  const canUseTemplates = reachesSection(access, "policyTemplates");
  const templates = useLinkQuery(policyLinkKeys.templates(access), (signal) => listPolicyTemplates(access, signal), undefined, canUseTemplates);
  const library = useLinkQuery(starterKeys.library(access), (signal) => readLibrary(access, signal), undefined, canUseTemplates);
  const toast = useActionToast();
  const { recentlySavedRowId, markSaved, clearSaved } = useRecentlySavedRow(`${sessionKey}:${activeQuery}`);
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
  const [skippedNotice, setSkippedNotice] = useState<SkippedNotice | null>(null);
  const actionsUnavailableId = useId();
  const newButton = useRef<HTMLButtonElement>(null);
  const policiesTableRef = useRef<HTMLTableElement>(null);
  const rows = useRef(new Map<string, HTMLButtonElement | null>());
  const focusedReturn = useRef(false);
  const wasCreating = useRef(false);
  const pendingTableFocus = useRef(false);
  const scopeKey = sessionScopeKey(access).join("\0");
  const loadedScopeRef = useRef<string | null>(null);
  if (records.page !== undefined) loadedScopeRef.current = scopeKey;
  const hasLoadedOnce = loadedScopeRef.current === scopeKey;
  const cursor = records.page?.nextBefore ?? null;
  const policies = records.page?.items ?? EMPTY_POLICIES;

  const hasPolicies = policies.length > 0;
  const requiredState: RequiredPoliciesState = required.data ? { status: "ready", ...required.data }
    : required.status === "error" || required.status === "unavailable" ? { status: "error" } : { status: "loading" };

  const selectionScopeKey = JSON.stringify([
    access.workspaceId,
    access.memberId,
    access.role,
    canBulkReassign,
    activeQuery,
  ]);
  const [shownSelectionScope, setShownSelectionScope] = useState(selectionScopeKey);
  if (shownSelectionScope !== selectionScopeKey) {
    setShownSelectionScope(selectionScopeKey);
    setSelectedKeys(new Set());
    setBulkTargets(null);
    setSkippedNotice(null);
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
    if (!pendingTableFocus.current || bulkTargets !== null) return;
    const table = policiesTableRef.current;
    if (table) {
      pendingTableFocus.current = false;
      table.focus({ preventScroll: true });
    }
  }, [bulkTargets]);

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
    () => (canBulkReassign ? { selection } : undefined),
    [canBulkReassign, selection],
  );

  const rowRef = useCallback((id: string) => (button: HTMLButtonElement | null) => {
    rows.current.set(id, button);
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
    if (!records.page || (canManagePolicies && requiredState.status === "loading")) return;
    focusedReturn.current = true;
    clearOpenedPolicy(sessionKey, returnFocusId);
    const row = rows.current.get(returnFocusId);
    (row ?? newButton.current)?.focus();
  }, [canManagePolicies, records.page, requiredState.status, returnFocusId, sessionKey, vm.creating]);

  useLayoutEffect(() => {
    if (!vm.creating && wasCreating.current) {
      newButton.current?.focus();
    }
    wasCreating.current = vm.creating;
  }, [vm.creating]);

  const handleQueryChange = (next: string) => {
    const capped = capPolicySearchQuery(next);
    setSearchInput(capped);
    if (debounceTimer.current !== null) window.clearTimeout(debounceTimer.current);
    debounceTimer.current = window.setTimeout(() => {
      debounceTimer.current = null;
      const trimmed = capped.trim();
      setActiveQuery(trimmed);
      onNavigateSearch(policyListSearch(trimmed), { replace: true, settled: true });
    }, SEARCH_DEBOUNCE_MS);
  };

  const handleClearQuery = () => {
    if (debounceTimer.current !== null) {
      window.clearTimeout(debounceTimer.current);
      debounceTimer.current = null;
    }
    setSearchInput("");
    setActiveQuery("");
    onNavigateSearch(policyListSearch(""), { replace: true, settled: true });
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
    const skipped: SkippedItem[] = outcome.skipped.map((item) => ({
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

  const templateOf = (target: { controlId: string } | { starterEntryId: string }) => {
    if (!templates.data || !library.data) return undefined;
    const entryId = "starterEntryId" in target ? target.starterEntryId : entryOfControl(library.data, target.controlId);
    return templateForEntry(templates.data, entryId)?.id;
  };
  const openTemplates = (opener: HTMLButtonElement, id?: string) => {
    // WebKit does not focus a clicked button, and the drawer returns focus to what had it.
    opener.focus();
    toast.clearFailures();
    setTemplateStart({ id });
  };
  const selectPolicy = (policy: Policy) => {
    if (!vm.canChoose) return;
    const publication = policy.latestPublishedRevision !== null && policy.lastPublishedAt !== null
      ? { revision: policy.latestPublishedRevision, publishedAt: policy.lastPublishedAt }
      : undefined;
    setPolicyRecordHandoff(sessionKey, policy.id, {
      title: policy.title,
      minimum: policy.currentRevision,
      publication,
    });
    rememberOpenedPolicy(sessionKey, policy.id);
    onNavigateSearch(policyRecordSearch(policy.id), { replace: false, settled: true });
  };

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
  const initialWaiting = !hasLoadedOnce && activeQuery === "" && !records.page && (
    records.status === "loading" || (canManagePolicies && requiredState.status === "loading")
  );
  if (initialWaiting) return <WorkspacePending view="policies" />;

  const policiesLoadFailed = !records.page && records.status === "error";
  const bothSectionsFailed = policiesLoadFailed && activeQuery === "" && (!canManagePolicies || requiredState.status === "error");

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

  const headerActions = canManagePolicies || canUseTemplates ? (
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
          onClick={vm.create}
        />
      )}
    </>
  ) : undefined;

  const selectionToolbar = canBulkReassign && selectionState.hasSelection ? (
    <SelectionToolbarFrame aria-label="Bulk policy actions">
      <TableSelectionToolbar
        selection={selectionState}
        label="Selected policies"
        clearLabel="Unselect all"
        renderSelectionLabel={(count) => `${count} selected`}
        startContent={(
          <Button
            label="Reassign owner"
            variant="secondary"
            onClick={openBulkReassign}
          />
        )}
      />
    </SelectionToolbarFrame>
  ) : undefined;

  const skippedBanner = skippedNotice ? (
    <Banner
      status="info"
      role="status"
      title={skippedNoticeTitle(skippedNotice)}
      description={skippedNoticeDescription(skippedNotice.skipped)}
      isDismissable
      onDismiss={() => setSkippedNotice(null)}
    />
  ) : undefined;

  const overlays = canManagePolicies || canUseTemplates ? (
    <>
      <OverlayPresence value={canBulkReassign ? bulkTargetIds : null}>
        {(activeTargetIds) => (
          <BulkReassignPolicyOwnerDialog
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
              rememberOpenedPolicy(sessionKey, draft.revision.policyId);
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
          onSave={(draft) => {
            vm.createDraft(draft, (revision) => {
              setPolicyRecordHandoff(sessionKey, revision.policyId, {
                title: revision.title,
                minimum: revision.revision,
                receipt: { revision, message: `Draft revision ${revision.revision} saved.` },
              });
              rememberOpenedPolicy(sessionKey, revision.policyId);
              onNavigateSearch(policyRecordSearch(revision.policyId), { replace: false, settled: true });
            });
          }}
        />
      </OverlayPresence>
    </>
  ) : undefined;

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
      overlays={overlays}
    >
      {canManagePolicies && (
        <RequiredPolicies state={requiredState} actionLabel={hasPolicies ? "Link policy" : "New policy"} hasPolicies={hasPolicies}
          canAct={vm.canChoose && records.page !== undefined}
          disabledDescribedBy={policiesLoadFailed ? actionsUnavailableId : undefined}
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
      )}
      {/* All policies waits below the required policies' skeleton, so their rows arriving never push it down the page. */}
      {(!canManagePolicies || requiredState.status !== "loading") && (
        <Region title="All policies" headingId="all-policies-heading">
          {(records.page || activeQuery !== "" || hasLoadedOnce) && (
            <PolicyRegister
              policies={policies}
              hasPage={records.page !== undefined}
              searching={records.status === "loading" && !records.page}
              hasOlder={cursor !== null}
              query={searchInput}
              activeQuery={activeQuery}
              onQueryChange={handleQueryChange}
              onClearQuery={handleClearQuery}
              canOpen={vm.canChoose}
              canManage={canManagePolicies}
              onOpen={selectPolicy}
              rowRef={rowRef}
              recentlySavedRowId={recentlySavedRowId}
              onRecentlySavedEnd={clearSaved}
              tablePlugins={tablePlugins}
              tableRef={policiesTableRef}
              selectionToolbar={selectionToolbar}
              isAutoHeight={isAutoHeight}
              notice={skippedBanner}
            />
          )}
          {!(records.status === "loading" && !records.page && (activeQuery !== "" || hasLoadedOnce)) && (
            <ScopePageActions
              label="policies"
              status={records.status}
              hasOlder={cursor !== null}
              disabled={vm.writing || vm.creating}
              description={policiesLoadFailed ? loadFailureDescription : undefined}
              load={() => void records.load(cursor)}
            />
          )}
        </Region>
      )}
    </Page>
  );
}
