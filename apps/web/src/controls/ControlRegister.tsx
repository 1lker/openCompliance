import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Collapsible } from "@astryxdesign/core/Collapsible";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Pagination } from "@astryxdesign/core/Pagination";
import { Selector } from "@astryxdesign/core/Selector";
import {
  pixel,
  proportional,
  TableSelectionToolbar,
  useTableSelection,
  useTableSelectionState,
  type TableColumn,
} from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { setupChecklistKeys } from "../home/setupChecklist";
import { myWorkKeys } from "../my-work/queries";
import { REGISTER_PAGE_SIZE } from "../shared/limits";
import { useIsAutoHeightViewport, useIsNarrow } from "../ui/breakpoints";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import {
  Actions,
  ContentStack,
  FilterBar,
  InlineFacts,
  InlineRow,
  ItemLines,
  Page,
  PageFailure,
  PageHeaderActions,
  PageHeaderMenu,
  RegisterTable,
  RowHoverActions,
  SelectionToolbarFrame,
  SelectionToolbarSlot,
} from "../ui/layout";
import { useRecentlySavedRow } from "../ui/motion/useRecentlySavedRow";
import { focusAfterClosingModals, OverlayPresence } from "../ui/overlay/OverlayPresence";
import { personName, personStatus } from "../ui/Person";
import { isPlainLinkClick } from "../ui/plainLinkClick";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { WorkspacePending } from "../WorkspaceFeedback";
import type { StarterOpenTarget } from "../starter-controls/starterRoute";
import { ADOPT_STARTER_CONTROLS_REQUIRES, changesControl, meets, reachesSection } from "../workspace-session/capabilities";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import BulkReassignOwnerDialog from "./BulkReassignOwnerDialog";
import BulkRequestEvidenceDrawer from "./BulkRequestEvidenceDrawer";
import ControlDefinitionForm from "./ControlDefinitionForm";
import { applicabilityLabel, ControlEvidenceState, NextReview } from "./ControlFields";
import ControlPeek from "./ControlPeek";
import { RequestEvidenceDrawer } from "./EvidenceRequestForm";
import type { EvidenceRequest } from "./evidenceRequestTransport";
import { evidenceTypeFilterOptions, registerEvidenceTypeLabel } from "./evidenceType";
import { controlRecordHref, controlRecordSearch } from "./links";
import { skippedNoticeDescription, skippedNoticeTitle, type SkippedOwnerItem, type SkippedOwnerNotice } from "./ownerBatch";
import {
  APPLICABILITY_OPTIONS,
  capSearchQuery,
  controlsCountText,
  controlsRegisterFrom,
  controlsRegisterHref,
  controlsRegisterSearch,
  DEFAULT_CONTROL_SORT,
  FRESHNESS_OPTIONS,
  hasActiveFilters,
  isControlApplicability,
  parseControlsRegisterRoute,
  parseControlSort,
  parseEvidenceTypeValue,
  parseFrameworkFilter,
  SORT_OPTIONS,
  toListFilters,
  type ControlsRegisterRoute,
} from "./registerRoute";
import { isReviewState, REVIEW_FILTER_OPTIONS } from "./reviewFilter";
import { SavedRevisionNotice } from "./SavedRevisionNotice";
import { isFreshnessState, type BulkControlOwnerOutcome, type Control } from "./transport";
import { useControlRegister, usePeekedControl } from "./useControlRegister";

/** The page header's "New control" button; cancelling the form returns focus to it. */
export const NEW_CONTROL_BUTTON_ID = "new-control";

const EMPTY_CONTROLS: Control[] = [];

type BulkTarget = { id: string; title: string };
const CONTROL_NOUN = { one: "control", many: "controls" };

function ownerMeta(control: Control): (string | undefined)[] {
  if (!control.owner) {
    return ["Unknown member", control.ownerActive ? undefined : "No longer an operator"];
  }
  const status = personStatus(control.owner, control.ownerActive);
  return [personName(control.owner), status ?? undefined];
}

function LatestCheckCell({ control }: { control: Control }) {
  if (!control.latestCheck) return null;
  return (
    <ItemLines
      lead={<CheckResultBadge result={control.latestCheck.result} />}
      supporting={(
        <Text type="supporting" color="secondary">
          <DateText value={control.latestCheck.checkedAt} />
        </Text>
      )}
    />
  );
}

function samePeek(left: ControlsRegisterRoute["peek"], right: ControlsRegisterRoute["peek"]): boolean {
  if (left === right) return true;
  if (!left || !right || left.kind !== right.kind) return false;
  return left.kind === "invalid" || (right.kind === "valid" && left.id === right.id);
}

function sameRegisterRoute(left: ControlsRegisterRoute | null, right: ControlsRegisterRoute): boolean {
  return left !== null
    && left.q === right.q
    && left.framework === right.framework
    && left.owner === right.owner
    && left.review === right.review
    && left.applicability === right.applicability
    && left.evidence === right.evidence
    && left.freshness === right.freshness
    && left.sort === right.sort
    && left.page === right.page
    && samePeek(left.peek, right.peek);
}

export default function ControlRegister({
  access,
  search,
  verifyingNavigation,
  createRequested = false,
  onCreateRequestHandled,
  onAddStarter,
  onNavigateSearch,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  search: string;
  verifyingNavigation: boolean;
  /** A "New control" header press the screen has not handled yet; waits for mount and clears once handled. */
  createRequested?: boolean;
  onCreateRequestHandled?: () => void;
  /** Opens the starter controls or control-list import drawer. */
  onAddStarter: (target?: StarterOpenTarget) => void;
  onNavigateSearch: (nextSearch: string, options?: NavigateSearchOptions) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const requested = useMemo(() => parseControlsRegisterRoute(search), [search]);
  const [verifiedRoute, setVerifiedRoute] = useState<ControlsRegisterRoute | null>(
    verifyingNavigation ? null : requested,
  );
  if (!verifyingNavigation && !sameRegisterRoute(verifiedRoute, requested)) {
    setVerifiedRoute(requested);
  }
  const route = verifiedRoute ?? requested;
  const listFilters = useMemo(() => (verifiedRoute ? toListFilters(verifiedRoute) : null), [verifiedRoute]);
  const filtered = hasActiveFilters(route);
  const {
    state,
    findControl,
    filtering,
    receiptRefresh,
    refreshReplayed,
    save,
    revise,
    loadLatest,
    handleHistoryError,
    staleSince,
    relisting,
    refreshAfterBulk,
    retryRelist,
    retry,
  } = useControlRegister(access, onAccessChange, listFilters);

  const narrow = useIsNarrow();
  const isAutoHeight = useIsAutoHeightViewport();
  const queryClient = useQueryClient();
  const canBulkActions = reachesSection(access, "reassignControlOwners");
  const [form, setForm] = useState<"new" | Control>();
  const [requestingEvidence, setRequestingEvidence] = useState<Control>();
  const [selectedKeys, setSelectedKeys] = useState<Set<string>>(() => new Set());
  const [bulkTargets, setBulkTargets] = useState<BulkTarget[] | null>(null);
  const [bulkEvidenceTargets, setBulkEvidenceTargets] = useState<BulkTarget[] | null>(null);
  const bulkTargetIds = useMemo(() => bulkTargets?.map((target) => target.id) ?? null, [bulkTargets]);
  const bulkEvidenceIds = useMemo(() => bulkEvidenceTargets?.map((target) => target.id) ?? null, [bulkEvidenceTargets]);
  const [skippedNotice, setSkippedNotice] = useState<SkippedOwnerNotice | null>(null);
  const savedRowScopeKey = JSON.stringify([
    route.q,
    route.framework ?? null,
    route.owner ?? null,
    route.review ?? null,
    route.applicability ?? null,
    route.evidence ?? null,
    route.freshness ?? null,
    route.sort ?? null,
    route.page,
  ]);
  const { recentlySavedRowId, markSaved, clearSaved } = useRecentlySavedRow(savedRowScopeKey);
  const toast = useActionToast();
  const pendingFocus = useRef<"new" | "table" | undefined>(undefined);
  const controlsTableRef = useRef<HTMLTableElement>(null);

  const selectionScopeKey = JSON.stringify([
    access.workspaceId,
    access.memberId,
    access.role,
    canBulkActions,
    route.q,
    route.framework ?? null,
    route.owner ?? null,
    route.review ?? null,
    route.applicability ?? null,
    route.evidence ?? null,
    route.freshness ?? null,
    route.sort ?? null,
    route.page,
  ]);
  const [shownSelectionScope, setShownSelectionScope] = useState(selectionScopeKey);
  if (shownSelectionScope !== selectionScopeKey) {
    setShownSelectionScope(selectionScopeKey);
    setSelectedKeys(new Set());
    setBulkTargets(null);
    setBulkEvidenceTargets(null);
    setSkippedNotice(null);
  }
  useEffect(() => {
    if (pendingFocus.current === "table") pendingFocus.current = undefined;
  }, [selectionScopeKey]);

  const peekRoute = verifiedRoute?.peek;
  const peekId = peekRoute?.kind === "valid" ? peekRoute.id : undefined;
  const inListPeek = findControl(peekId);
  const peekState = usePeekedControl(access, peekRoute, inListPeek, verifiedRoute !== null && state.kind === "ready", onAccessChange);

  const navigateRoute = useCallback(
    (next: ControlsRegisterRoute, replace: boolean) => {
      onNavigateSearch(controlsRegisterSearch(next), { replace, settled: true });
    },
    [onNavigateSearch],
  );

  function updateFilters(
    patch: Partial<Pick<ControlsRegisterRoute, "q" | "framework" | "owner" | "review" | "applicability" | "evidence" | "freshness" | "sort">>,
  ) {
    navigateRoute({ ...route, ...patch, page: 1 }, true);
  }

  function clearFilters() {
    navigateRoute({ q: "", page: 1 }, true);
  }

  function openPeek(controlId: string, replace = peekRoute !== undefined) {
    navigateRoute({ ...route, peek: { kind: "valid", id: controlId } }, replace);
  }

  function closePeek() {
    onNavigateSearch(controlsRegisterSearch({ ...route, peek: undefined }), { unwindPeek: true, settled: true });
  }

  function loadSavedControl(receipt: Control, isCreate: boolean) {
    void refreshReplayed(receipt, (current) => {
      markSaved(current.id);
      toast.done(isCreate ? "Control saved." : "Control revision saved.");
      openPeek(current.id, peekRoute !== undefined);
    });
  }

  useEffect(() => {
    if (!createRequested || verifyingNavigation) return;
    onCreateRequestHandled?.();
    setRequestingEvidence(undefined);
    setBulkTargets(null);
    setBulkEvidenceTargets(null);
    setForm("new");
  }, [createRequested, onCreateRequestHandled, verifyingNavigation]);

  useEffect(() => {
    if (state.kind === "unavailable") setForm(undefined);
  }, [state.kind]);

  useLayoutEffect(() => {
    if (pendingFocus.current !== "new" || form) return;
    pendingFocus.current = undefined;
    return focusAfterClosingModals(() => document.getElementById(NEW_CONTROL_BUTTON_ID));
  }, [form]);

  useLayoutEffect(() => {
    if (pendingFocus.current !== "table" || bulkTargets !== null || bulkEvidenceTargets !== null) return;
    const table = controlsTableRef.current;
    if (table) {
      pendingFocus.current = undefined;
      table.focus({ preventScroll: true });
    }
  }, [bulkTargets, bulkEvidenceTargets]);

  const controls = state.kind === "ready" ? state.controls : EMPTY_CONTROLS;
  const owners = state.kind === "ready" ? state.owners : [];
  const frameworks = state.kind === "ready" ? state.frameworks : [];
  useEffect(() => {
    if (state.kind !== "ready") return;
    setSelectedKeys((previous) => {
      if (previous.size === 0) return previous;
      const visible = new Set(controls.map((control) => control.id));
      let changed = false;
      const next = new Set<string>();
      for (const key of previous) {
        if (visible.has(key)) next.add(key);
        else changed = true;
      }
      return changed ? next : previous;
    });
  }, [state.kind, controls]);

  const { selectionConfig, selectionState } = useTableSelectionState({
    data: controls,
    idKey: "id",
    selectedKeys,
    setSelectedKeys,
  });
  const selection = useTableSelection({
    ...selectionConfig,
    getRowLabel: (control) => control.title,
    hasRowHighlight: false,
  });
  const tablePlugins = useMemo(
    () => (canBulkActions ? { selection } : undefined),
    [canBulkActions, selection],
  );

  function selectedTargets(): BulkTarget[] {
    return controls
      .filter((control) => selectedKeys.has(control.id))
      .map(({ id, title }) => ({ id, title }));
  }

  function openBulkReassign() {
    const chosen = selectedTargets();
    if (chosen.length === 0) return;
    setBulkTargets(chosen);
  }

  function openBulkRequestEvidence() {
    const chosen = selectedTargets();
    if (chosen.length === 0) return;
    setBulkEvidenceTargets(chosen);
  }

  function handleBulkReassignSuccess(outcome: BulkControlOwnerOutcome) {
    const titleById = new Map<string, string>();
    for (const control of controls) titleById.set(control.id, control.title);
    for (const target of bulkTargets ?? []) titleById.set(target.id, target.title);
    const skipped: SkippedOwnerItem[] = outcome.skipped.map((item) => ({
      id: item.id,
      title: titleById.get(item.id) ?? "A control",
      reason: item.reason,
    }));
    pendingFocus.current = "table";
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
          ? "1 control reassigned."
          : `${outcome.updated.length} controls reassigned.`,
      );
    }
    refreshAfterBulk([
      ...outcome.updated.map((item) => item.id),
      ...outcome.skipped.map((item) => item.id),
    ]);
    void queryClient.invalidateQueries({ queryKey: myWorkKeys.all(access) });
    void queryClient.invalidateQueries({ queryKey: setupChecklistKeys.read(access), exact: true });
  }

  function handleBulkEvidenceSuccess(created: EvidenceRequest[]) {
    pendingFocus.current = "table";
    setSelectedKeys(new Set());
    setBulkEvidenceTargets(null);
    if (created.length === 1) {
      markSaved(created[0]!.controlId);
    }
    toast.done(
      created.length === 1
        ? "1 evidence request sent."
        : `${created.length} evidence requests sent.`,
    );
    refreshAfterBulk(created.map((item) => item.controlId));
    void queryClient.invalidateQueries({ queryKey: myWorkKeys.all(access) });
    void queryClient.invalidateQueries({ queryKey: setupChecklistKeys.read(access), exact: true });
  }

  const ownerOptions = useMemo(() => {
    const list = owners.map((person) => ({ value: person.id, label: personName(person) }));
    if (route.owner && !list.some((option) => option.value === route.owner)) {
      list.unshift({
        value: route.owner,
        label: route.owner === access.memberId ? "Your controls" : "Selected owner",
      });
    }
    return list;
  }, [owners, route.owner, access.memberId]);

  const frameworkOptions = useMemo(() => {
    const list = frameworks.map((pack) => ({ value: pack.id, label: pack.name }));
    if (route.framework && !list.some((option) => option.value === route.framework)) {
      list.unshift({ value: route.framework, label: "Selected framework" });
    }
    return list;
  }, [frameworks, route.framework]);

  const peekIndex = peekId ? controls.findIndex((control) => control.id === peekId) : -1;
  const previousControl = peekIndex > 0 ? controls[peekIndex - 1] : undefined;
  const nextControl = peekIndex >= 0 && peekIndex < controls.length - 1 ? controls[peekIndex + 1] : undefined;

  const formDrawer = (
    <OverlayPresence value={form && state.kind !== "unavailable" ? form : null}>
      {(activeForm) => {
        const activeEditing = activeForm === "new" ? undefined : activeForm;
        return (
          <ControlDefinitionForm
            key={activeEditing ? `${activeEditing.id}:${activeEditing.revision}` : "new"}
            access={access}
            initial={activeEditing}
            onAccessChange={onAccessChange}
            save={activeEditing
              ? (definition, requestId, signal) => revise(activeEditing, definition, requestId, signal)
              : save}
            onLoadLatest={activeEditing ? async (signal) => {
              const latest = await loadLatest(activeEditing, signal);
              if (!signal.aborted && latest) setForm(latest);
            } : undefined}
            onSaved={({ status, control }) => {
              const wasCreate = !activeEditing;
              setForm(undefined);
              if (status === 200) {
                loadSavedControl(control, wasCreate);
              } else {
                markSaved(control.id);
                toast.done(wasCreate ? "Control saved." : "Control revision saved.");
                openPeek(control.id, peekRoute !== undefined);
              }
            }}
            onCancel={() => {
              if (!activeEditing) pendingFocus.current = "new";
              setForm(undefined);
            }}
          />
        );
      }}
    </OverlayPresence>
  );

  if (!verifiedRoute || state.kind === "loading") {
    return (
      <>
        <WorkspacePending view="controls" />
        {formDrawer}
      </>
    );
  }
  if (state.kind === "unavailable") {
    return (
      <>
        <Page type="register" description="">
          <EmptyState title="Controls unavailable" headingLevel={2} description="Controls are unavailable in this workspace scope." />
        </Page>
        {formDrawer}
      </>
    );
  }
  if (state.kind === "error") {
    return (
      <>
        <Page type="register" description="">
          <PageFailure kind="load" title="Could not load controls" onRetry={retry} />
        </Page>
        {formDrawer}
      </>
    );
  }
  if (receiptRefresh) {
    return (
      <>
        <Page type="register" description="">
          <SavedRevisionNotice
            receipt={receiptRefresh.receipt}
            failed={receiptRefresh.kind === "error"}
            onRetry={() => loadSavedControl(receiptRefresh.receipt, receiptRefresh.receipt.revision === 1)}
          />
        </Page>
        {formDrawer}
      </>
    );
  }
  if (state.kind !== "ready") return null;

  const from = controlsRegisterFrom(route);
  const titleLink = (control: Control) => (
    narrow ? (
      <Link href={controlRecordHref(control.id, { from })}>
        {control.title}
      </Link>
    ) : (
      <Link
        href={controlsRegisterHref({ ...route, peek: { kind: "valid", id: control.id } })}
        aria-current={control.id === peekId ? "true" : undefined}
        onClick={(event) => {
          if (!isPlainLinkClick(event)) return;
          event.preventDefault();
          openPeek(control.id, peekRoute !== undefined);
        }}
      >
        {control.title}
      </Link>
    )
  );

  const changesRow = (control: Control) => !control.retirement && changesControl(access, control);
  const rowActions = (control: Control) => {
    if (!changesRow(control)) return null;
    return (
      <RowHoverActions>
        <MoreMenu
          alignment="end"
          label={`Actions for ${control.title}`}
          items={[
            { label: "Edit control", onClick: () => setForm(control) },
            { label: "Request evidence", onClick: () => setRequestingEvidence(control) },
            {
              label: "Open full record",
              onClick: () => onNavigateSearch(controlRecordSearch(control.id, { from })),
            },
          ]}
        />
      </RowHoverActions>
    );
  };

  const hasRowActions = controls.some(changesRow);
  const actionsColumn: TableColumn<Control> = {
    key: "actions",
    header: <VisuallyHidden>Actions</VisuallyHidden>,
    width: pixel(44),
    align: "end",
    renderCell: rowActions,
  };

  const rowMeta = (control: Control) => [
    ...ownerMeta(control),
    registerEvidenceTypeLabel(control.evidenceCadence),
    control.applicability === "excluded" ? applicabilityLabel(control) : undefined,
  ].filter((item): item is string => Boolean(item));

  const narrowColumns: TableColumn<Control>[] = [
    {
      key: "title",
      header: "Control",
      width: proportional(1, { minWidth: 0 }),
      renderCell: (control) => {
        const meta = rowMeta(control);
        const statusLine = control.latestCheck ? (
          control.latestCheck.result === "passed" && control.reviewState === "overdue" ? (
            <InlineFacts
              items={[
                <CheckResultBadge key="check" result={control.latestCheck.result} />,
                <NextReview key="review" control={control} compact size="supporting" />,
              ]}
            />
          ) : (
            <CheckResultBadge result={control.latestCheck.result} />
          )
        ) : (
          <InlineFacts
            items={[
              control.freshness ? <ControlEvidenceState key="evidence" control={control} compact size="supporting" /> : undefined,
              <NextReview key="review" control={control} compact size="supporting" />,
            ]}
          />
        );
        const actions = rowActions(control);
        return (
          <ItemLines
            lead={actions ? (
              <InlineRow justify="between" vAlign="start" wrap="nowrap" fill="start">
                {titleLink(control)}
                {actions}
              </InlineRow>
            ) : titleLink(control)}
            supporting={meta.length > 0 ? <InlineFacts items={meta} /> : undefined}
          >
            {statusLine}
          </ItemLines>
        );
      },
    },
  ];

  const columns: TableColumn<Control>[] = [
    {
      key: "title",
      header: "Control",
      width: proportional(3.9, { minWidth: 0 }),
      renderCell: (control) => {
        const meta = rowMeta(control);
        return (
          <ItemLines
            lead={titleLink(control)}
            supporting={meta.length > 0 ? <InlineFacts items={meta} /> : undefined}
          />
        );
      },
    },
    {
      key: "latestCheck",
      header: "Latest check",
      width: proportional(2.1, { minWidth: 0 }),
      renderCell: (control) => <LatestCheckCell control={control} />,
    },
    {
      key: "evidence",
      header: "Evidence",
      width: proportional(1.5, { minWidth: 0 }),
      renderCell: (control) => <ControlEvidenceState control={control} compact />,
    },
    {
      key: "nextReview",
      header: "Next review",
      width: proportional(1.5, { minWidth: 0 }),
      renderCell: (control) => <NextReview control={control} compact />,
    },
    ...(hasRowActions ? [actionsColumn] : []),
  ];

  const effectiveSort = route.sort ?? DEFAULT_CONTROL_SORT;
  const showToolbar = controls.length > 0 || filtered || route.page > 1 || Boolean(route.sort);
  const countLabel = filtering
    ? "Loading controls"
    : controlsCountText(controls.length, state.totalCount, route.page, REGISTER_PAGE_SIZE, state.hasMore);
  const secondaryFilterCount = (route.framework ? 1 : 0)
    + (route.owner ? 1 : 0)
    + (route.review ? 1 : 0)
    + (route.applicability ? 1 : 0)
    + (route.evidence ? 1 : 0)
    + (route.freshness ? 1 : 0);

  const secondaryFilterControls = (
    <>
      {(frameworkOptions.length > 0 || Boolean(route.framework)) && (
        <Selector
          label="Framework"
          isLabelHidden
          options={frameworkOptions}
          value={route.framework ?? null}
          placeholder="Framework"
          hasClear
          onChange={(value) => updateFilters({ framework: parseFrameworkFilter(value) })}
        />
      )}
      <Selector
        label="Owner"
        isLabelHidden
        options={ownerOptions}
        value={route.owner ?? null}
        placeholder="Owner"
        hasClear
        onChange={(value) => updateFilters({ owner: value ?? undefined })}
      />
      <Selector
        label="Review"
        isLabelHidden
        options={REVIEW_FILTER_OPTIONS}
        value={route.review ?? null}
        placeholder="Review"
        hasClear
        onChange={(value) => updateFilters({ review: isReviewState(value) ? value : undefined })}
      />
      <Selector
        label="Evidence state"
        isLabelHidden
        options={FRESHNESS_OPTIONS}
        value={route.freshness ?? null}
        placeholder="Evidence"
        hasClear
        onChange={(value) => updateFilters({ freshness: isFreshnessState(value) ? value : undefined })}
      />
      <Selector
        label="Evidence type"
        isLabelHidden
        options={evidenceTypeFilterOptions}
        value={route.evidence ?? null}
        placeholder="Evidence type"
        hasClear
        onChange={(value) => updateFilters({ evidence: parseEvidenceTypeValue(value) })}
      />
      <Selector
        label="Applicability"
        isLabelHidden
        options={APPLICABILITY_OPTIONS}
        value={route.applicability ?? null}
        placeholder="Applicability"
        hasClear
        onChange={(value) => updateFilters({ applicability: isControlApplicability(value) ? value : undefined })}
      />
    </>
  );

  const sortControl = (
    <Selector
      label="Sort"
      isLabelHidden
      options={SORT_OPTIONS}
      value={effectiveSort}
      onChange={(value) => {
        const next = value === DEFAULT_CONTROL_SORT ? undefined : parseControlSort(value);
        updateFilters({ sort: next });
      }}
    />
  );

  const filterBar = showToolbar ? (
    <FilterBar label="Filter controls" count={countLabel}>
      <TextInput
        label="Search controls"
        isLabelHidden
        type="search"
        enterKeyHint="search"
        startIcon="search"
        placeholder="Search controls"
        hasClear
        value={route.q}
        onChange={(value) => updateFilters({ q: capSearchQuery(value) })}
      />
      {narrow ? (
        <Collapsible
          defaultIsOpen={false}
          trigger={(
            <Text as="span" type="label">
              {secondaryFilterCount > 0 ? `Filters (${secondaryFilterCount})` : "Filters"}
            </Text>
          )}
        >
          <FilterBar>
            {secondaryFilterControls}
          </FilterBar>
        </Collapsible>
      ) : secondaryFilterControls}
      {sortControl}
      {filtered && controls.length > 0 && <Button label="Clear filters" variant="ghost" onClick={clearFilters} />}
    </FilterBar>
  ) : undefined;

  const selectionToolbar = canBulkActions && selectionState.hasSelection ? (
    <SelectionToolbarFrame aria-label="Bulk control actions">
      <TableSelectionToolbar
        selection={selectionState}
        label="Selected controls"
        clearLabel="Unselect all"
        renderSelectionLabel={(count) => `${count} selected`}
        startContent={(
          <Actions>
            <Button
              label="Reassign owner"
              variant="secondary"
              onClick={openBulkReassign}
            />
            <Button
              label="Request evidence"
              variant="secondary"
              onClick={openBulkRequestEvidence}
            />
          </Actions>
        )}
      />
    </SelectionToolbarFrame>
  ) : undefined;

  const toolbar = filterBar || (!isAutoHeight && selectionToolbar) ? (
    <SelectionToolbarSlot
      filterBar={filterBar}
      selectionToolbar={!isAutoHeight ? selectionToolbar : undefined}
    />
  ) : undefined;

  const staleBanner = staleSince ? (
    <PageFailure
      kind="refresh"
      title="The list could not be refreshed"
      description={<>Showing results loaded at <DateText value={staleSince} withTime />.</>}
      isRetrying={relisting}
      onRetry={retryRelist}
    />
  ) : undefined;

  const skippedBanner = skippedNotice ? (
    <Banner
      status="info"
      role="status"
      title={skippedNoticeTitle(skippedNotice, CONTROL_NOUN)}
      description={skippedNoticeDescription(skippedNotice.skipped, CONTROL_NOUN)}
      isDismissable
      onDismiss={() => setSkippedNotice(null)}
    />
  ) : undefined;

  const notice = staleBanner && skippedBanner ? (
    <ContentStack>
      {staleBanner}
      {skippedBanner}
    </ContentStack>
  ) : (staleBanner ?? skippedBanner);

  const activePeek = peekState.kind !== "closed" && !form && !requestingEvidence && !bulkEvidenceTargets
    ? {
      peek: peekState,
      focusKey: peekId ?? null,
      previousId: previousControl?.id,
      nextId: nextControl?.id,
      hasNavigation: peekIndex >= 0 && controls.length > 1,
    }
    : null;

  const overlays = (
    <>
      <OverlayPresence value={bulkTargetIds}>
        {(activeTargetIds) => (
          <BulkReassignOwnerDialog
            isOpen
            access={access}
            selectedIds={activeTargetIds}
            onClose={() => setBulkTargets(null)}
            onSuccess={handleBulkReassignSuccess}
            onAccessChange={onAccessChange}
            returnFocusFallbackRef={controlsTableRef}
          />
        )}
      </OverlayPresence>
      <OverlayPresence value={bulkEvidenceIds}>
        {(activeEvidenceIds) => (
          <BulkRequestEvidenceDrawer
            access={access}
            selectedIds={activeEvidenceIds}
            onClose={() => setBulkEvidenceTargets(null)}
            onSuccess={handleBulkEvidenceSuccess}
            onAccessChange={onAccessChange}
            returnFocusFallbackRef={controlsTableRef}
          />
        )}
      </OverlayPresence>
      <OverlayPresence value={requestingEvidence ?? null}>
        {(activeControl) => (
          <RequestEvidenceDrawer
            key={activeControl.id}
            access={access}
            control={activeControl}
            onClose={() => setRequestingEvidence(undefined)}
            onReloadControl={async (signal) => {
              const latest = await loadLatest(activeControl, signal);
              if (!signal.aborted && latest) setRequestingEvidence(latest);
              return latest;
            }}
            onAccessError={handleHistoryError}
          />
        )}
      </OverlayPresence>
      <OverlayPresence value={activePeek}>
        {(active) => (
          <ControlPeek
            access={access}
            peek={active.peek}
            from={from}
            focusKey={active.focusKey}
            onPrevious={active.previousId ? () => openPeek(active.previousId!, true) : undefined}
            onNext={active.nextId ? () => openPeek(active.nextId!, true) : undefined}
            hasNavigation={active.hasNavigation}
            onClose={closePeek}
            onEdit={(control) => setForm(control)}
            onRequestEvidence={(control) => setRequestingEvidence(control)}
          />
        )}
      </OverlayPresence>
    </>
  );

  const canAdoptStarter = meets(access, ADOPT_STARTER_CONTROLS_REQUIRES);
  const totalPages = Math.max(
    Math.ceil(state.totalCount / REGISTER_PAGE_SIZE),
    state.hasMore ? route.page + 1 : route.page,
    1,
  );

  return (
    <>
      <Page type="register" description="" toolbar={toolbar} notice={notice} overlays={overlays}>
        {canAdoptStarter && (
          <PageHeaderActions>
            <PageHeaderMenu
              label="More control register actions"
              items={[
                { label: "Add starter controls", onClick: () => onAddStarter("frameworks") },
                { label: "Import controls", onClick: () => onAddStarter("import") },
              ]}
            />
          </PageHeaderActions>
        )}
        {controls.length > 0 ? (
          <ContentStack>
            <RegisterTable
              kind="records"
              tableRef={controlsTableRef}
              aria-label="Control definitions"
              aria-busy={filtering}
              data={controls}
              idKey="id"
              columns={columns}
              narrowColumns={narrowColumns}
              plugins={tablePlugins}
              recentlySavedRowId={recentlySavedRowId}
              onRecentlySavedEnd={clearSaved}
              pagination={(totalPages > 1 || route.page > 1) ? (
                <Pagination
                  label="Controls pages"
                  page={route.page}
                  totalPages={totalPages}
                  isDisabled={filtering}
                  onChange={() => undefined}
                  getPageHref={(target) => controlsRegisterHref({ ...route, page: target, peek: undefined })}
                />
              ) : undefined}
            />
            {isAutoHeight && selectionToolbar}
          </ContentStack>
        ) : route.page > 1 ? (
          <EmptyState
            title="No controls on this page"
            headingLevel={2}
            description="The controls changed since this page was read; they start again on the first page."
            actions={<Link href={controlsRegisterHref({ ...route, page: 1, peek: undefined })}>Go to the first page</Link>}
          />
        ) : filtered ? (
          <EmptyState
            title="No controls match"
            headingLevel={2}
            description="Change or clear the search and filters to see more controls."
            actions={<Button label="Clear filters" variant="secondary" onClick={clearFilters} />}
          />
        ) : !form ? (
          <EmptyState
            title="No controls yet"
            headingLevel={2}
            description="Start from a reviewed set mapped to your frameworks, or create a control to record its owner, scope and next review date."
            actions={canAdoptStarter
              ? <Button label="Add starter controls" variant="secondary" onClick={(event) => { event.currentTarget.focus(); onAddStarter("frameworks"); }} />
              : undefined}
          />
        ) : null}
      </Page>
      {formDrawer}
    </>
  );
}
