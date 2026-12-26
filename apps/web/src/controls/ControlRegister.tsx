import { personOption } from "../ui/people/personOption";
import { LateFact, CodeTags, PersonCell } from "../ui/layout/RowFacts";
import { TabCount } from "../ui/layout/TabCount";
import { MarkedTitle, RowStateMark } from "../ui/layout/GroupMark";
import { SegmentedBar, type BarSegment } from "../ui/SegmentedBar";
import { sortHeader } from "../ui/layout/RegisterSort";
import { usePageGroups } from "../ui/layout/GroupedRegister";
import { visibleProperties } from "../ui/listDisplay";
import { useTranslation } from "react-i18next";
import { commentColumn } from "../comments/CommentCount";
import { commentFact } from "../comments/transport";
import { useCommentCounts } from "../comments/queries";
import { translate } from "../i18n/controlsFrameworks";
import { formatCount, formatLateness } from "../ui/format";
import { frameworkGroup, frameworkNames } from "../framework-packs/frameworkFamilies";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Icon } from "@astryxdesign/core/Icon";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { EmptyState as OcEmptyState } from "../ui/states/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { RegisterRowMenu } from "../ui/layout/RegisterRowMenu";
import { ArrowUpRight, FilePlus, Pencil } from "lucide-react";
import { Selector } from "@astryxdesign/core/Selector";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { setupChecklistKeys } from "../home/setupChecklist";
import { myWorkKeys } from "../my-work/queries";
import { useRegisterCsv } from "../register-export/useRegisterCsv";
import { BULK_SELECTION_MAX, REGISTER_PAGE_SIZE, TITLE_MAX } from "../shared/limits";
import { useIsAutoHeightViewport, useIsNarrow } from "../ui/breakpoints";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { useDebouncedSearch } from "../ui/forms/useDebouncedSearch";
import {
  Actions,
  ContentStack,
  FilterBar,
  FilterSelector,
  InlineFacts,
  Page,
  PageFailure,
  PageHeaderActions,
  PageHeaderMenu,
  RegisterTable,
  RowSummary,
  type RowColumn,
  SelectionToolbarFrame,
  SelectionToolbarSlot,
  useBulkSelection,
  ViewTabs,
  NarrowFilters,
  RowSection,
  RowSections,
  SelectAllRow,
} from "../ui/layout";
import { focusListFilters } from "../ui/layout/useListKeyboard";
import { useRecentlySavedRow } from "../ui/motion/useRecentlySavedRow";
import { FullPageState, Pager } from "../ui/states";
import { viewLabel, views } from "../workspace-nav";
import { roleStartView } from "../workspace-session/selectors";
import { focusAfterClosingModals, OverlayPresence } from "../ui/overlay/OverlayPresence";
import { personFact, personName } from "../ui/Person";
import { isPlainLinkClick } from "../ui/plainLinkClick";
import { SortMenu } from "../ui/SortMenu";
import { WorkspacePending } from "../WorkspaceFeedback";
import type { StarterOpenTarget } from "../starter-controls/starterRoute";
import { ADOPT_STARTER_CONTROLS_REQUIRES, CREATE_CONTROL_REQUIRES, changesControl, meets, reachesSection } from "../workspace-session/capabilities";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import BulkReassignOwnerDialog from "./BulkReassignOwnerDialog";
import BulkRequestEvidenceDrawer from "./BulkRequestEvidenceDrawer";
import ControlDefinitionForm from "./ControlDefinitionForm";
import { ControlReason, controlStateLabel, controlTone } from "./ControlHealthMark";
import { nextReviewDate } from "./ControlFields";
import ControlPeek from "./ControlPeek";
import { RequestEvidenceDrawer } from "./EvidenceRequestForm";
import type { EvidenceRequest } from "./evidenceRequestTransport";
import { evidenceTypeFilterOptions } from "./evidenceType";
import { controlRecordHref, controlRecordSearch } from "./links";
import { EVIDENCE_REQUEST, OWNER_CHANGE, skippedNoticeDescription, skippedNoticeTitle, type BatchChange, type SkippedOwnerItem, type SkippedOwnerNotice } from "./ownerBatch";
import {
  APPLICABILITY_OPTIONS,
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
import {
  CONTROL_SECTIONS,
  controlSection,
  SECTION_PREVIEW_ROWS,
  useRemainingControlPages,
  wholeRegister,
  type ControlSectionKey,
} from "./controlSections";
import { controlListParams, isFreshnessState, type BulkControlOwnerOutcome, type Control, type ControlSort } from "./transport";
import { useControlRegister, usePeekedControl } from "./useControlRegister";
import { ActionLink } from "../ui/layout/ActionLink";
import { NEW_CONTROL_BUTTON_ID } from "../routes/createButtons";
import { PageUnavailable } from "../routes/ViewUnavailable";

const EMPTY_CONTROLS: Control[] = [];

type BulkTarget = { id: string; title: string };
const CONTROL_NOUN = { get one() { return translate("controlNoun"); }, get many() { return translate("controlsNoun"); } };

/** The part each health group takes in the bar over the list, in the colour of its rows' marks. */
const SECTION_VARIANTS: Record<ControlSectionKey, BarSegment["variant"]> = {
  check_failed: "error",
  needs_attention: "warning",
  review_overdue: "warning",
  no_evidence: "neutral",
  current: "success",
  excluded: "open",
};

/** The owner as one fact; a former operator or a member who left says so in brackets. */
function ownerFact(control: Control): string {
  if (!control.owner) return control.ownerActive ? translate("unknownMember") : translate("unknownMemberNoLongerAnOperator");
  return personFact(control.owner, [], control.ownerActive);
}

/**
 * The requirements a control answers, short: its requirement identifiers ("CC6.1, CC6.2 +1"); else
 * its own code; else its framework, only when the workspace runs more than one (with one, the name
 * would repeat on every row).
 */
function frameworkFact(control: Control, activeFrameworks: number): string | undefined {
  const refs = control.requirementRefs ?? [];
  if (refs.length > 0) {
    const shown = refs.slice(0, 2).join(", ");
    return refs.length > 2 ? `${shown} +${refs.length - 2}` : shown;
  }
  const code = control.externalCode?.trim();
  if (code) return code;
  // A framework shipped in parts (SOC 2) is one framework here.
  const frameworks = frameworkNames(control.frameworks ?? []);
  if (activeFrameworks <= 1 || frameworks.length === 0) return undefined;
  return frameworks.length > 1 ? `${frameworks[0]!} +${frameworks.length - 1}` : frameworks[0]!;
}

/** The next review: a late one says how late beside its date, in the ink every late date has. */
function ReviewFact({ control, inColumn = false }: { control: Control; inColumn?: boolean }) {
  const { t } = useTranslation("controls-frameworks");
  const date = nextReviewDate(control);
  if (!date) return null;
  // A retired control asks for no review, so its date is not late.
  const isRetired = Boolean(control.retirement);
  if (!isRetired && control.reviewState === "overdue") {
    const lateness = formatLateness(date, new Date().toISOString());
    return <LateFact>{!inColumn && <>{t("review")} </>}<DateText value={date} />{lateness && `, ${lateness}`}</LateFact>;
  }
  if (!isRetired && control.reviewState === "due_soon") {
    return <Text type="supporting" color="primary">{t("reviewDue")} <DateText value={date} /></Text>;
  }
  return inColumn ? <DateText value={date} /> : <>{t("review")} <DateText value={date} /></>;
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
    && left.retired === right.retired
    && left.evidence === right.evidence
    && left.freshness === right.freshness
    && left.health === right.health
    && left.grouped === right.grouped
    && left.hidden === right.hidden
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
  const { t } = useTranslation("controls-frameworks");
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
  const commentCounts = useCommentCounts(access, "control").data;
  const [form, setForm] = useState<"new" | "excluded" | Control>();
  const [requestingEvidence, setRequestingEvidence] = useState<Control>();
  const [bulkTargets, setBulkTargets] = useState<BulkTarget[] | null>(null);
  const [bulkEvidenceTargets, setBulkEvidenceTargets] = useState<BulkTarget[] | null>(null);
  const bulkTargetIds = useMemo(() => bulkTargets?.map((target) => target.id) ?? null, [bulkTargets]);
  // Every retired control read here: a ticked one stays selected after the list stops showing it.
  const retiredIds = useRef(new Set<string>()).current;
  const bulkEvidenceIds = useMemo(
    () => bulkEvidenceTargets?.map((target) => target.id).filter((id) => !retiredIds.has(id)) ?? null,
    [bulkEvidenceTargets, retiredIds],
  );
  const [skippedNotice, setSkippedNotice] = useState<(SkippedOwnerNotice & { change: BatchChange }) | null>(null);
  const skippedBannerRef = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (skippedNotice) skippedBannerRef.current?.scrollIntoView({ block: "nearest" });
  }, [skippedNotice]);
  const savedRowScopeKey = JSON.stringify([
    route.q,
    route.framework ?? null,
    route.owner ?? null,
    route.review ?? null,
    route.applicability ?? null,
    route.retired ?? null,
    route.evidence ?? null,
    route.freshness ?? null,
    route.sort ?? null,
    route.page,
  ]);
  const { recentlySavedRowId, markSaved, clearSaved } = useRecentlySavedRow(savedRowScopeKey);
  const toast = useActionToast();
  const pendingFocus = useRef<"new" | "table" | undefined>(undefined);
  const controlsTableRef = useRef<HTMLTableElement>(null);

  const bulkScopeKey = JSON.stringify([
    access.workspaceId,
    access.memberId,
    access.role,
    canBulkActions,
    route.q,
    route.framework ?? null,
    route.owner ?? null,
    route.review ?? null,
    route.applicability ?? null,
    route.retired ?? null,
    route.evidence ?? null,
    route.freshness ?? null,
    route.sort ?? null,
    route.page,
  ]);
  const [shownBulkScope, setShownBulkScope] = useState(bulkScopeKey);
  if (shownBulkScope !== bulkScopeKey) {
    setShownBulkScope(bulkScopeKey);
    setBulkTargets(null);
    setBulkEvidenceTargets(null);
    setSkippedNotice(null);
  }
  useEffect(() => {
    if (pendingFocus.current === "table") pendingFocus.current = undefined;
  }, [bulkScopeKey]);

  const peekRoute = verifiedRoute?.peek;
  const peekId = peekRoute?.kind === "valid" ? peekRoute.id : undefined;
  const controls = state.kind === "ready" ? state.controls : EMPTY_CONTROLS;

  // Without a review or evidence-state filter, the first page is grouped by health over the whole register: the
  // pages after it are read with the same filters and order (the API filters and sorts, it does not group). A group
  // chosen in the bar keeps the groups beside such a filter, so both narrow the list.
  const groupsByHealth = route.grouped && route.page === 1 && (Boolean(route.health) || (!route.review && !route.freshness));
  const remainingPages = useRemainingControlPages(
    access,
    groupsByHealth ? listFilters : null,
    groupsByHealth && state.kind === "ready" && !filtering ? { hasMore: state.hasMore, totalCount: state.totalCount } : null,
  );
  const remainingFailed = remainingPages.isError && (!remainingPages.data || remainingPages.isPlaceholderData);
  const currentWhole = useMemo(() => {
    if (!groupsByHealth || state.kind !== "ready" || filtering) return undefined;
    if (!state.hasMore) return state.controls;
    if (!remainingPages.data || remainingPages.isPlaceholderData) return undefined;
    return wholeRegister(state.controls, remainingPages.data);
  }, [groupsByHealth, state, filtering, remainingPages.data, remainingPages.isPlaceholderData]);
  // While a filter or a later page is read, the groups keep the last whole register they showed.
  const [lastWhole, setLastWhole] = useState<Control[] | null>(null);
  if (currentWhole && currentWhole !== lastWhole) setLastWhole(currentWhole);
  if (!groupsByHealth && lastWhole) setLastWhole(null);
  const wholeControls = groupsByHealth && !remainingFailed ? (currentWhole ?? lastWhole) : null;
  const groupsPending = groupsByHealth && !remainingFailed && !currentWhole;
  for (const control of wholeControls ?? controls) if (control.retirement) retiredIds.add(control.id);
  const searching = route.q.trim() !== "";
  const sections = useMemo(() => {
    if (!wholeControls) return null;
    const groups = CONTROL_SECTIONS
      .map((section) => ({ ...section, rows: wholeControls.filter((control) => controlSection(control) === section.key) }))
      .filter((section) => section.rows.length > 0 || section.key === route.health);
    // One group says nothing a plain list does not: the register stays one paged list.
    if (groups.length < 2 && !route.health) return null;
    return groups.map((section) => ({
      ...section,
      // Someone who asks for the retired controls came for that group, so it opens.
      startsOpen: searching || section.isOpen || (section.key === "excluded" && Boolean(route.retired)),
      foldKey: searching ? `search:${section.key}` : section.key === "excluded" && route.retired ? "retired" : section.key,
    }));
  }, [route.health, route.retired, searching, wholeControls, t]);
  // The bar over the list narrows it to one group, also one the search or a filter has emptied. Folding that group is
  // for this look at it only, so the whole list keeps the groups as the member left them.
  const chosenGroup = (sections && route.health) ?? null;
  // The register groups the controls by health here, so the file takes the chosen group beside the server's filters.
  const csvParams = controlListParams(listFilters ?? {});
  if (chosenGroup) csvParams.set("health", chosenGroup);
  const csvCount = chosenGroup
    ? sections!.find(({ key }) => key === chosenGroup)?.rows.length
    : state.kind === "ready" ? state.totalCount : undefined;
  const csv = useRegisterCsv("controls", listFilters && csvCount ? csvParams : null, onAccessChange, csvCount);
  // Releasing the group can take the bar away with the pressed button; the filters under it take the focus then.
  const groupReleased = useRef(false);
  const hasBar = sections !== null;
  useLayoutEffect(() => {
    if (route.health || !groupReleased.current) return;
    groupReleased.current = false;
    if (!hasBar) focusListFilters();
  }, [hasBar, route.health]);
  const [foldedChoice, setFoldedChoice] = useState<ControlSectionKey | null>(null);
  if (foldedChoice && foldedChoice !== chosenGroup) setFoldedChoice(null);
  const shownSections = useMemo(
    () => (sections && chosenGroup ? sections.filter(({ key }) => key === chosenGroup) : sections),
    [chosenGroup, sections],
  );
  const { groupOpen, toggle: toggleGroup, setOpen } = usePageGroups(access, "controls");
  const openFoldKeys = useMemo(
    () => new Set((shownSections ?? [])
      .filter(({ key, foldKey, startsOpen }) => (key === chosenGroup ? key !== foldedChoice : groupOpen(foldKey, startsOpen)))
      .map(({ foldKey }) => foldKey)),
    [chosenGroup, foldedChoice, groupOpen, shownSections],
  );
  const firstOpenFoldKey = shownSections?.find(({ foldKey }) => openFoldKeys.has(foldKey))?.foldKey;
  const [shownInFull, setShownInFull] = useState<ReadonlySet<ControlSectionKey>>(() => new Set());
  const sectionRows = useCallback(
    (section: { key: ControlSectionKey; rows: Control[] }) => (
      shownInFull.has(section.key) ? section.rows : section.rows.slice(0, SECTION_PREVIEW_ROWS)
    ),
    [shownInFull],
  );
  // The rows on screen, in order: the shown rows of the open groups, or the page. Selection and the peek's
  // previous and next follow them.
  const listedControls = useMemo(
    () => (shownSections ? shownSections.filter(({ foldKey }) => openFoldKeys.has(foldKey)).flatMap(sectionRows) : controls),
    [controls, openFoldKeys, sectionRows, shownSections],
  );
  // A peek opened on a row of a folded group, or past its first rows (a link, Back), opens that group in full, once
  // for each control the peek opens on, so folding the group while the peek stays open holds.
  const peekSection = shownSections && peekId
    ? shownSections.find(({ rows }) => rows.some((control) => control.id === peekId))
    : undefined;
  const openedForPeek = useRef<string | null>(null);
  useEffect(() => {
    if (!peekId) {
      openedForPeek.current = null;
      return;
    }
    if (!peekSection || openedForPeek.current === peekId) return;
    openedForPeek.current = peekId;
    if (!openFoldKeys.has(peekSection.foldKey)) setOpen(peekSection.foldKey, true);
    if (!sectionRows(peekSection).some((control) => control.id === peekId)) {
      setShownInFull((current) => new Set(current).add(peekSection.key));
    }
  }, [openFoldKeys, peekId, peekSection, sectionRows, setOpen]);
  const sectionTables = useRef(new Map<ControlSectionKey, HTMLTableElement>());
  const focusAfterShowAll = useRef<ControlSectionKey | null>(null);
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

  const inListPeek = findControl(peekId) ?? (peekId ? wholeControls?.find((control) => control.id === peekId) : undefined);
  const peekState = usePeekedControl(access, peekRoute, inListPeek, verifiedRoute !== null && state.kind === "ready", onAccessChange);

  const navigateRoute = useCallback(
    (next: ControlsRegisterRoute, replace: boolean) => {
      onNavigateSearch(controlsRegisterSearch(next), { replace, settled: true });
    },
    [onNavigateSearch],
  );

  const searchBox = useDebouncedSearch(
    route.q,
    (committed) => navigateRoute({ ...route, q: committed, page: 1 }, true),
    { maxLength: TITLE_MAX, discardOn: String(route.page) },
  );

  function updateFilters(
    patch: Partial<Pick<ControlsRegisterRoute, "framework" | "owner" | "review" | "applicability" | "retired" | "evidence" | "freshness" | "sort">>,
  ) {
    navigateRoute({ ...route, ...patch, q: searchBox.takeCommittedDraft(), page: 1 }, true);
  }

  function clearFilters() {
    searchBox.reset("");
    navigateRoute({ q: "", page: 1, grouped: route.grouped, hidden: route.hidden }, true);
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
      toast.done(isCreate ? t("controlSaved") : t("controlRevisionSaved"));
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

  const owners = state.kind === "ready" ? state.owners : [];
  const frameworks = state.kind === "ready" ? state.frameworks : [];
  const bulkSelection = useBulkSelection({
    rows: listedControls,
    idKey: "id",
    getLabel: (control) => control.title,
    limit: BULK_SELECTION_MAX,
    scopeKey: JSON.stringify([access.workspaceId, access.memberId, access.role, canBulkActions]),
  });
  const tablePlugins = useMemo(
    () => (canBulkActions && !narrow ? { selection: bulkSelection.plugin } : undefined),
    [canBulkActions, narrow, bulkSelection.plugin],
  );

  function selectedTargets(): BulkTarget[] {
    return bulkSelection.items.map(({ id, label }) => ({ id, title: label }));
  }

  function openBulkReassign() {
    const chosen = selectedTargets();
    if (chosen.length === 0) return;
    setBulkTargets(chosen);
  }

  function evidenceSkips(chosen: readonly BulkTarget[], updatedCount: number) {
    const skipped = chosen.filter(({ id }) => retiredIds.has(id)).map((target) => ({ ...target, reason: "retired" as const }));
    return skipped.length > 0 ? { updatedCount, skipped, change: EVIDENCE_REQUEST } : null;
  }

  function openBulkRequestEvidence() {
    const chosen = selectedTargets();
    if (chosen.length === 0) return;
    // The server refuses the whole request for one retired control, so those are left out and named.
    const active = chosen.filter(({ id }) => !retiredIds.has(id));
    if (active.length === 0) setSkippedNotice(evidenceSkips(chosen, 0));
    else setBulkEvidenceTargets(chosen);
  }

  function handleBulkReassignSuccess(outcome: BulkControlOwnerOutcome) {
    const titleById = new Map<string, string>();
    for (const control of wholeControls ?? controls) titleById.set(control.id, control.title);
    for (const target of bulkTargets ?? []) titleById.set(target.id, target.title);
    const skipped: SkippedOwnerItem[] = outcome.skipped.map((item) => ({
      id: item.id,
      title: titleById.get(item.id) ?? t("aControl"),
      reason: item.reason,
    }));
    pendingFocus.current = "table";
    bulkSelection.clear();
    setBulkTargets(null);
    setSkippedNotice(
      skipped.length > 0
        ? { updatedCount: outcome.updated.length, skipped, change: OWNER_CHANGE }
        : null,
    );
    if (outcome.updated.length === 1) {
      markSaved(outcome.updated[0]!.id);
    }
    if (outcome.updated.length > 0) {
      toast.done(
        t("recordControlsReassigned", { count: outcome.updated.length, value: formatCount(outcome.updated.length) }),
      );
    }
    refreshAfterBulk([
      ...outcome.updated.map((item) => item.id),
      ...outcome.skipped.map((item) => item.id),
    ]);
    void queryClient.invalidateQueries({ queryKey: myWorkKeys.all(access) });
    void queryClient.invalidateQueries({ queryKey: setupChecklistKeys.read(access), exact: true });
  }

  /** A bulk change closed without its answer: the controls it named are read again, because it may have been saved. */
  function readAfterUnconfirmed(targets: readonly BulkTarget[] | null) {
    refreshAfterBulk((targets ?? []).map((target) => target.id));
    void queryClient.invalidateQueries({ queryKey: myWorkKeys.all(access) });
    void queryClient.invalidateQueries({ queryKey: setupChecklistKeys.read(access), exact: true });
  }

  function handleBulkEvidenceSuccess(created: EvidenceRequest[]) {
    pendingFocus.current = "table";
    bulkSelection.clear();
    setSkippedNotice(evidenceSkips(bulkEvidenceTargets ?? [], created.length));
    setBulkEvidenceTargets(null);
    if (created.length === 1) {
      markSaved(created[0]!.controlId);
    }
    toast.done(
      t("recordEvidenceRequestsSent", { count: created.length, value: formatCount(created.length) }),
    );
    refreshAfterBulk(created.map((item) => item.controlId));
    void queryClient.invalidateQueries({ queryKey: myWorkKeys.all(access) });
    void queryClient.invalidateQueries({ queryKey: setupChecklistKeys.read(access), exact: true });
  }

  const ownerOptions = useMemo(() => {
    const list = owners.map((person) => personOption(person.id, personName(person)));
    if (route.owner && !list.some((option) => option.value === route.owner)) {
      list.unshift({
        value: route.owner,
        label: route.owner === access.memberId ? t("yourControls") : t("selectedOwner"),
      });
    }
    return list;
  }, [owners, route.owner, access.memberId, t]);

  const frameworkOptions = useMemo(() => {
    // A framework shipped in parts (SOC 2) is one option, its first part's pack: the server's filter matches any part.
    const list: { value: string; key: string; label: string; ids: string[] }[] = [];
    for (const pack of frameworks) {
      const group = pack.origin === "shipped" ? frameworkGroup(pack.slug, pack.name) : undefined;
      const listed = group?.part ? list.find((option) => option.key === group.key) : undefined;
      if (listed) listed.ids.push(pack.id);
      else list.push({ value: pack.id, key: group?.key ?? `pack:${pack.id}`, label: group?.name ?? pack.name, ids: [pack.id] });
    }
    if (route.framework && !list.some((option) => option.ids.includes(route.framework!))) {
      list.unshift({ value: route.framework, key: "selected", label: t("selectedFramework"), ids: [route.framework] });
    }
    return list;
  }, [frameworks, route.framework, t]);

  const peekIndex = peekId ? listedControls.findIndex((control) => control.id === peekId) : -1;
  const previousControl = peekIndex > 0 ? listedControls[peekIndex - 1] : undefined;
  const nextControl = peekIndex >= 0 && peekIndex < listedControls.length - 1 ? listedControls[peekIndex + 1] : undefined;

  const formDrawer = (
    <OverlayPresence value={form && state.kind !== "unavailable" ? form : null}>
      {(activeForm) => {
        const activeEditing = typeof activeForm === "string" ? undefined : activeForm;
        return (
          <ControlDefinitionForm
            key={activeEditing?.id ?? "new"}
            access={access}
            initial={activeEditing}
            initialApplicability={activeForm === "excluded" ? "excluded" : undefined}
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
                toast.done(wasCreate ? t("controlSaved") : t("controlRevisionSaved"));
                openPeek(control.id, peekRoute !== undefined);
              }
            }}
            onCancel={() => {
              if (activeForm === "new") pendingFocus.current = "new";
              setForm(undefined);
            }}
          />
        );
      }}
    </OverlayPresence>
  );

  // The first read of a register longer than a page waits for its later pages, so the groups do not replace the page.
  const awaitingGroups = groupsPending && !lastWhole && !filtering && state.kind === "ready";
  if (!verifiedRoute || state.kind === "loading" || awaitingGroups) {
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
        <Page type="register">
          <PageUnavailable />
        </Page>
        {formDrawer}
      </>
    );
  }
  if (state.kind === "error") {
    return (
      <>
        <Page type="register">
          <FullPageState
            kind="load-failed"
            isAlert
            headingLevel={2}
            title={t("couldNotLoadControls")}
            description={t("nothingWasChangedTryAgain")}
            onRetry={retry}
            reference={state.reference}
            home={{ href: views[roleStartView(access)].href, label: t("goTo1", { value: viewLabel(roleStartView(access), access) }) }}
          />
        </Page>
        {formDrawer}
      </>
    );
  }
  if (receiptRefresh) {
    return (
      <>
        <Page type="register">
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
    if (!changesControl(access, control)) return null;
    // A retired control keeps its place in the columns, with the one action it still allows.
    const changes = changesRow(control);
    return (
      <RegisterRowMenu
        label={t("actionsFor1", { value: control.title })}
        items={[
          ...(changes ? [
            { label: t("editControl"), icon: <Pencil size={16} />, onClick: () => setForm(control) },
            { label: t("requestEvidence"), icon: <FilePlus size={16} />, onClick: () => setRequestingEvidence(control) },
          ] : []),
          {
            label: t("openFullRecord"), icon: <ArrowUpRight size={16} />,
            onClick: () => onNavigateSearch(controlRecordSearch(control.id, { from })),
          },
        ]}
      />
    );
  };

  const shown = visibleProperties(route);
  const rowMeta = (control: Control) => [
    shown("owner") && ownerFact(control),
    // Counted as frameworks: a workspace with only SOC 2's categories active has one framework.
    shown("references") && frameworkFact(control, frameworkNames(frameworks).length),
    shown("review") && nextReviewDate(control)
      ? <ReviewFact key="review" control={control} />
      : undefined,
  ].filter((item) => Boolean(item));

  const rowColumns = (control: Control): RowColumn[] => [
    { key: "reason", size: "detail", content: <ControlReason control={control} /> },
    { key: "references", size: "reference", content: (control.requirementRefs?.length ?? 0) > 0
      ? <CodeTags codes={control.requirementRefs!} />
      : frameworkFact(control, frameworkNames(frameworks).length) },
    { key: "owner", size: "person", content: control.owner ? <PersonCell person={control.owner} label={ownerFact(control)} /> : ownerFact(control) },
    {
      key: "review",
      size: "date",
      content: nextReviewDate(control)
        ? <ReviewFact control={control} inColumn />
        : undefined,
    },
    // A place for comments only while a row of the list has one, so no register carries an empty column.
    ...(commentCounts && commentCounts.size > 0
      ? [commentColumn(commentCounts.get(control.id))]
      : []),
  ];

  const columns: TableColumn<Control>[] = [
    {
      key: "title",
      header: t("control"),
      width: proportional(1, { minWidth: 0 }),
      renderCell: (control) => (
        <RowSummary
          title={<MarkedTitle mark={<RowStateMark tone={controlTone(control)} label={controlStateLabel(control)} />}>{titleLink(control)}</MarkedTitle>}
          factsUnderTitle
          meta={<InlineFacts items={[<ControlReason key="reason" control={control} />, ...rowMeta(control)]} />}
          columns={rowColumns(control).filter(({ key }) => key === "reason" || shown(key))}
          statusSize="none"
          // The end slot, not the meta line: a phone cuts that line's end, and an open thread waits on someone.
          date={shown("threads") && commentFact(commentCounts?.get(control.id))}
          menu={rowActions(control) ?? undefined}
        />
      ),
    },
  ];

  const effectiveSort = route.sort ?? DEFAULT_CONTROL_SORT;
  const showToolbar = controls.length > 0 || filtered || filtering || route.page > 1 || Boolean(route.sort);
  const countLabel = filtering || (sections && groupsPending)
    ? t("loadingControls")
    : sections && wholeControls
      ? chosenGroup
        ? t("partOfTotal", { value: formatCount(shownSections![0]!.rows.length), second: formatCount(wholeControls.length) })
        : controlsCountText(wholeControls.length, wholeControls.length, 1, wholeControls.length, false)
      : controlsCountText(controls.length, state.totalCount, route.page, REGISTER_PAGE_SIZE, state.hasMore);
  const secondaryFilterCount = (route.framework ? 1 : 0)
    + (route.owner ? 1 : 0)
    + (route.review ? 1 : 0)
    + (route.applicability ? 1 : 0)
    + (route.retired ? 1 : 0)
    + (route.evidence ? 1 : 0)
    + (route.freshness ? 1 : 0);

  const secondaryFilterControls = (
    <>
      {(frameworkOptions.length > 0 || Boolean(route.framework)) && (
        <Selector
          label={t("framework")}
          isLabelHidden
          options={frameworkOptions.map(({ value, label }) => ({ value, label }))}
          value={frameworkOptions.find((option) => route.framework && option.ids.includes(route.framework))?.value ?? null}
          placeholder={t("framework")}
          hasClear
          onChange={(value) => updateFilters({ framework: parseFrameworkFilter(value) })}
        />
      )}
      <FilterSelector
        isScope={narrow && route.owner === access.memberId}
        label={t("owner")}
        isLabelHidden
        options={ownerOptions}
        value={route.owner ?? null}
        placeholder={t("owner")}
        hasClear
        onChange={(value) => updateFilters({ owner: value ?? undefined })}
      />
      <Selector
        label={t("review")}
        isLabelHidden
        options={REVIEW_FILTER_OPTIONS}
        value={route.review ?? null}
        placeholder={t("review")}
        hasClear
        onChange={(value) => updateFilters({ review: isReviewState(value) ? value : undefined })}
      />
      <Selector
        label={t("evidenceState")}
        isLabelHidden
        options={FRESHNESS_OPTIONS}
        value={route.freshness ?? null}
        placeholder={t("evidence")}
        hasClear
        onChange={(value) => updateFilters({ freshness: isFreshnessState(value) ? value : undefined })}
      />
      <Selector
        label={t("evidenceType")}
        isLabelHidden
        options={evidenceTypeFilterOptions}
        value={route.evidence ?? null}
        placeholder={t("evidenceType")}
        hasClear
        onChange={(value) => updateFilters({ evidence: parseEvidenceTypeValue(value) })}
      />
      <Selector
        label={t("applicability")}
        isLabelHidden
        options={APPLICABILITY_OPTIONS}
        value={route.applicability ?? null}
        placeholder={t("applicability")}
        hasClear
        onChange={(value) => updateFilters({ applicability: isControlApplicability(value) ? value : undefined })}
      />
      <FilterSelector
        label={t("retiredControls")}
        defaultValue="hide"
        isLabelHidden
        options={[{ value: "hide", label: t("retiredNotShown") }, { value: "include", label: t("retiredShown") }]}
        value={route.retired ? "include" : "hide"}
        onChange={(value) => updateFilters({ retired: value === "include" || undefined })}
      />
    </>
  );

  const changeSort = (sort: ControlSort) => updateFilters({ sort: parseControlSort(sort) });
  const sortHeaders = {
    title: sortHeader(effectiveSort, changeSort, t("control"), "title_asc", "title_desc"),
    facts: shown("review") ? [{
      key: "review",
      ...sortHeader(effectiveSort, changeSort, t("nextReview"), "next_review_asc", "next_review_desc"),
    }] : [],
  };
  const factHeaders = [{ key: "reason", label: t("evidenceHealth") }].concat([
    { key: "references", label: t("framework") },
    { key: "owner", label: t("owner") },
    { key: "review", label: t("nextReview") },
  ].filter(({ key }) => shown(key as "owner")));
  const sortControl = (
    <SortMenu
      settings={{
        display: route,
        groupLabel: t("controlHealth"),
        groupingUnavailable: !route.health && Boolean(route.review || route.freshness),
        properties: {
          owner: t("owner"),
          references: t("framework"),
          review: t("nextReview"),
          threads: t("threadProperty"),
        },
        onDisplayChange: (display) => navigateRoute({ ...route, ...display, page: display.grouped === route.grouped ? route.page : 1 }, true),
      }}
      options={SORT_OPTIONS}
      value={effectiveSort}
      onChange={changeSort}
    />
  );

  const clearAction = filtered && controls.length > 0 && (
    <Button label={t("clearFilters")} variant="ghost" icon={<Icon icon="close" />} onClick={clearFilters} />
  );
  // Said on "All" while nothing narrows the list; otherwise the filter row says how many of them show.
  const isWhole = !filtering && state.kind === "ready" && !route.q && secondaryFilterCount === 0 && !(sections && groupsPending);
  const registerSize = isWhole && !chosenGroup ? (wholeControls?.length ?? state.totalCount) : undefined;
  const filterBar = showToolbar ? (
    <FilterBar foldOnNarrow committedSearch={route.q} label={t("filterControls")} count={narrow || registerSize !== undefined ? <VisuallyHidden role="status">{countLabel}</VisuallyHidden> : countLabel} endContent={sortControl}>
      <TextInput
        label={t("searchControls")}
        isLabelHidden
        type="search"
        enterKeyHint="search"
        startIcon="search"
        placeholder={t("searchControls")}
        hasClear
        value={searchBox.draft}
        onChange={searchBox.onChange}
        onKeyDown={searchBox.onKeyDown}
      />
      {narrow ? (
        <NarrowFilters activeCount={secondaryFilterCount}>
          {secondaryFilterControls}
          {clearAction}
        </NarrowFilters>
      ) : (
        <>{secondaryFilterControls}{clearAction}</>
      )}
    </FilterBar>
  ) : undefined;

  const scope = route.owner === access.memberId ? "yours" : "all";
  const scopeRow = filterBar ? (
    <ViewTabs
      label={t("controlScope")}
      tabs={[
        {
          id: "all", label: t("all"),
          endContent: registerSize === undefined ? undefined : <TabCount value={registerSize} />,
          href: controlsRegisterHref({ ...route, owner: undefined, page: 1, peek: undefined }),
        },
        { id: "yours", label: t("yours"), href: controlsRegisterHref({ ...route, owner: access.memberId, page: 1, peek: undefined }) },
      ]}
      currentId={scope}
      onSelect={(id) => updateFilters({ owner: id === "yours" ? access.memberId : undefined })}
      end={filterBar}
    />
  ) : undefined;

  const selectionToolbar = canBulkActions && !narrow && bulkSelection.state.hasSelection ? (
    <SelectionToolbarFrame
      aria-label={t("bulkControlActions")}
      selection={bulkSelection.state}
      label={t("selectedControls")}
      clearLabel={t("unselectAll")}
      renderSelectionLabel={(count) => bulkSelection.countLabel(count)}
      startContent={(
        <Actions>
          <Button
            label={t("reassignOwner")}
            variant="secondary"
            onClick={openBulkReassign}
          />
          <Button
            label={t("requestEvidence")}
            variant="secondary"
            onClick={openBulkRequestEvidence}
          />
        </Actions>
      )}
    />
  ) : undefined;

  const toolRow = scopeRow || (!isAutoHeight && selectionToolbar) ? (
    <SelectionToolbarSlot
      filterBar={scopeRow}
      selectionToolbar={!isAutoHeight ? selectionToolbar : undefined}
    />
  ) : undefined;

  // The whole answer first: how many controls stand in each state, and one press to see only those.
  // The bar comes and goes with the groups; the tool row under it stays the same, so typing and open menus are kept.
  const toolbar = toolRow ? (
    <ContentStack>
      {sections && (
        <SegmentedBar
          isLead
          tone="solid"
          total={wholeControls!.length}
          segments={sections.map((section) => ({
            key: section.key, label: section.label, count: section.rows.length, variant: SECTION_VARIANTS[section.key],
          }))}
          filter={{
            label: t("showOnly"),
            selected: chosenGroup,
            onSelect: (key) => {
              groupReleased.current = key === null;
              navigateRoute({ ...route, health: sections.find((section) => section.key === key)?.key, peek: undefined }, true);
            },
          }}
        />
      )}
      {toolRow}
    </ContentStack>
  ) : undefined;

  const staleBanner = staleSince ? (
    <PageFailure
      kind="refresh"
      title={t("theListCouldNotBeRefreshed")}
      description={<>{t("showingResultsLoadedAt")} <DateText value={staleSince} withTime />.</>}
      isRetrying={relisting}
      onRetry={() => {
        retryRelist();
        if (remainingPages.isError) void remainingPages.refetch();
      }}
    />
  ) : remainingFailed && route.health ? (
    // Without the later pages there are no groups, so the list is not narrowed to the chosen one.
    <PageFailure kind="refresh" title={t("couldNotLoadControls")} isRetrying={remainingPages.isFetching} onRetry={() => void remainingPages.refetch()} />
  ) : undefined;

  const skippedBanner = skippedNotice ? (
    <Banner
      ref={skippedBannerRef}
      status="info"
      role="status"
      title={skippedNoticeTitle(skippedNotice, CONTROL_NOUN, skippedNotice.change)}
      description={skippedNoticeDescription(skippedNotice.skipped, CONTROL_NOUN, skippedNotice.change)}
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
      hasNavigation: peekIndex >= 0 && listedControls.length > 1,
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
            onUnconfirmed={() => readAfterUnconfirmed(bulkTargets)}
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
            onUnconfirmed={() => readAfterUnconfirmed(bulkEvidenceTargets)}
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

  const noMatch = (
    <OcEmptyState variant="no-results"
      headingLevel={2}
      action={<Button label={t("clearFilters")} variant="secondary" onClick={clearFilters} />}>
      {t("noControlsMatch")}
    </OcEmptyState>
  );

  return (
    <>
      <Page type="register" toolbar={toolbar} notice={notice} overlays={overlays}>
        {(canAdoptStarter || csv.length > 0) && (
          <PageHeaderActions>
            <PageHeaderMenu
              label={t("moreControlRegisterActions")}
              items={[
                ...(canAdoptStarter ? [
                  { label: t("addStarterControls"), onClick: () => onAddStarter("frameworks") },
                  { label: t("importControls"), onClick: () => onAddStarter("import") },
                ] : []),
                ...csv,
              ]}
            />
          </PageHeaderActions>
        )}
        {chosenGroup && shownSections![0]!.rows.length === 0 ? noMatch : sections ? (
          <ContentStack>
            {tablePlugins && <SelectAllRow selectAll={bulkSelection.selectAll} />}
            <RowSections>
              {shownSections!.map((section) => {
                const rows = sectionRows(section);
                const isOpen = openFoldKeys.has(section.foldKey);
                return (
                  <RowSection
                    key={section.key}
                    label={section.label}
                    add={section.key === "excluded" && meets(access, CREATE_CONTROL_REQUIRES) && !verifyingNavigation ? {
                      id: "add-excluded-control",
                      label: t("newExcludedControl"),
                      onClick: () => setForm("excluded"),
                    } : undefined}
                    count={toolbar ? undefined : section.rows.length}
                    isOpen={isOpen}
                    onOpenChange={(open) => (chosenGroup ? setFoldedChoice(open ? null : section.key) : toggleGroup(section.foldKey, open))}
                  >
                    <RegisterTable
                      kind="records"
                      tableRef={(table: HTMLTableElement | null) => {
                        if (table) sectionTables.current.set(section.key, table);
                        else sectionTables.current.delete(section.key);
                        // Focus comes back to the first open group's rows after a bulk action or a dialog.
                        if (table && section.foldKey === firstOpenFoldKey) controlsTableRef.current = table;
                      }}
                      aria-label={section.label}
                      aria-busy={filtering || groupsPending}
                      data={rows}
                      idKey="id"
                      columns={columns}
                      factHeaders={section.foldKey === firstOpenFoldKey ? factHeaders : undefined}
                      factNames={factHeaders}
                      sortHeaders={section.foldKey === firstOpenFoldKey ? sortHeaders : undefined}
                      isOneColumnList
                      plugins={tablePlugins}
                      hasSelectAll={false}
                      recentlySavedRowId={recentlySavedRowId}
                      onRecentlySavedEnd={clearSaved}
                    />
                    {rows.length < section.rows.length && (
                      <Actions isFlush>
                        <ActionLink
                          label={t("showMoreRows", { ns: "shell-home", value: formatCount(section.rows.length - rows.length) })}
                          onClick={() => {
                            focusAfterShowAll.current = section.key;
                            setShownInFull((current) => new Set(current).add(section.key));
                          }}
                        />
                      </Actions>
                    )}
                  </RowSection>
                );
              })}
            </RowSections>
            {isAutoHeight && selectionToolbar}
          </ContentStack>
        ) : controls.length > 0 ? (
          <ContentStack>
            <RegisterTable
              kind="records"
              tableRef={controlsTableRef}
              aria-label={t("controlDefinitions")}
              aria-busy={filtering}
              data={controls}
              idKey="id"
              columns={columns}
              factHeaders={factHeaders}
              sortHeaders={sortHeaders}
              isOneColumnList
              plugins={tablePlugins}
              recentlySavedRowId={recentlySavedRowId}
              onRecentlySavedEnd={clearSaved}
              pagination={(totalPages > 1 || route.page > 1) ? (
                <Pager
                  label={t("controlsPages")}
                  page={route.page}
                  pageSize={REGISTER_PAGE_SIZE}
                  totalItems={Math.max(state.totalCount, (route.page - 1) * REGISTER_PAGE_SIZE + controls.length)}
                  itemCount={controls.length}
                  hasMore={state.hasMore}
                  isDisabled={filtering}
                  getPageHref={(target) => controlsRegisterHref({ ...route, page: target, peek: undefined })}
                />
              ) : undefined}
            />
            {isAutoHeight && selectionToolbar}
          </ContentStack>
        ) : route.page > 1 ? (
          <EmptyState
            title={t("noControlsOnThisPage")}
            headingLevel={2}
            description={t("theControlsChangedSinceThisPageWasRead")}
            actions={<ActionLink href={controlsRegisterHref({ ...route, page: 1, peek: undefined })} label={t("goToTheFirstPage")} />}
          />
        ) : filtered ? noMatch : !form ? (
          <EmptyState
            title={t("noControlsYet")}
            headingLevel={2}
            description={t("startFromAReviewedSetMappedToYour")}
            actions={canAdoptStarter
              ? <Button label={t("addStarterControls")} variant="secondary" onClick={(event) => { event.currentTarget.focus(); onAddStarter("frameworks"); }} />
              : undefined}
          />
        ) : null}
      </Page>
      {formDrawer}
    </>
  );
}
