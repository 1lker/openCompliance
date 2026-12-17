import { useTranslation } from "react-i18next";
import { formatInlineCount, translate } from "../i18n/controlsFrameworks";
import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { packListName } from "./frameworkFamilies";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { Link } from "@astryxdesign/core/Link";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Selector } from "@astryxdesign/core/Selector";
import { pixel } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { TreeList, type TreeListItemData } from "@astryxdesign/core/TreeList";
import { RequirementOutline } from "../ui/layout/RequirementOutline";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState, type ReactNode } from "react";
import type { WorkspaceAccess } from "../api";
import { ApiError } from "../shared/apiError";
import { CheckTimestamp } from "../WorkspaceOverview";
import { WorkspacePending } from "../WorkspaceFeedback";
import RequirementConnectors from "../connector-coverage/RequirementConnectors";
import ControlPeekById from "../controls/ControlPeekById";
import LinkPolicyDrawer from "../controls/LinkPolicyDrawer";
import { controlRecordHref, type ControlTab } from "../controls/links";
import { policyRecordHref } from "../policies/policyRoute";
import MapControlDrawer, { type MapStart } from "./MapControlDrawer";
import { PackLicenceDrawer, PackLicenceTrigger } from "./PackLicence";
import RequirementControlTests from "./RequirementControlTests";
import RequirementCrosswalks from "./RequirementCrosswalks";
import RequirementLevels from "./RequirementLevels";
import {
  REQUIREMENT_FACETS,
  deriveRequirementFacets,
  matchesFacetFilters,
  resolveFacetFilters,
  type RequirementFacetFilters,
  type RequirementFacetKey,
} from "./requirementDetails";
import { formatPackEdition, OriginLabel, packHref, packSearch, parseGapFilter, type GapFilter, type PackSearchFilters } from "./pack-display";
import { readGaps, type GapView as Gaps, type MappedControl, type PackKey, type Requirement } from "./transport";
import { isScopeFailure, useFrameworkResource } from "./useFrameworkPacks";
import { invalidatePackReads, readinessQuery } from "./queries";
import { EvidencePeriods, MissingList, MissingListSkeleton, ReadinessSummary, type MissingPart } from "./Readiness";
import { ReadinessText } from "../ui/status/ReadinessText";
import { DocumentsNotCollectedText } from "../ui/status/DocumentsNotCollectedText";
import { FreshnessText } from "../ui/status/FreshnessText";
import { PinnedChecksText } from "../ui/status/PinnedChecksText";
import { StatusMark } from "../ui/status/StatusMark";
import { COMPACT_MEDIA_QUERY, isAutoHeightViewportNow, useIsNarrow } from "../ui/breakpoints";
import { setElementScrollTop } from "../ui/scrollRestore";
import { DateText } from "../ui/DateText";
import { useDebouncedSearch } from "../ui/forms/useDebouncedSearch";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import {
  ContentStack,
  DividerRows,
  Facts,
  FilterBar,
  InlineFacts,
  Page,
  PageFailure,
  Region,
  RegisterTable,
  RequirementCode,
  RowHoverActions,
  RowWithAction,
  SplitView,
  TightStack,
} from "../ui/layout";
import { RecordNotFound } from "../ui/states";
import { Person, PersonFact, personName, personStatus } from "../ui/Person";
import { isPlainLinkClick } from "../ui/plainLinkClick";
import { TextLink } from "../ui/layout/TextLink";
import { CoverageText } from "../ui/status/CoverageText";
import PolicyStatus, { InForceNote } from "../policies/PolicyStatus";
import { useActionToast } from "../ui/feedback";
import { hrefForViewSearch, workspaceHref } from "../routes/paths";
import { PageUnavailable } from "../routes/ViewUnavailable";
import { findWorkspaceScrollContainers } from "../routes/scrollRestoration";
import { useOwnPageHeader } from "../routes/workspaceRouteContext";
import { useRecordTitle } from "../ui/documentTitle";
import { libraryQuery } from "../starter-controls/queries";
import type { StarterOpenTarget } from "../starter-controls/starterRoute";
import { libraryPackKey } from "../starter-controls/transport";
import { ADOPT_STARTER_CONTROLS_REQUIRES, lacksViewCapability, meets } from "../workspace-session/capabilities";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";

const PEEK_CONTROL_PREFIX = "control:";

/** The tree's Status menu; with no status chosen every requirement shows. */
const STATUS_OPTIONS: { value: Exclude<GapFilter, "all">; label: string }[] = [
  { value: "no_control", get label() { return translate("noControl"); } },
  { value: "mapped", get label() { return translate("mapped"); } },
];

const EMPTY_LINKED_POLICIES: ReadonlySet<string> = new Set();

function withSectionAndPeek(rawSearch: string, section?: string, peekControlId?: string): string {
  const next = new URLSearchParams(rawSearch);
  if (section && !next.has("section")) next.set("section", section);
  if (peekControlId) next.set("peek", `${PEEK_CONTROL_PREFIX}${peekControlId}`);
  return `?${next}`;
}

/** Concise blocker hint beside `Not met` on a requirement tree row. */
function treeNotMetDetail(requirement: Requirement): string {
  const controls = requirement.controls;
  const countLabel = translate("controlCount", { count: controls.length, value: formatInlineCount(controls.length) });
  const applicable = controls.filter((control) => control.applicability !== "excluded");
  if (applicable.length === 0) return countLabel;
  if (applicable.some((control) => control.evidence?.evidenceNotDefined)) return translate("evidenceNotDefined");
  if (applicable.some((control) => {
    const checks = control.evidence?.checks;
    return checks && (checks.failed > 0 || checks.insufficientEvidence > 0 || checks.notReported > 0);
  })) return translate("checkFailing");
  if (applicable.some((control) => (control.evidence?.documentsNotCollected ?? 0) > 0)) return translate("missingDocs");
  if (applicable.some((control) => control.evidence?.freshness.state === "never_provided" || control.evidence?.freshness.state === "stale")) {
    return translate("noCurrentEvidence");
  }
  return countLabel;
}

/** The element that scrolls the page: the shell below 640 px wide or tall, the page's own content above. */
function pageScroller(): HTMLElement | null {
  const { shell, page } = findWorkspaceScrollContainers();
  return isAutoHeightViewportNow() ? shell : page;
}

/** True when a non-section requirement matches the active state, metadata facet, and search filters. */
function matchesFilter(
  requirement: Pick<Requirement, "identifier" | "title" | "state" | "details">,
  filters: PackSearchFilters,
): boolean {
  if (requirement.state === "section") return false;
  const state = filters.state ?? "all";
  if (state !== "all" && requirement.state !== state) return false;
  if (!matchesFacetFilters(requirement, filters)) return false;
  const needle = (filters.q ?? "").trim().toLowerCase();
  return !needle || `${requirement.identifier} ${requirement.title}`.toLowerCase().includes(needle);
}

/**
 * The requirements that match the active filters and search, and every node to keep in the tree: the
 * matches and their ancestors. An ancestor may itself be a requirement that does not match.
 */
function visibleIdentifiers(requirements: Requirement[], filters: PackSearchFilters) {
  const byId = new Map(requirements.map((requirement) => [requirement.identifier, requirement]));
  const keep = new Set<string>();
  const matched = new Set<string>();
  for (const requirement of requirements) {
    if (!matchesFilter(requirement, filters)) continue;
    matched.add(requirement.identifier);
    let current: Requirement | undefined = requirement;
    while (current && !keep.has(current.identifier)) {
      keep.add(current.identifier);
      current = current.parent ? byId.get(current.parent) : undefined;
    }
  }
  return { keep, matches: matched.size };
}

/** True when a currently selected requirement (or section) still belongs to the filtered requirement tree. */
function requirementMatches(requirements: Requirement[], id: string | null, filters: PackSearchFilters): boolean {
  if (!id) return false;
  return visibleIdentifiers(requirements, filters).keep.has(id);
}

/** Ancestor sections/requirements of `selected` from root down to its immediate parent, cycle-guarded. */
function requirementAncestors(requirements: Requirement[], selected: Requirement): Requirement[] {
  const byId = new Map(requirements.map((item) => [item.identifier, item]));
  const chain: Requirement[] = [];
  const seen = new Set<string>([selected.identifier]);
  let current = selected.parent ? byId.get(selected.parent) : undefined;
  while (current && !seen.has(current.identifier)) {
    seen.add(current.identifier);
    chain.push(current);
    current = current.parent ? byId.get(current.parent) : undefined;
  }
  return chain.reverse();
}

/** Below 768 px a judged requirement shows only its readiness; its mapped controls are one tap away. */
function buildTree(requirements: Requirement[], keep: Set<string>, selected: string | null, open: (id: string) => void, narrow: boolean) {
  const children = new Map<string | null, Requirement[]>();
  for (const requirement of requirements) {
    if (!keep.has(requirement.identifier)) continue;
    const siblings = children.get(requirement.parent ?? null) ?? [];
    siblings.push(requirement);
    children.set(requirement.parent ?? null, siblings);
  }
  const node = (requirement: Requirement): TreeListItemData & Record<string, unknown> => {
    const nested = children.get(requirement.identifier);
    const controlCount = requirement.controls.length;
    const controlCountLabel = translate("controlCount", { count: controlCount, value: formatInlineCount(controlCount) });
    const status = requirement.state === "no_control"
      ? <CoverageText coverage="no_control" />
      : requirement.state === "mapped" && requirement.readiness
        ? (
          <ReadinessText
            state={requirement.readiness}
            detail={narrow ? undefined : (
              <Text as="span" hasTabularNumbers>
                {requirement.readiness === "not_met" ? treeNotMetDetail(requirement) : controlCountLabel}
              </Text>
            )}
          />
        )
        : requirement.state === "mapped"
          ? <Text type="supporting" hasTabularNumbers>{controlCountLabel}</Text>
          : undefined;
    return {
      id: requirement.identifier,
      code: requirement.identifier,
      title: requirement.title,
      status,
      onOpen: () => open(requirement.identifier),
      label: status ? (
        <TightStack>
          <Text><RequirementCode>{requirement.identifier}</RequirementCode> {requirement.title}</Text>
          {status}
        </TightStack>
      ) : (
        <Text><RequirementCode>{requirement.identifier}</RequirementCode> {requirement.title}</Text>
      ),
      isSelected: requirement.identifier === selected,
      isExpanded: true,
      onClick: () => open(requirement.identifier),
      ...(nested ? { children: nested.map(node) } : {}),
    };
  };
  return (children.get(null) ?? []).map(node);
}

/**
 * A mapped control's evidence today: its freshness, the required documents not collected, then its pinned checks,
 * the worst outcome first. An excluded control is not judged, so it shows none.
 */
function ControlEvidenceText({ control }: { control: MappedControl }) {
  const { t } = useTranslation("controls-frameworks");
  const { evidence } = control;
  if (!evidence || control.applicability === "excluded") return <Text type="supporting" color="secondary">{t("notCounted")}</Text>;
  const freshness = evidence.evidenceNotDefined
    ? <StatusMark form="attention" label={t("evidenceNotDefined")} />
    : <FreshnessText state={evidence.freshness.state} date={evidence.freshness.date} />;
  const documents = <DocumentsNotCollectedText count={evidence.documentsNotCollected} />;
  const checks = <PinnedChecksText {...evidence.checks} />;
  return <TightStack>{freshness}{documents}{checks}</TightStack>;
}

/** Compact single-line meta items for a mapped control row: owner, applicability, then evidence state. */
function mappedControlMetaItems(control: MappedControl): ReactNode[] {
  const items: ReactNode[] = [
    control.owner ? personName(control.owner) : <PersonFact key="owner" person={null} />,
    personStatus(control.owner),
    control.applicability === "excluded" && translate("excluded"),
  ];
  const { evidence } = control;
  if (!evidence || control.applicability === "excluded") {
    items.push(translate("notCounted"));
    return items;
  }
  items.push(
    evidence.evidenceNotDefined
      ? <StatusMark key="freshness" form="attention" label={translate("evidenceNotDefined")} size="supporting" />
      : <FreshnessText key="freshness" state={evidence.freshness.state} date={evidence.freshness.date} size="supporting" />,
  );
  if (evidence.documentsNotCollected > 0) {
    items.push(<DocumentsNotCollectedText key="documents" count={evidence.documentsNotCollected} size="supporting" />);
  }
  const pinned = evidence.checks.passed
    + evidence.checks.failed
    + evidence.checks.insufficientEvidence
    + evidence.checks.notReported;
  if (pinned > 0) {
    items.push(<PinnedChecksText key="checks" {...evidence.checks} />);
  }
  return items;
}

function MappedControls({ requirement, canOpenControls, narrow, peekedControlId, onMap, onOpenControl }: {
  requirement: Requirement;
  canOpenControls: boolean;
  narrow: boolean;
  peekedControlId?: string;
  onMap?: () => void;
  onOpenControl: (controlId: string) => void;
}) {
  const { t } = useTranslation("controls-frameworks");
  const rows = requirement.controls.map((control) => ({ ...control }));
  const mapAction = onMap && (
    <Button label={t("mapControl")} variant="secondary" onClick={onMap} />
  );
  const controlLink = (control: MappedControl) => canOpenControls ? (
    <Link
      href={controlRecordHref(control.controlId)}
      color="inherit"
      aria-current={!narrow && peekedControlId === control.controlId ? "true" : undefined}
      onClick={!narrow ? (event) => {
        if (!isPlainLinkClick(event)) return;
        event.preventDefault();
        onOpenControl(control.controlId);
      } : undefined}
    >
      {control.title}
    </Link>
  ) : (
    <Text as="span" dir="auto">{control.title}</Text>
  );
  return (
    <Region title={t("mappedControls")} level={3} headingId="framework-mapped-heading" actions={mapAction}>
      <RegisterTable<MappedControl>
        kind="records"
        aria-labelledby="framework-mapped-heading"
        data={rows}
        idKey="controlId"
        emptyState={<EmptyState title={t("noControlMapped")} isCompact headingLevel={3}
          description={(requirement.retiredControlCount ?? 0) > 0
            ? ((requirement.retiredControlCount ?? 0) === 1
              ? t("thePreviouslyMappedControlWasRetiredMapAn")
              : t("all1PreviouslyMappedControlsWereRetiredMap", { value: formatInlineCount(requirement.retiredControlCount ?? 0) }))
            : requirement.notAdopted.length > 0
              ? t("notAdoptedFromTheStarterSet1Map", { value: requirement.notAdopted.map((entry) => entry.title).join(", ") })
              : t("mapAControlToCoverThisRequirement")} />}
        columns={[
          {
            key: "title", header: t("control"),
            renderCell: (control) => (
              <TightStack>
                {controlLink(control)}
                {control.applicability === "excluded" && <Text type="supporting">{t("excluded")}</Text>}
              </TightStack>
            ),
          },
          { key: "owner", header: t("owner"), renderCell: (control) => <Person person={control.owner ?? null} inline /> },
          { key: "evidence", header: t("evidence"), renderCell: (control) => <ControlEvidenceText control={control} /> },
        ]}
        narrowColumns={[
          {
            key: "title", header: t("control"),
            renderCell: (control) => (
              <TightStack>
                <Text>{controlLink(control)}</Text>
                <InlineFacts items={mappedControlMetaItems(control)} />
              </TightStack>
            ),
          },
        ]}
      />
    </Region>
  );
}

/** Policies linked to the controls mapped to a requirement. */
function RequirementPolicies({ requirement }: { requirement: Requirement }) {
  const { t } = useTranslation("controls-frameworks");
  const { policies } = requirement;
  return (
    <Region title={t("linkedPolicies")} level={3} headingId="framework-policies-heading">
      {policies.length === 0 ? (
        <Text color="secondary">{t("noPolicyIsLinkedToTheControlsMapped")} <TextLink href={workspaceHref("policies")} color="inherit" type="inherit">{t("linkOneFromPolicies")}</TextLink></Text>
      ) : (
        <DividerRows aria-label={t("linkedPolicies")}>
          {policies.map((policy) => (
            <TightStack key={policy.policyId}>
              <Text weight="semibold" dir="auto">
                <Link href={policyRecordHref(policy.policyId)} color="inherit">{policy.title}</Link>
              </Text>
              <PolicyStatus state={policy.state} revision={policy.currentRevision} />
              <InForceNote policy={policy} />
            </TightStack>
          ))}
        </DividerRows>
      )}
    </Region>
  );
}

export default function GapView({ access, pack, requirement, missing, period, search = "", section, sectionTitle, packOverviewHref, onNavigateSearch, onAccessChange, onAddStarter, additions }: {
  access: WorkspaceAccess;
  pack: PackKey;
  requirement: string | null;
  /** The readiness part whose missing items are listed in place of the requirements. */
  missing?: MissingPart;
  /** The closed audit period whose last day the readiness is read as of; today's without one. */
  period: string | null;
  /** Current Frameworks view search string, carrying the gap view's `state` filter and `q` search query. */
  search?: string;
  /** Optional framework section query param preserved on requirement navigation links (e.g. `"requirements"` on ISO 27001). */
  section?: string;
  /** The framework section's name, used as the page title in place of the framework's (e.g. `"Requirements"` on ISO 27001). */
  sectionTitle?: string;
  /** Optional href for the framework overview crumb when hosted inside an inner-nav workspace (e.g. ISO 27001). */
  packOverviewHref?: string;
  onNavigateSearch: (nextSearch: string, options?: NavigateSearchOptions) => void;
  onAccessChange: (error?: ApiError) => void;
  /** Opens the starter controls flow with this framework chosen. */
  onAddStarter: (target?: StarterOpenTarget) => void;
  /** Changes when the starter flow added controls, so the requirements are read again behind the open view. */
  additions: number;
}) {
  const { t } = useTranslation("controls-frameworks");
  const read = useCallback((signal: AbortSignal) => readGaps(access, pack, signal), [access, pack.origin, pack.framework, pack.edition, additions]);
  const gaps = useFrameworkResource<Gaps>(read, onAccessChange);
  const queryClient = useQueryClient();
  const canAdoptStarter = meets(access, ADOPT_STARTER_CONTROLS_REQUIRES);
  const starterLibrary = useQuery({
    ...libraryQuery(access),
    enabled: canAdoptStarter && pack.origin === "shipped",
    retry: false,
    meta: { shellBackground: true },
  });
  const packUpdates = useMemo(() => {
    const targetKey = libraryPackKey(pack);
    return (starterLibrary.data?.mappingUpdates ?? []).filter((update) =>
      update.requirements.some((req) => libraryPackKey(req) === targetKey),
    );
  }, [pack, starterLibrary.data]);
  const readiness = useQuery(readinessQuery(access, pack, period));
  // A mapping and the controls the starter flow added change this framework's figure and the list's figures.
  const readAgain = useCallback(() => {
    void invalidatePackReads(queryClient, access, pack);
  }, [queryClient, access, pack.origin, pack.framework, pack.edition]);
  const seenAdditions = useRef(additions);
  useEffect(() => {
    if (additions === seenAdditions.current) return;
    seenAdditions.current = additions;
    readAgain();
  }, [additions, readAgain]);
  const toast = useActionToast();
  const narrow = useIsNarrow();
  const canOpenControls = !lacksViewCapability(access, "controls");
  const searchParams = useMemo(() => new URLSearchParams(search), [search]);
  const filter = parseGapFilter(searchParams.get("state"));
  const query = searchParams.get("q") ?? "";
  const rawPeek = searchParams.get("peek") ?? "";
  const peekedControlId = rawPeek.startsWith(PEEK_CONTROL_PREFIX) ? rawPeek.slice(PEEK_CONTROL_PREFIX.length) : undefined;
  const rawFacets: RequirementFacetFilters = useMemo(() => {
    const parsed: RequirementFacetFilters = {};
    for (const key of REQUIREMENT_FACETS) {
      const value = searchParams.get(key);
      if (value) parsed[key] = value;
    }
    return parsed;
  }, [searchParams]);
  const [mapOpen, setMapOpen] = useState(false);
  const [licenceOpen, setLicenceOpen] = useState(false);
  const [mapStart, setMapStart] = useState<MapStart>({ requirement: null, controlId: null });
  const [peekTab, setPeekTab] = useState<ControlTab | undefined>();
  const [peekRevision, setPeekRevision] = useState<number | undefined>();
  const [linkingPolicyControlId, setLinkingPolicyControlId] = useState<string | undefined>();
  const [isSplitCollapsed, setIsSplitCollapsed] = useState(
    () => typeof window !== "undefined" && typeof window.matchMedia === "function" && window.matchMedia(COMPACT_MEDIA_QUERY).matches,
  );
  const detailHeading = useRef<HTMLHeadingElement>(null);
  const lastRequirement = useRef<string | null>(null);
  const savedTreeScroll = useRef<number | null>(null);

  const view = gaps.data?.value;
  const requirements = view?.requirements ?? [];
  const facets = useMemo(() => deriveRequirementFacets(requirements), [requirements, t]);
  const activeFacets = useMemo(() => resolveFacetFilters(rawFacets, facets), [rawFacets, facets]);
  const filters: PackSearchFilters = useMemo(
    () => ({ state: filter, q: query, ...activeFacets }),
    [filter, query, activeFacets],
  );

  const { keep, matches: shown } = useMemo(
    () => visibleIdentifiers(requirements, filters),
    [requirements, filters],
  );
  const selected = useMemo(() => {
    if (!requirement || !keep.has(requirement)) return undefined;
    return requirements.find((item) => item.identifier === requirement);
  }, [requirements, requirement, keep]);
  const selectedId = selected?.identifier ?? null;

  const buildRequirementSearch = useCallback(
    (
      nextRequirement?: string,
      nextMissing?: string,
      nextPeriod: string | null = period,
      nextFilters: PackSearchFilters = filters,
      nextPeekControlId?: string,
    ) => withSectionAndPeek(packSearch(pack, nextRequirement, nextMissing, nextPeriod, nextFilters), section, nextPeekControlId),
    [pack, period, filters, section],
  );
  const buildRequirementHref = useCallback(
    (
      nextRequirement?: string,
      nextMissing?: string,
      nextPeriod: string | null = period,
      nextFilters: PackSearchFilters = filters,
    ) => hrefForViewSearch(buildRequirementSearch(nextRequirement, nextMissing, nextPeriod, nextFilters)),
    [buildRequirementSearch, period, filters],
  );

  const open = useCallback((id: string | null) => {
    if (isSplitCollapsed && id !== null && !selectedId) {
      savedTreeScroll.current = pageScroller()?.scrollTop ?? 0;
    }
    onNavigateSearch(buildRequirementSearch(id ?? undefined, undefined, period, filters));
  }, [buildRequirementSearch, filters, isSplitCollapsed, onNavigateSearch, period, selectedId]);
  const openControlPeek = useCallback((controlId: string, options?: { tab?: ControlTab; revision?: number }) => {
    setPeekTab(options?.tab);
    setPeekRevision(options?.revision);
    onNavigateSearch(
      buildRequirementSearch(selectedId ?? undefined, missing, period, filters, controlId),
      { replace: Boolean(peekedControlId), settled: true },
    );
  }, [buildRequirementSearch, filters, missing, onNavigateSearch, peekedControlId, period, selectedId]);
  const closeControlPeek = useCallback(() => {
    setPeekTab(undefined);
    setPeekRevision(undefined);
    onNavigateSearch(
      buildRequirementSearch(selectedId ?? undefined, missing, period, filters),
      { unwindPeek: true, settled: true },
    );
  }, [buildRequirementSearch, filters, missing, onNavigateSearch, period, selectedId]);
  const readOn = useCallback((next: string | null) => {
    onNavigateSearch(buildRequirementSearch(selectedId ?? undefined, missing, next, filters));
  }, [buildRequirementSearch, filters, missing, onNavigateSearch, selectedId]);
  const updateFilters = useCallback((patch: Partial<PackSearchFilters>) => {
    const nextFilters: PackSearchFilters = { ...filters, ...patch };
    const nextRequirement = requirementMatches(requirements, requirement, nextFilters)
      ? requirement ?? undefined
      : undefined;
    onNavigateSearch(
      buildRequirementSearch(nextRequirement, undefined, period, nextFilters),
      { replace: true, settled: true },
    );
  }, [buildRequirementSearch, filters, onNavigateSearch, period, requirement, requirements]);
  const commitQuery = useCallback((nextQuery: string) => {
    updateFilters({ q: nextQuery });
  }, [updateFilters]);
  const searchField = useDebouncedSearch(query, commitQuery);
  const updateFacet = useCallback((key: RequirementFacetKey, value: string | undefined) => {
    const q = searchField.takeCommittedDraft();
    const patch: Partial<PackSearchFilters> = { q };
    patch[key] = value;
    updateFilters(patch);
  }, [searchField, updateFilters]);
  const clearFilters = useCallback(() => {
    searchField.reset("");
    const empty: PackSearchFilters = { state: "all", q: "" };
    const nextRequirement = requirementMatches(requirements, requirement, empty)
      ? requirement ?? undefined
      : undefined;
    onNavigateSearch(
      buildRequirementSearch(nextRequirement, undefined, period, empty),
      { replace: true, settled: true },
    );
  }, [buildRequirementSearch, onNavigateSearch, period, requirement, requirements, searchField]);

  // Drop a requirement from the URL once loaded data confirms it is not in the filtered requirement tree.
  useEffect(() => {
    if (gaps.status !== "ready" || !view || missing || !requirement || selected) return;
    onNavigateSearch(buildRequirementSearch(undefined, undefined, period, filters), { replace: true, settled: true });
  }, [gaps.status, view, missing, requirement, selected, buildRequirementSearch, onNavigateSearch, period, filters]);

  const detailShown = Boolean(selected) && !missing;
  const isCollapsedDetail = isSplitCollapsed && detailShown;

  // On desktop deep-links, reveal the selected requirement in both tree and detail and focus its heading;
  // when collapsed (below 1024 px or beside an inner sidebar), scroll to top and restore focus on return.
  useLayoutEffect(() => {
    if (!isSplitCollapsed) {
      if (detailShown && selectedId && selectedId !== lastRequirement.current) {
        const wasEmpty = lastRequirement.current === null;
        lastRequirement.current = selectedId;
        if (!document.querySelector("dialog[open]")) {
          const treeNode = document.querySelector<HTMLElement>(`[data-tree-id="${CSS.escape(selectedId)}"]`);
          treeNode?.scrollIntoView({ block: "nearest" });
          if (wasEmpty) {
            detailHeading.current?.scrollIntoView({ block: "nearest" });
            const active = document.activeElement;
            if (!active || active === document.body || active === document.documentElement) {
              detailHeading.current?.focus({ preventScroll: true });
            }
          }
        }
      } else if (!detailShown) {
        lastRequirement.current = null;
      }
      return;
    }
    if (detailShown && selectedId !== lastRequirement.current) {
      lastRequirement.current = selectedId;
      if (!document.querySelector("dialog[open]")) {
        setElementScrollTop(pageScroller(), 0);
        detailHeading.current?.focus({ preventScroll: true });
      }
    } else if (!detailShown && lastRequirement.current) {
      const returnId = lastRequirement.current;
      lastRequirement.current = null;
      const restoredScroll = savedTreeScroll.current !== null;
      if (restoredScroll) {
        setElementScrollTop(pageScroller(), savedTreeScroll.current!);
        savedTreeScroll.current = null;
      }
      if (!document.querySelector("dialog[open]")) {
        const node = document.querySelector<HTMLElement>(`[data-tree-id="${CSS.escape(returnId)}"]`);
        if (node) {
          node.focus({ preventScroll: true });
          // A deep link opened the requirement without a tree scroll to return to: bring its tree item into view.
          // It waits a frame, after the navigation has set the page's own scroll.
          if (!restoredScroll) window.requestAnimationFrame(() => node.scrollIntoView({ block: "center" }));
        } else {
          // Its group is closed, so the item is not drawn: focus the page title rather than leaving focus nowhere.
          const title = document.querySelector<HTMLElement>("main h1");
          if (title) {
            if (!title.hasAttribute("tabindex")) title.tabIndex = -1;
            title.focus({ preventScroll: true });
          }
        }
      }
    }
  }, [isSplitCollapsed, selectedId, detailShown]);

  const tree = useMemo(() => buildTree(requirements, keep, selectedId, open, narrow), [requirements, keep, selectedId, open, narrow, t]);
  useRecordTitle(gaps.notFound ? t("frameworkNotFound") : view && [selected ? `${selected.identifier} ${selected.title}` : sectionTitle, packListName(view.pack)]
    .filter(Boolean).join(" · "));

  const readinessFailure = readiness.error;
  // A period that is not a closed audit period of this framework leaves the page as it is and offers today's figure.
  const periodUnavailable = period !== null && readinessFailure instanceof ApiError
    && (readinessFailure.status === 400 || (readinessFailure.status === 404 && readinessFailure.code === "audit_period_unavailable"));
  const readinessUnavailable = readinessFailure !== null && !periodUnavailable && isScopeFailure(readinessFailure);
  const readinessInactive = readinessFailure instanceof ApiError && readinessFailure.status === 409
    && readinessFailure.code === "pack_inactive";

  const ownsHeader = gaps.status !== "unavailable" && !readinessUnavailable && Boolean(view) && !readinessInactive;
  useOwnPageHeader(ownsHeader);

  if (gaps.status === "unavailable" || readinessUnavailable) {
    return (
      <Page type="register">
        {gaps.notFound || (readinessUnavailable && readinessFailure instanceof ApiError && readinessFailure.status === 404)
          ? <RecordNotFound title={t("frameworkNotFound")} back={{ href: workspaceHref("frameworks"), label: t("backToFrameworks") }} />
          : <PageUnavailable back={{ href: workspaceHref("frameworks"), label: t("backToFrameworks") }} />}
      </Page>
    );
  }
  if (!view || readinessInactive) {
    if ((gaps.status === "error" && gaps.failureCode === "pack_inactive") || readinessInactive) {
      return (
        <Page type="register">
          <EmptyState title={t("frameworkNotActive")} headingLevel={2}
            description={t("activateThisFrameworkFromTheFrameworksListTo")}
            actions={<Button label={t("allFrameworks")} variant="secondary" href={workspaceHref("frameworks")} />} />
        </Page>
      );
    }
    return gaps.status === "error" ? (
      <Page type="register">
        <PageFailure
          kind="load"
          headingLevel={2}
          title={t("couldNotLoadRequirements")}
          onRetry={() => void gaps.load()}
        />
      </Page>
    ) : <WorkspacePending view="frameworks" />;
  }

  const ancestors = selected ? requirementAncestors(requirements, selected) : [];
  const total = view.counts.noControl + view.counts.mapped;
  const startMapping = (start: MapStart) => { setMapStart(start); setMapOpen(true); };

  const readinessFailed = readiness.isError && !periodUnavailable;
  // Another period's reading stands in only for its period list while this one is read; its figure is never shown.
  // A period that is not available withdraws the last reading of it, its periods and its lists.
  const reading = readiness.isPlaceholderData || periodUnavailable ? undefined : readiness.data;
  const periods = periodUnavailable ? [] : readiness.data?.periods ?? [];
  // The requirements and a requirement's detail are judged today, also while a closed audit period is read above.
  const judgedTodayText = reading?.period ? (
    <>{t("judgedTodayNotAsOf")} <DateText value={reading.readiness.judgedOn} />.</>
  ) : undefined;
  // Refreshes that failed while the last result stays on screen share the page's one banner (DESIGN.md 4.5).
  const staleRequirements = gaps.status === "error";
  const staleReadiness = readinessFailed && reading !== undefined;
  const staleWhen = (
    <>
      {staleRequirements && <>{t("resultsLoaded")} <CheckTimestamp value={gaps.data!.loadedAt.toISOString()} /></>}
      {staleRequirements && staleReadiness && t("and")}
      {staleReadiness && reading && (reading.period
        ? <>{t("readinessAsOf")} <DateText value={reading.readiness.judgedOn} />{t("loaded")} <DateText value={reading.readiness.asOf} withTime /></>
        : <>{t("readinessAsOf")} <DateText value={reading.readiness.asOf} withTime /></>)}
    </>
  );
  // A missing list waits for the readiness it lists in its own skeleton; if the readiness cannot be read, the tree shows.
  const missingList = !missing ? undefined
    : reading ? (
      <MissingList
        pack={pack}
        part={missing}
        readiness={reading.readiness}
        requirements={requirements}
        canOpenControls={canOpenControls}
        peekedControlId={!narrow ? peekedControlId : undefined}
        onClose={() => open(null)}
        onOpenControl={canOpenControls && !narrow ? openControlPeek : undefined}
        onMapRequirement={view.superseded ? undefined : (identifier) => startMapping({ requirement: identifier, controlId: null })}
        onLinkPolicy={(controlId) => setLinkingPolicyControlId(controlId)}
        onAddStarter={view.superseded ? undefined : onAddStarter}
      />
    )
      : readiness.isPending || readiness.isPlaceholderData ? <MissingListSkeleton part={missing} />
        : undefined;

  // Show Map control once per screen state: in the page header until a mappable requirement detail provides it beside Mapped controls.
  const showHeaderMapControl = !detailShown || selected?.state === "section";
  const headerPrimary = !view.superseded && showHeaderMapControl ? (
    <Button label={t("mapControl")} variant="primary"
      onClick={() => startMapping({ requirement: selected && selected.state !== "section" ? selected.identifier : null, controlId: null })} />
  ) : undefined;
  const headerSecondary = !view.superseded && view.counts.noControl > 0 ? (
    <Button label={t("addStarterControls")} variant="secondary"
      onClick={(event) => { event.currentTarget.focus(); onAddStarter(); }} />
  ) : undefined;

  const requirementsHref = buildRequirementHref(undefined, undefined, period, filters);
  const overviewHref = packOverviewHref ?? packHref(pack);
  // A framework with sections names its overview and its requirements section; one without sections lists its
  // requirements on its own page, so its name leads back to them.
  const packCrumbs = sectionTitle ? [
    <BreadcrumbItem key="pack" href={overviewHref}>{packListName(view.pack)}</BreadcrumbItem>,
    <BreadcrumbItem key="section" href={requirementsHref}>{sectionTitle}</BreadcrumbItem>,
  ] : [
    <BreadcrumbItem key="pack" href={requirementsHref}>{packListName(view.pack)}</BreadcrumbItem>,
  ];
  const breadcrumbs = selected && !missingList ? (
    <Breadcrumbs label={t("frameworkNavigation")}>
      <BreadcrumbItem href={workspaceHref("frameworks")}>{t("frameworks")}</BreadcrumbItem>
      {packCrumbs}
      {ancestors.map((ancestor) => (
        <BreadcrumbItem key={ancestor.identifier} href={buildRequirementHref(ancestor.identifier, undefined, period, filters)}>
          {ancestor.identifier}
        </BreadcrumbItem>
      ))}
    </Breadcrumbs>
  ) : (
    <Breadcrumbs label={t("frameworkNavigation")}>
      <BreadcrumbItem href={workspaceHref("frameworks")}>{t("frameworks")}</BreadcrumbItem>
      <BreadcrumbItem isCurrent>{packListName(view.pack)}</BreadcrumbItem>
    </Breadcrumbs>
  );

  const staleBanner = (staleRequirements || staleReadiness) ? (
    <PageFailure
      kind="refresh"
      headingLevel={2}
      title={t("couldNotRefresh1", { value: staleRequirements && staleReadiness ? t("staleBoth") : staleRequirements ? t("requirementsLower") : t("readinessLower") })}
      description={<>{t("showing")} {staleWhen}.</>}
      onRetry={() => {
        if (staleRequirements) void gaps.load();
        if (staleReadiness) void readiness.refetch();
      }}
    />
  ) : undefined;

  const summaryFacts = [
    { label: t("edition"), value: <Text>{formatPackEdition(view.pack)}</Text> },
    { label: t("requirementsWithAControl"), value: <Text hasTabularNumbers>{t("partOfTotal", { value: view.counts.mapped, second: formatInlineCount(total) })}</Text> },
  ];

  const requirementsContent = (
    <>
      <FilterBar label={t("filterRequirements")} count={shown === total ? t("recordRequirements", { value: formatInlineCount(total) }) : t("requirementsShown", { value: formatInlineCount(shown), second: formatInlineCount(total) })}>
        <TextInput
          label={t("searchRequirements")}
          isLabelHidden
          placeholder={t("searchRequirements")}
          startIcon="search"
          hasClear
          value={searchField.draft}
          onChange={searchField.onChange}
          onKeyDown={searchField.onKeyDown}
        />
        <Selector
          label={t("requirementStatus")}
          isLabelHidden
          options={STATUS_OPTIONS}
          value={filter === "all" ? null : filter}
          placeholder={t("status")}
          hasClear
          onChange={(value) => updateFilters({ state: parseGapFilter(value), q: searchField.takeCommittedDraft() })}
        />
        {facets.map((facet) => (
          <Selector
            key={facet.key}
            label={facet.label}
            isLabelHidden
            placeholder={facet.placeholder}
            hasClear
            isOptional
            value={activeFacets[facet.key] ?? null}
            options={facet.options}
            onChange={(value) => updateFacet(facet.key, value ?? undefined)}
          />
        ))}
      </FilterBar>
      {tree.length ? ((localStorage.getItem("ocOutline") ?? "tree") === "tree" ? <TreeList items={tree} aria-label={t("requirements")} /> : <RequirementOutline items={tree as never} variant={localStorage.getItem("ocOutline") as never} isFiltered={shown !== total} aria-label={t("requirements")} />)
        : <EmptyState title={t("noRequirementsMatch")} headingLevel={3}
          description={t("changeOrClearTheSearchAndFiltersToText")}
          actions={<Button label={t("clearFilters")} variant="secondary" onClick={clearFilters} />} />}
    </>
  );

  // Where the current tab already names the list (`sectionTitle`), the list is a named region without a second heading.
  const requirementsRegion = sectionTitle ? (
    <ContentStack as="section" aria-label={t("requirements")}>
      {judgedTodayText && <Text color="secondary">{judgedTodayText}</Text>}
      {requirementsContent}
    </ContentStack>
  ) : (
    <Region title={t("requirements")} level={2} description={judgedTodayText}>
      {requirementsContent}
    </Region>
  );

  const hasMappableCitation = !view.superseded && view.unmappedCitations.some((citation) => Boolean(citation.requirementIdentifier));
  const unmappedCitations = view.unmappedCitations.length > 0 ? (
    <Region title={t("unmappedCitations")} level={2} headingId="framework-citations-heading"
      description={t("freeTextCitationsOnControlsNotYetMapped")}>
      <RegisterTable
        kind="records"
        aria-labelledby="framework-citations-heading"
        data={view.unmappedCitations.map((citation) => ({ ...citation, key: `${citation.controlId}:${citation.edition}:${citation.referenceCode}` }))}
        idKey="key"
        columns={[
          { key: "controlTitle", header: t("control"), renderCell: (citation) => <Text>{citation.controlTitle}</Text> },
          {
            key: "referenceCode", header: t("citation"),
            renderCell: (citation) => (
              <TightStack>
                <Text><RequirementCode>{citation.referenceCode}</RequirementCode></Text>
                <InlineFacts
                  items={[
                    t("recordEdition", { value: citation.edition }),
                    !citation.requirementIdentifier && t("noMatchingRequirement"),
                  ]}
                />
              </TightStack>
            ),
          },
          ...(hasMappableCitation ? [{
            key: "requirementIdentifier", header: <VisuallyHidden>{t("actions")}</VisuallyHidden>, width: pixel(56), align: "end" as const,
            renderCell: (citation: Gaps["unmappedCitations"][number]) => citation.requirementIdentifier ? (
              <RowHoverActions>
                <MoreMenu
                  label={t("actionsFor1", { value: citation.controlTitle })}
                  alignment="end"
                  items={[{
                    label: t("mapTo1", { value: citation.requirementIdentifier }),
                    onClick: () => startMapping({ requirement: citation.requirementIdentifier, controlId: citation.controlId }),
                  }]}
                />
              </RowHoverActions>
            ) : null,
          }] : []),
        ]}
        narrowColumns={[
          {
            key: "controlTitle", header: t("control"),
            renderCell: (citation) => (
              <TightStack>
                <Text>{citation.controlTitle}</Text>
                <InlineFacts
                  items={[
                    <RequirementCode key="code">{citation.referenceCode}</RequirementCode>,
                    t("recordEdition", { value: citation.edition }),
                    !citation.requirementIdentifier && t("noMatchingRequirement"),
                  ]}
                />
              </TightStack>
            ),
          },
          ...(hasMappableCitation ? [{
            key: "requirementIdentifier", header: <VisuallyHidden>{t("actions")}</VisuallyHidden>, width: pixel(56), align: "end" as const,
            renderCell: (citation: Gaps["unmappedCitations"][number]) => citation.requirementIdentifier ? (
              <RowHoverActions>
                <MoreMenu
                  label={t("actionsFor1", { value: citation.controlTitle })}
                  alignment="end"
                  items={[{
                    label: t("mapTo1", { value: citation.requirementIdentifier }),
                    onClick: () => startMapping({ requirement: citation.requirementIdentifier, controlId: citation.controlId }),
                  }]}
                />
              </RowHoverActions>
            ) : null,
          }] : []),
        ]}
      />
    </Region>
  ) : undefined;

  const detailPane = selected && !missingList ? (
    <ContentStack as="section" aria-labelledby="framework-requirement-heading">
      <TightStack>
        <Heading id="framework-requirement-heading" level={2} ref={detailHeading} tabIndex={-1}>
          <RequirementCode>{selected.identifier}</RequirementCode> {selected.title}
        </Heading>
        {selected.readiness && <ReadinessText state={selected.readiness} />}
        {judgedTodayText && <Text color="secondary">{judgedTodayText}</Text>}
        {selected.description && <Text as="p">{selected.description}</Text>}
        <RequirementLevels requirement={selected} />
      </TightStack>
      {selected.state === "section"
        ? <Text color="secondary">{t("aSectionGroupsRequirementsMapControlsToThe")}</Text>
        : (
          <>
            <MappedControls
              requirement={selected}
              canOpenControls={canOpenControls}
              narrow={narrow}
              peekedControlId={peekedControlId}
              onMap={view.superseded ? undefined : () => startMapping({ requirement: selected.identifier, controlId: null })}
              onOpenControl={(controlId) => openControlPeek(controlId)}
            />
            <RequirementPolicies requirement={selected} />
          </>
        )}
      {selected.state !== "section" && pack.origin === "shipped" && (
        <RequirementConnectors access={access} framework={pack.framework} edition={pack.edition}
          identifier={selected.identifier} onAccessChange={onAccessChange} />
      )}
      {selected.state !== "section" && (
        <RequirementControlTests access={access} pack={pack} identifier={selected.identifier}
          controlIds={selected.controls.map((control) => control.controlId)}
          frameworkLoadedAt={gaps.data?.loadedAt.getTime() ?? 0} onAccessChange={onAccessChange}
          onFrameworkChanged={gaps.load}
          canOpenControls={canOpenControls}
          peekedControlId={!narrow ? peekedControlId : undefined}
          onOpenControl={canOpenControls && !narrow ? (controlId, opts) => openControlPeek(controlId, opts) : undefined} />
      )}
      {selected.state !== "section" && pack.origin === "shipped" && (
        <RequirementCrosswalks access={access} pack={pack} identifier={selected.identifier}
          controlIds={selected.controls.map((control) => control.controlId)} onAccessChange={onAccessChange} />
      )}
    </ContentStack>
  ) : undefined;

  const overlays = (
    <>
      <PackLicenceDrawer pack={view.pack} isOpen={licenceOpen} onClose={() => setLicenceOpen(false)} />
      <OverlayPresence value={canOpenControls && !narrow && peekedControlId ? peekedControlId : null}>
        {(controlId) => (
          <ControlPeekById
            access={access}
            controlId={controlId}
            tab={peekTab}
            revision={peekRevision}
            originLabel={selected ? `${selected.identifier} ${selected.title}` : packListName(view.pack)}
            focusKey={controlId}
            onAccessChange={onAccessChange}
            onClose={closeControlPeek}
          />
        )}
      </OverlayPresence>
      <OverlayPresence value={linkingPolicyControlId ?? null}>
        {(controlId) => (
          <LinkPolicyDrawer
            access={access}
            controlId={controlId}
            linkedPolicyIds={EMPTY_LINKED_POLICIES}
            isOpen
            onClose={() => setLinkingPolicyControlId(undefined)}
            onLinked={(links) => {
              setLinkingPolicyControlId(undefined);
              toast.done(t("recordPoliciesLinked", { count: links.length, value: formatInlineCount(links.length) }));
              void gaps.load();
              readAgain();
            }}
            onScopeFailure={(failure) => {
              setLinkingPolicyControlId(undefined);
              gaps.rejectScope(failure);
            }}
          />
        )}
      </OverlayPresence>
      <OverlayPresence value={mapOpen}>
        <MapControlDrawer access={access} pack={pack} requirements={requirements} start={mapStart} isOpen
          onClose={() => setMapOpen(false)}
          onMapped={(identifier, title) => {
            setMapOpen(false);
            toast.done(t("mappedRequirement", { value: title, second: identifier }));
            const nextRequirements = requirements.map((item) =>
              item.identifier === identifier ? { ...item, state: "mapped" as const } : item,
            );
            const { keep: nextKeep } = visibleIdentifiers(nextRequirements, filters);
            if (nextKeep.has(identifier)) {
              open(identifier);
            } else if (requirement && !nextKeep.has(requirement)) {
              onNavigateSearch(buildRequirementSearch(undefined, undefined, period, filters), { replace: true, settled: true });
            }
            void gaps.load();
            readAgain();
          }}
          onScopeFailure={gaps.rejectScope} />
      </OverlayPresence>
    </>
  );

  const hasOriginLabel = view.pack.origin === "custom" || Boolean(view.pack.assignedIdentifiers);
  const packAttribution = narrow ? (
    <TightStack>
      {hasOriginLabel && <OriginLabel pack={view.pack} />}
      <PackLicenceTrigger pack={view.pack} onOpen={() => setLicenceOpen(true)} />
    </TightStack>
  ) : (
    <InlineFacts
      items={[
        hasOriginLabel && <OriginLabel key="origin" pack={view.pack} />,
        <PackLicenceTrigger key="licence" pack={view.pack} onOpen={() => setLicenceOpen(true)} />,
      ]}
    />
  );

  const mappingsNotice = view.superseded ? (<Text color="secondary">{t("thisEarlierVersionIsReadOnly")}</Text>) : packUpdates.length > 0 ? (
    <RowWithAction
      summary={(
        <Text color="secondary">
          {t("availableMappings", { value: t("existingControls", { count: packUpdates.length, value: formatInlineCount(packUpdates.length) }), second: packListName(view.pack) })}
        </Text>
      )}
      action={<Button label={t("reviewMappings")} variant="secondary" onClick={() => onAddStarter("mappings")} />}
    />
  ) : undefined;
  const notice = staleBanner && mappingsNotice ? (
    <ContentStack>
      {staleBanner}
      {mappingsNotice}
    </ContentStack>
  ) : (staleBanner ?? mappingsNotice);

  return (
    <Page
      type="overview"
      breadcrumbs={breadcrumbs}
      title={packListName(view.pack)}
      mark={{ kind: "framework", id: view.pack.framework }}
      primaryAction={headerPrimary}
      secondaryActions={headerSecondary}
      notice={notice}
      facts={isCollapsedDetail ? undefined : (
        <TightStack>
          <Facts placement="page" aria-label={t("frameworkSummary")} items={summaryFacts} />
          {packAttribution}
        </TightStack>
      )}
      overlays={overlays}
    >
      {!isCollapsedDetail && (
        <ReadinessSummary pack={pack} reading={reading} periods={periods} period={period}
          periodUnavailable={periodUnavailable} failed={readinessFailed} active={missingList ? missing : undefined}
          onRetry={() => void readiness.refetch()} onReadOn={readOn} />
      )}
      {!isCollapsedDetail && reading?.period?.startsOn && (
        <EvidencePeriods period={reading.period} controls={reading.evidencePeriods} canOpenControls={canOpenControls} />
      )}
      {missingList ?? (
        <SplitView
          embedded
          compactLayout="replace"
          onCollapsedChange={setIsSplitCollapsed}
          detailLabel={t("selectedRequirement")}
          detailKey={selectedId ?? undefined}
          list={requirementsRegion}
          detail={detailPane}
        />
      )}
      {!missingList && !isCollapsedDetail && unmappedCitations}
    </Page>
  );
}
