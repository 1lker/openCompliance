import { PeekBand } from "../ui/overlay/ResultCard";
import { useTranslation } from "react-i18next";
import { formatInlineCount, translate } from "../i18n/controlsFrameworks";
import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { packListName } from "./frameworkFamilies";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { EmptyState as OcEmptyState } from "../ui/states/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { SegmentedControl, SegmentedControlItem } from "@astryxdesign/core/SegmentedControl";
import { Selector } from "@astryxdesign/core/Selector";
import { pixel } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Fragment, useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState, type ReactNode } from "react";
import type { WorkspaceAccess } from "../api";
import { useEvidenceExport } from "../evidence-archive/useEvidenceExport";
import { ApiError } from "../shared/apiError";
import { CheckTimestamp } from "../WorkspaceOverview";
import { WorkspacePending } from "../WorkspaceFeedback";
import RequirementConnectors from "../connector-coverage/RequirementConnectors";
import ControlPeekById from "../controls/ControlPeekById";
import LinkPolicyDrawer from "../controls/LinkPolicyDrawer";
import { controlRecordHref, type ControlTab } from "../controls/links";
import { policyRecordHref } from "../policies/policyRoute";
import PlaceControlsDrawer from "./PlaceControlsDrawer";
import MapControlDrawer, { type MapStart } from "./MapControlDrawer";
import MoveEditionDrawer from "./MoveEditionDrawer";
import { PackLicenceDrawer, PackLicenceTrigger } from "./PackLicence";
import { ControlSuggestionsNotice, RequirementSuggestions, useControlSuggestions } from "./ControlSuggestions";
import RequirementControlTests from "./RequirementControlTests";
import RequirementCrosswalks from "./RequirementCrosswalks";
import { FrameworkLevelButton } from "./FrameworkLevelButton";
import { frameworkLevelName } from "./frameworkLevel";
import { MarkRequirementNotApplicable, RequirementApplicability, mayDecideRequirement } from "./RequirementApplicability";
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
import { packKey, readGaps, type FrameworkReadiness, type GapView as Gaps, type MappedControl, type PackKey, type Requirement } from "./transport";
import { isScopeFailure, useFrameworkResource } from "./useFrameworkPacks";
import { invalidateActivationReads, invalidatePackReads, packKeys, readinessQuery } from "./queries";
import { EvidencePeriods, MissingList, MissingListSkeleton, ReadinessSummary, policyReason, type MissingPart } from "./Readiness";
import { ReadinessText } from "../ui/status/ReadinessText";
import { DocumentsNotCollectedText } from "../ui/status/DocumentsNotCollectedText";
import { FreshnessText } from "../ui/status/FreshnessText";
import { PinnedChecksText } from "../ui/status/PinnedChecksText";
import { StatusMark } from "../ui/status/StatusMark";
import { useIsNarrow } from "../ui/breakpoints";
import { DateText } from "../ui/DateText";
import { useDebouncedSearch } from "../ui/forms/useDebouncedSearch";
import { PeekPanel } from "../ui/overlay/PeekPanel";
import { MappedControlFacts, RequirementSummary } from "../ui/layout/ReadinessRows";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import {
  Actions,
  ContentStack,
  DividerRows,
  FilterBar,
  FilterFooter,
  InlineFacts,
  Page,
  PageFailure,
  Region,
  RegisterTable,
  RequirementCode,
  RequirementOutline,
  RowHoverActions,
  RowWithAction,
  TightStack,
  type OutlineItem,
} from "../ui/layout";
import { RecordNotFound } from "../ui/states";
import { Person } from "../ui/Person";
import { isPlainLinkClick } from "../ui/plainLinkClick";
import { TextLink } from "../ui/layout/TextLink";
import { CoverageText } from "../ui/status/CoverageText";
import PolicyStatus, { InForceNote } from "../policies/PolicyStatus";
import { useActionToast } from "../ui/feedback";
import { hrefForViewSearch, workspaceHref } from "../routes/paths";
import { PageUnavailable } from "../routes/ViewUnavailable";
import { useOwnPageHeader } from "../routes/workspaceRouteContext";
import { useRecordTitle } from "../ui/documentTitle";
import { libraryQuery } from "../starter-controls/queries";
import type { StarterOpenTarget } from "../starter-controls/starterRoute";
import { libraryPackKey } from "../starter-controls/transport";
import { ADOPT_STARTER_CONTROLS_REQUIRES, lacksViewCapability, meets, reachesSection } from "../workspace-session/capabilities";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";

const PEEK_CONTROL_PREFIX = "control:";
/** How many letters the two names of the level switch may have together before a 360 px phone cuts them. */
const PHONE_SWITCH_CHARACTERS = 35;

/** The tree's Status menu; with no status chosen every requirement shows. */
const STATUS_OPTIONS: { value: Exclude<GapFilter, "all">; label: string }[] = [
  { value: "no_control", get label() { return translate("noControl"); } },
  { value: "mapped", get label() { return translate("mapped"); } },
  { value: "not_applicable", get label() { return translate("notApplicableText"); } },
];
/** Offered while the workspace works towards a level that leaves requirements out. */
const OUTSIDE_LEVEL_OPTION: (typeof STATUS_OPTIONS)[number] = {
  value: "outside_level", get label() { return translate("frameworkLevel.outside"); },
};

const EMPTY_LINKED_POLICIES: ReadonlySet<string> = new Set();

function withSectionAndPeek(rawSearch: string, section?: string, peekControlId?: string): string {
  const next = new URLSearchParams(rawSearch);
  if (section && !next.has("section")) next.set("section", section);
  if (peekControlId) next.set("peek", `${PEEK_CONTROL_PREFIX}${peekControlId}`);
  return `?${next}`;
}

type PolicyGaps = FrameworkReadiness["policies"]["missing"];
/** No reason to tell a missing policy from one not in force: today's readiness is not read, or not yet. */
const NO_POLICY_GAPS: PolicyGaps = [];

type NotMetReason = "evidenceNotDefined" | "checkFailing" | "missingDocs" | "noCurrentEvidence" | ReturnType<typeof policyReason>;

/**
 * What keeps a requirement with applicable controls from being met. The server holds it back for its controls' evidence
 * and checks, or for a policy: with every control in order, it waits for one to be linked or put in force.
 */
function notMetReason({ identifier, controls }: Requirement, policyGaps: PolicyGaps): NotMetReason | null {
  const applicable = controls.filter((control) => control.applicability !== "excluded");
  if (applicable.length === 0) return null;
  if (applicable.some((control) => control.evidence?.evidenceNotDefined)) return "evidenceNotDefined";
  if (applicable.some((control) => {
    const checks = control.evidence?.checks;
    return checks && (checks.failed > 0 || checks.insufficientEvidence > 0 || checks.notReported > 0);
  })) return "checkFailing";
  if (applicable.some((control) => (control.evidence?.documentsNotCollected ?? 0) > 0)) return "missingDocs";
  if (applicable.some((control) => control.evidence?.freshness.state === "never_provided" || control.evidence?.freshness.state === "stale")) {
    return "noCurrentEvidence";
  }
  return applicable.every((control) => control.evidence) ? policyReason(policyGaps, identifier) : null;
}

/** The reason for the panel's state, only when it is a policy: the panel's controls all read as in order then. */
function panelNotMetDetail(requirement: Requirement, policyGaps: PolicyGaps): string | undefined {
  const reason = notMetReason(requirement, policyGaps);
  return reason === "noPolicyLinked" || reason === "policyNotInForce" ? translate(reason) : undefined;
}

/** Concise blocker hint beside `Not met` on a requirement tree row. */
function treeNotMetDetail(requirement: Requirement, policyGaps: PolicyGaps): string {
  const reason = notMetReason(requirement, policyGaps);
  const count = requirement.controls.length;
  return reason ? translate(reason) : translate("controlCount", { count, value: formatInlineCount(count) });
}

/** True when a non-section requirement matches the active state, metadata facet, and search filters. */
function matchesFilter(
  requirement: Pick<Requirement, "identifier" | "title" | "state" | "readiness" | "details">,
  filters: PackSearchFilters,
): boolean {
  if (requirement.state === "section") return false;
  if (requirement.state === "outside_level" && filters.show !== "all") return false;
  const state = filters.state ?? "all";
  // One whose mapped controls are all excluded does not apply either, and the figure above counts it so.
  const isInState = requirement.state === state || (state === "not_applicable" && requirement.readiness === "not_applicable");
  if (state !== "all" && !isInState) return false;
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
function buildTree(requirements: Requirement[], keep: Set<string>, selected: string | null, open: (id: string) => void, narrow: boolean, policyGaps: PolicyGaps) {
  const children = new Map<string | null, Requirement[]>();
  for (const requirement of requirements) {
    if (!keep.has(requirement.identifier)) continue;
    const siblings = children.get(requirement.parent ?? null) ?? [];
    siblings.push(requirement);
    children.set(requirement.parent ?? null, siblings);
  }
  const node = (requirement: Requirement): OutlineItem => {
    const nested = children.get(requirement.identifier);
    const controlCount = requirement.controls.length;
    const controlCountLabel = translate("controlCount", { count: controlCount, value: formatInlineCount(controlCount) });
    const toPlaceLabel = translate("controlsToPlace", { count: controlCount, value: formatInlineCount(controlCount) });
    const status = requirement.state === "no_control"
      ? <CoverageText coverage="no_control" />
      : requirement.state === "not_applicable"
        ? <ReadinessText state="not_applicable" />
      : requirement.state === "outside_level"
        ? <ReadinessText state="outside_level" />
      : requirement.state === "section" && requirement.readiness
        ? <ReadinessText state={requirement.readiness} detail={controlCount > 0 ? toPlaceLabel : undefined} />
      : requirement.state === "mapped" && requirement.readiness
        ? (
          <ReadinessText
            state={requirement.readiness}
            detail={narrow ? undefined : (
              <Text as="span" hasTabularNumbers>
                {requirement.readiness === "not_met" ? treeNotMetDetail(requirement, policyGaps) : controlCountLabel}
              </Text>
            )}
          />
        )
        : requirement.state === "mapped"
          ? <Text type="supporting" hasTabularNumbers>{controlCountLabel}</Text>
          : controlCount > 0
            ? <StatusMark form="attention" label={toPlaceLabel} size="supporting" />
            : undefined;
    return {
      id: requirement.identifier,
      code: requirement.identifier,
      title: requirement.title,
      isRequirement: requirement.state !== "section",
      status,
      isSelected: requirement.identifier === selected,
      onOpen: () => open(requirement.identifier),
      ...(nested ? { children: nested.map(node) } : {}),
    };
  };
  return (children.get(null) ?? []).map(node);
}

/**
 * A mapped control's evidence today: its freshness, the required documents not collected, then its pinned checks,
 * the worst outcome first. An excluded control is not judged, so it shows none.
 */
function ControlEvidenceText({ control, withOwner = false }: { control: MappedControl; withOwner?: boolean }) {
  const { t } = useTranslation("controls-frameworks");
  const excluded = control.applicability === "excluded";
  const evidence = excluded ? null : control.evidence;
  const size = withOwner ? "supporting" : "body";
  const freshness = !evidence
    ? <Text type="supporting" color="secondary">{t("notCounted")}</Text>
    : evidence.evidenceNotDefined
      ? <StatusMark form="attention" label={t("evidenceNotDefined")} size={size} />
      : <FreshnessText state={evidence.freshness.state} date={evidence.freshness.date} size={size} />;
  const documents = evidence && <DocumentsNotCollectedText count={evidence.documentsNotCollected} size={size} />;
  const checks = evidence && <PinnedChecksText {...evidence.checks} />;
  if (!withOwner) return <TightStack>{freshness}{documents}{checks}</TightStack>;
  return (
    <MappedControlFacts owner={<Person person={control.owner ?? null} inline size="supporting" />} freshness={freshness}>
      {excluded && <Text type="supporting">{t("excluded")}</Text>}
      {documents}
      {checks}
    </MappedControlFacts>
  );
}

function MappedControls({ requirement, canOpenControls, narrow, peekedControlId, onMap, onOpenControl, mapLabel }: {
  requirement: Requirement;
  mapLabel?: string;
  canOpenControls: boolean;
  narrow: boolean;
  peekedControlId?: string;
  onMap?: () => void;
  onOpenControl: (controlId: string) => void;
}) {
  const { t } = useTranslation("controls-frameworks");
  const rows = requirement.controls.map((control) => ({ ...control }));
  const mapAction = onMap && (
    <Button label={mapLabel ?? t("mapControl")} variant="secondary" onClick={onMap} />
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
    <PeekBand title={t("mappedControls")} headingId="framework-mapped-heading" actions={mapAction}>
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
              : undefined} />}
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
                <Text weight="medium">{controlLink(control)}</Text>
                <ControlEvidenceText control={control} withOwner />
              </TightStack>
            ),
          },
        ]}
      />
    </PeekBand>
  );
}

/** Policies linked to the controls mapped to a requirement. */
function RequirementPolicies({ requirement }: { requirement: Requirement }) {
  const { t } = useTranslation("controls-frameworks");
  const { policies } = requirement;
  return (
    <PeekBand title={t("linkedPolicies")} headingId="framework-policies-heading">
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
    </PeekBand>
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
  const suggested = useControlSuggestions(access, pack, gaps.data !== undefined && !gaps.data.value.superseded);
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
  const [movingTo, setMovingTo] = useState<string | null>(null);
  /** The clause whose controls, mapped before it was divided, are being placed on its sub-clauses. */
  const [placingSection, setPlacingSection] = useState<string>();
  const [mapStart, setMapStart] = useState<MapStart>({ requirement: null, controlId: null });
  const [peekTab, setPeekTab] = useState<ControlTab | undefined>();
  const [peekRevision, setPeekRevision] = useState<number | undefined>();
  const [linkingPolicyControlId, setLinkingPolicyControlId] = useState<string | undefined>();
  const view = gaps.data?.value;
  const evidenceExport = useEvidenceExport(access, view && { kind: "framework", pack, name: packListName(view.pack) });
  const requirements = view?.requirements ?? [];
  const facets = useMemo(() => deriveRequirementFacets(requirements), [requirements, t]);
  const activeFacets = useMemo(() => resolveFacetFilters(rawFacets, facets), [rawFacets, facets]);
  // The list opens on the chosen level. A link to what is outside it, and that status, list everything.
  const showsAll = useMemo(
    () => searchParams.get("show") === "all" || filter === "outside_level" || (
      requirement !== null && !requirementMatches(requirements, requirement, {})
      && requirementMatches(requirements, requirement, { show: "all" })
    ),
    [searchParams, filter, requirements, requirement],
  );
  const filters: PackSearchFilters = useMemo(
    () => ({ state: filter, q: query, show: showsAll ? "all" : undefined, ...activeFacets }),
    [filter, query, showsAll, activeFacets],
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
  // A requirement opened from a missing list closes back to that list, for the period it was read for.
  const shownList = useRef<{ missing: MissingPart; period: string | null } | null>(null);
  const listOrigin = useRef<{ missing: MissingPart; period: string | null; requirement: string } | null>(null);
  useEffect(() => {
    if (missing) {
      shownList.current = { missing, period };
      listOrigin.current = null;
      return;
    }
    if (shownList.current && requirement) listOrigin.current = { ...shownList.current, requirement };
    shownList.current = null;
  }, [missing, period, requirement]);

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
    const backTo = !id && listOrigin.current?.requirement === requirement ? listOrigin.current : null;
    onNavigateSearch(buildRequirementSearch(id ?? undefined, backTo?.missing, backTo ? backTo.period : period, filters), {
      replace: Boolean(selectedId && id),
      unwindPeek: Boolean(selectedId && !id),
      settled: true,
    });
  }, [buildRequirementSearch, filters, onNavigateSearch, period, requirement, selectedId]);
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
    if (nextFilters.state === "outside_level") nextFilters.show = "all";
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
    const empty: PackSearchFilters = { state: "all", q: "", show: filters.show };
    const nextRequirement = requirementMatches(requirements, requirement, empty)
      ? requirement ?? undefined
      : undefined;
    onNavigateSearch(
      buildRequirementSearch(nextRequirement, undefined, period, empty),
      { replace: true, settled: true },
    );
  }, [buildRequirementSearch, filters.show, onNavigateSearch, period, requirement, requirements, searchField]);

  // Drop a requirement from the URL once loaded data confirms it is not in the filtered requirement tree.
  useEffect(() => {
    if (gaps.status !== "ready" || !view || missing || !requirement || selected) return;
    onNavigateSearch(buildRequirementSearch(undefined, undefined, period, filters), { replace: true, settled: true });
  }, [gaps.status, view, missing, requirement, selected, buildRequirementSearch, onNavigateSearch, period, filters]);

  const detailShown = Boolean(selected) && !missing;
  // Keep a deep-linked requirement visible behind the peek without taking focus from it.
  useLayoutEffect(() => {
    if (!detailShown || !selectedId || gaps.status !== "ready") return;
    const frame = requestAnimationFrame(() => {
      document.querySelector<HTMLElement>(`[data-tree-id="${CSS.escape(selectedId)}"]`)?.scrollIntoView({ block: "nearest" });
    });
    return () => cancelAnimationFrame(frame);
  }, [detailShown, selectedId, gaps.status]);

  // The tree is judged today, so a closed audit period's readiness says nothing about it.
  const policyGaps = (period === null && !readiness.isPlaceholderData && readiness.data?.readiness.policies.missing) || NO_POLICY_GAPS;
  const tree = useMemo(() => buildTree(requirements, keep, selectedId, open, narrow, policyGaps), [requirements, keep, selectedId, open, narrow, policyGaps, t]);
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

  const isFiltering = Object.values(filters).some((value) => Boolean(value) && value !== "all");
  const ancestors = selected ? requirementAncestors(requirements, selected) : [];
  const total = view.counts.noControl + view.counts.mapped + view.counts.notApplicable + (view.counts.outsideLevel ?? 0);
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
  // A kept figure whose evidence was deleted since has no lists any more.
  const isKeptAlone = reading?.readiness.kept?.listsMatch === false;
  const missingList = !missing || isKeptAlone ? undefined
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

  // For a selected requirement, the mapping action sits beside its controls in the peek.
  const showHeaderMapControl = !detailShown || selected?.state === "section";
  const headerPrimary = !view.superseded && showHeaderMapControl ? (
    <Button label={t("mapControl")} variant="primary"
      onClick={() => startMapping({ requirement: selected && selected.state !== "section" ? selected.identifier : null, controlId: null })} />
  ) : undefined;
  const offersStarterControls = !view.superseded && view.counts.noControl > 0;
  const headerSecondary = (
    <>
      {/* Beside a second button the header would fold both away, so the export takes the "..." itself. */}
      {offersStarterControls ? evidenceExport.menu : evidenceExport.button}
      {offersStarterControls && (
        // The id keeps the button in sight on a phone, where the header would fold it into that "...".
        <Button id="framework-add-starter-controls" label={t("addStarterControls")} variant="secondary"
          onClick={(event) => { event.currentTarget.focus(); onAddStarter(); }} />
      )}
    </>
  );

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

  const toolbar = (expand?: ReactNode) => (
    <FilterBar
      endContent={expand}
      wrapFacets
      foldOnNarrow
      label={t("filterRequirements")}
      count={shown === total
        ? t("recordRequirements", { value: formatInlineCount(total) })
        : t("requirementsShown", { value: formatInlineCount(shown), second: formatInlineCount(total) })}
    >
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
        options={view.counts.outsideLevel ? [...STATUS_OPTIONS, OUTSIDE_LEVEL_OPTION] : STATUS_OPTIONS}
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
  );

  const chosenLevel = view.counts.outsideLevel ? view.levels?.chosen : undefined;
  const showAll = () => updateFilters({ q: searchField.takeCommittedDraft(), show: "all" });
  const matchesOutsideLevel = !tree.length && !showsAll && visibleIdentifiers(requirements, { ...filters, show: "all" }).matches > 0;
  // The figure above names the level in full; a phone leaves its privacy part out of the switch.
  const levelLabel = chosenLevel && frameworkLevelName(narrow ? { ...chosenLevel, withPrivacy: false } : chosenLevel);
  const everyLabel = t("frameworkLevel.allRequirements");
  const isSwitchLong = narrow && `${levelLabel}${everyLabel}`.length > PHONE_SWITCH_CHARACTERS;
  const levelViews = chosenLevel && (
    <SegmentedControl
      label={t("requirements")}
      value={filters.show ?? "level"}
      onChange={(value) => value === "all" ? showAll() : updateFilters({
        q: searchField.takeCommittedDraft(), show: undefined, state: filter === "outside_level" ? "all" : filter,
      })}
    >
      <SegmentedControlItem value="level" label={levelLabel ?? ""} />
      <SegmentedControlItem value="all" label={isSwitchLong ? t("all") : everyLabel} />
    </SegmentedControl>
  );

  const requirementsRegion = (
    <ContentStack as="section" aria-label={t("requirements")}>
      {judgedTodayText && <Text color="secondary">{judgedTodayText}</Text>}
      {levelViews}
      <RequirementOutline key={packKey(view.pack)} items={tree} isFiltered={isFiltering}
        stateKey={packKey(view.pack)} aria-label={t("requirements")} toolbar={toolbar} />
      {!tree.length && (
        <OcEmptyState variant={isFiltering ? "no-results" : "first-use"} keepsFilters
          action={(
            <Actions>
              {matchesOutsideLevel && <Button label={t("frameworkLevel.allRequirements")} variant="secondary" onClick={showAll} />}
              <Button label={t("clearFilters")} variant="secondary" onClick={clearFilters} />
            </Actions>
          )}>
          {t("noRequirementsMatch")}
        </OcEmptyState>
      )}
      {isFiltering && <FilterFooter total={total} matching={shown} onClear={tree.length ? clearFilters : undefined} />}
    </ContentStack>
  );

  const hasMappableCitation = !view.superseded && view.unmappedCitations.some((citation) => Boolean(citation.requirementIdentifier));
  /** A citation of a whole section names no single requirement, so the person chooses one inside it. */
  const citationAction = ({ controlId, requirementIdentifier }: Gaps["unmappedCitations"][number]) => {
    const cited = requirements.find((item) => item.identifier === requirementIdentifier);
    const target = cited && cited.state !== "section" ? cited.identifier : null;
    return {
      label: target ? t("mapTo1", { value: target }) : t("mapControl"),
      onClick: () => startMapping({ requirement: target, controlId }),
    };
  };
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
                  items={[citationAction(citation)]}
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
                  items={[citationAction(citation)]}
                />
              </RowHoverActions>
            ) : null,
          }] : []),
        ]}
      />
    </Region>
  ) : undefined;

  // A past period keeps the level of its own day, so only today's figure offers the choice.
  const levelAction = view.levels && !period && !view.superseded && reachesSection(access, "chooseFrameworkLevel")
    ? <FrameworkLevelButton access={access} pack={pack} levels={view.levels} onAccessChange={onAccessChange} onChosen={() => { void gaps.load(); readAgain(); }} />
    : undefined;
  const deciding = selected && {
    access, pack, requirement: selected, onAccessChange,
    onDecided: () => { void gaps.load(); readAgain(); },
  };
  const canMark = selected && selected.state !== "not_applicable" && !view.superseded && mayDecideRequirement(access, selected);
  const requirementBody = selected && !missingList ? (
    <ContentStack>
      {judgedTodayText && <Text color="secondary">{judgedTodayText}</Text>}
      {selected.description && <RequirementSummary>{selected.description}</RequirementSummary>}
      <RequirementLevels requirement={selected} />
      {deciding && selected.state === "not_applicable" && <RequirementApplicability {...deciding} />}
      {selected.state === "section" && selected.controls.length > 0
        ? (
          <>
            <Text color="secondary">{t("controlsLinkedToTheWholeSection")}</Text>
            <MappedControls requirement={selected} canOpenControls={canOpenControls} narrow={narrow} peekedControlId={peekedControlId}
              onMap={view.superseded ? undefined : () => setPlacingSection(selected.identifier)} mapLabel={t("chooseSubClauses")}
              onOpenControl={(controlId) => openControlPeek(controlId)} />
            <RequirementPolicies requirement={selected} />
          </>
        )
        : selected.state === "section"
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
            {suggested && selected.state === "no_control" && (
              <RequirementSuggestions key={selected.identifier} access={access} pack={pack} identifier={selected.identifier}
                found={suggested} onDecided={() => void gaps.load()} />
            )}
            <RequirementPolicies requirement={selected} />
          </>
        )}
      {selected.state !== "section" && pack.origin === "shipped" && (
        <RequirementConnectors access={access} framework={pack.framework} edition={pack.edition}
          identifier={selected.identifier} onAccessChange={onAccessChange} />
      )}
      {(selected.state !== "section" || selected.controls.length > 0) && (
        <RequirementControlTests access={access} pack={pack} identifier={selected.identifier}
          controlIds={selected.controls.map((control) => control.controlId)}
          frameworkLoadedAt={gaps.data?.loadedAt.getTime() ?? 0} onAccessChange={onAccessChange}
          onFrameworkChanged={gaps.load}
          canOpenControls={canOpenControls}
          peekedControlId={!narrow ? peekedControlId : undefined}
          onOpenControl={canOpenControls && !narrow ? (controlId, opts) => openControlPeek(controlId, opts) : undefined} />
      )}
      {pack.origin === "shipped" && (
        <RequirementCrosswalks access={access} pack={pack} identifier={selected.identifier}
          controlIds={selected.controls.map((control) => control.controlId)} onAccessChange={onAccessChange} />
      )}
      {deciding && selected.state !== "not_applicable" && <RequirementApplicability {...deciding} />}
    </ContentStack>
  ) : undefined;

  const overlays = (
    <>
      {evidenceExport.dialog}
      <PeekPanel
        isOpen={Boolean(requirementBody) && !(canOpenControls && !narrow && peekedControlId)}
        title={selected ? `${selected.identifier} ${selected.title}` : t("selectedRequirement")}
        titleContent={selected && <Text as="span" type="inherit"><RequirementCode>{selected.identifier}</RequirementCode> · {selected.title}</Text>}
        status={selected?.readiness && (
          <ReadinessText
            state={selected.readiness}
            detail={selected.readiness === "not_met" && selected.state !== "section" ? panelNotMetDetail(selected, policyGaps) : undefined}
          />
        )}
        focusKey={selectedId}
        footer={deciding && canMark ? <MarkRequirementNotApplicable key={selectedId} {...deciding} /> : undefined}
        onClose={() => open(null)}
      >
        {requirementBody}
      </PeekPanel>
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
      <OverlayPresence value={movingTo}>
        {(laterEdition) => (
          <MoveEditionDrawer access={access} pack={pack} laterEdition={laterEdition}
            onClose={() => setMovingTo(null)}
            onMoved={() => {
              const later = { ...pack, edition: laterEdition };
              setMovingTo(null);
              toast.done(t("movedToEdition", { value: formatPackEdition(later) }));
              // The earlier edition turned read-only and the later one active: every reading of the packs changed.
              void queryClient.invalidateQueries({ queryKey: packKeys.all(access) });
              void invalidateActivationReads(queryClient, access);
              onNavigateSearch(packSearch(later));
            }}
            onScopeFailure={gaps.rejectScope} />
        )}
      </OverlayPresence>
      <OverlayPresence value={requirements.find((item) => item.identifier === placingSection) ?? null}>
        {(clause) => (
          <PlaceControlsDrawer key={clause.identifier} access={access} pack={pack} requirements={requirements} section={clause}
            onClose={() => setPlacingSection(undefined)}
            onPlaced={(controlSummary, identifiers) => {
              setPlacingSection(undefined);
              toast.done(t("mappedRequirement", { value: controlSummary, second: identifiers.join(", ") }));
              void gaps.load();
              readAgain();
            }}
            onChanged={() => { void gaps.load(); readAgain(); }}
            onScopeFailure={(failure) => {
              if (!isScopeFailure(failure)) return false;
              setPlacingSection(undefined);
              gaps.rejectScope(failure);
              return true;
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
  const { laterEdition, editionInUse } = view;
  const editionNotice = view.superseded ? (
    <Text key="edition" color="secondary">
      {t("editionIsEarlierAndReadOnly", { value: formatPackEdition(view.pack) })}
      {editionInUse && (
        <>
          {" "}
          <TextLink href={packHref({ ...pack, edition: editionInUse })}>
            {t("openEdition", { value: formatPackEdition({ ...pack, edition: editionInUse }) })}
          </TextLink>
        </>
      )}
    </Text>
  ) : laterEdition ? (
    <RowWithAction
      key="edition"
      summary={<Text color="secondary">{t("aLaterEditionIsAvailable", { value: formatPackEdition({ ...pack, edition: laterEdition }) })}</Text>}
      action={<Button label={t("compareAndMove")} variant="secondary" onClick={() => setMovingTo(laterEdition)} />}
    />
  ) : undefined;
  const mappingsNotice = view.superseded ? undefined : suggested && suggested.suggestions.length > 0 ? (
    <ControlSuggestionsNotice key="mappings" access={access} pack={pack} name={packListName(view.pack)} found={suggested}
      otherAction={packUpdates.length > 0
        ? <Button label={t("reviewMappings")} variant="ghost" onClick={() => onAddStarter("mappings")} />
        : undefined}
      onDecided={() => void gaps.load()} />
  ) : packUpdates.length > 0 ? (
    <RowWithAction
      key="mappings"
      summary={(
        <Text color="secondary">
          {t("availableMappings", { value: t("existingControls", { count: packUpdates.length, value: formatInlineCount(packUpdates.length) }), second: packListName(view.pack) })}
        </Text>
      )}
      action={<Button label={t("reviewMappings")} variant="secondary" onClick={() => onAddStarter("mappings")} />}
    />
  ) : undefined;
  const notices = [staleBanner && <Fragment key="stale">{staleBanner}</Fragment>, editionNotice, mappingsNotice].filter(Boolean);
  const notice = notices.length > 1 ? <ContentStack>{notices}</ContentStack> : notices[0];

  return (
    <Page
      type="overview"
      breadcrumbs={breadcrumbs}
      title={packListName(view.pack)}
      mark={{ kind: "framework", id: view.pack.framework }}
      primaryAction={headerPrimary}
      secondaryActions={headerSecondary}
      notice={notice}
      facts={hasOriginLabel ? <OriginLabel pack={view.pack} /> : undefined}
      overlays={overlays}
    >
      <ReadinessSummary pack={pack} reading={reading} periods={periods} period={period}
        periodUnavailable={periodUnavailable} failed={readinessFailed} active={missingList ? missing : undefined}
        onRetry={() => void readiness.refetch()} onReadOn={readOn} levelAction={levelAction} />
      {reading?.period?.startsOn && (
        <EvidencePeriods period={reading.period} controls={reading.evidencePeriods} canOpenControls={canOpenControls} />
      )}
      {missingList ?? requirementsRegion}
      {!missingList && unmappedCitations}
      <TightStack>
        <Text type="supporting" color="secondary">{t("recordEdition", { value: formatPackEdition(view.pack) })}</Text>
        {(view.earlierEditions ?? []).map((edition) => (
          // The lists name a framework once, by the edition in use: this is the way to the ones it replaced.
          <TextLink key={edition} href={packHref({ ...pack, edition })}>
            {t("earlierEdition", { value: formatPackEdition({ ...pack, edition }) })}
          </TextLink>
        ))}
        <PackLicenceTrigger pack={view.pack} onOpen={() => setLicenceOpen(true)} />
      </TightStack>
    </Page>
  );
}
