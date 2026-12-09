import { Banner } from "@astryxdesign/core/Banner";
import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { Link } from "@astryxdesign/core/Link";
import { SegmentedControl, SegmentedControlItem } from "@astryxdesign/core/SegmentedControl";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { TreeList, type TreeListItemData } from "@astryxdesign/core/TreeList";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Fragment, useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { ApiError } from "../shared/apiError";
import { CheckTimestamp } from "../WorkspaceOverview";
import { WorkspacePending } from "../WorkspaceFeedback";
import RequirementConnectors from "../connector-coverage/RequirementConnectors";
import MapControlDrawer, { type MapStart } from "./MapControlDrawer";
import { PackLicenceDrawer, PackLicenceTrigger } from "./PackLicence";
import RequirementControlTests from "./RequirementControlTests";
import RequirementLevels from "./RequirementLevels";
import {
  REQUIREMENT_FACETS,
  deriveRequirementFacets,
  matchesFacetFilters,
  resolveFacetFilters,
  type RequirementFacetFilters,
  type RequirementFacetKey,
} from "./requirementDetails";
import { OriginLabel, packHref, packSearch, parseGapFilter, type GapFilter, type PackSearchFilters } from "./pack-display";
import { readGaps, type GapView as Gaps, type MappedControl, type PackKey, type Requirement } from "./transport";
import { isScopeFailure, useFrameworkResource } from "./useFrameworkPacks";
import { packKeys, readinessQuery } from "./queries";
import { EvidencePeriods, MissingList, MissingListSkeleton, ReadinessSummary, type MissingPart } from "./Readiness";
import { ReadinessText } from "../ui/status/ReadinessText";
import { DocumentsNotCollectedText } from "../ui/status/DocumentsNotCollectedText";
import { FreshnessText } from "../ui/status/FreshnessText";
import { PinnedChecksText } from "../ui/status/PinnedChecksText";
import { StatusMark } from "../ui/status/StatusMark";
import { useIsNarrow } from "../ui/breakpoints";
import { DateText } from "../ui/DateText";
import {
  ContentStack,
  DividerRows,
  Facts,
  FilterBar,
  InlineFacts,
  InlineRow,
  MachineText,
  Page,
  Region,
  RegisterTable,
  SplitView,
  TightStack,
} from "../ui/layout";
import { NO_OWNER_LABEL, Person, personName, personStatus } from "../ui/Person";
import { CoverageText } from "../ui/status/CoverageText";
import PolicyStatus, { InForceNote } from "../policies/PolicyStatus";
import { useActionToast } from "../ui/feedback";
import { workspaceHref } from "../routes/paths";
import { useOwnPageHeader } from "../routes/workspaceRouteContext";
import { useRecordTitle } from "../ui/documentTitle";
import { controlHref } from "../controls/links";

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
  const node = (requirement: Requirement): TreeListItemData => {
    const nested = children.get(requirement.identifier);
    const controlCount = requirement.controls.length;
    const controlCountLabel = `${controlCount} ${controlCount === 1 ? "control" : "controls"}`;
    return {
      id: requirement.identifier,
      label: <Text><MachineText as="span">{requirement.identifier}</MachineText> {requirement.title}</Text>,
      endContent: requirement.state === "no_control" ? <CoverageText coverage="no_control" />
        : requirement.state === "mapped" && requirement.readiness
          ? <ReadinessText state={requirement.readiness} detail={narrow ? undefined : <Text as="span" hasTabularNumbers>{controlCountLabel}</Text>} />
          : requirement.state === "mapped" ? <Text type="supporting" hasTabularNumbers>{controlCountLabel}</Text>
            : undefined,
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
 * the worst outcome first. An excluded control is not judged, so it shows none. On a narrow row they are the facts of
 * one line, wrapping when they must.
 */
function ControlEvidenceText({ control, inline = false }: { control: MappedControl; inline?: boolean }) {
  const { evidence } = control;
  if (!evidence || control.applicability === "excluded") return <Text type="supporting" color="secondary">Not counted</Text>;
  const freshness = evidence.evidenceNotDefined
    ? <StatusMark form="attention" label="Evidence not defined" />
    : <FreshnessText state={evidence.freshness.state} date={evidence.freshness.date} />;
  const documents = <DocumentsNotCollectedText count={evidence.documentsNotCollected} />;
  const checks = <PinnedChecksText {...evidence.checks} />;
  if (!inline) return <TightStack>{freshness}{documents}{checks}</TightStack>;
  const pinned = evidence.checks.passed + evidence.checks.failed + evidence.checks.insufficientEvidence + evidence.checks.notReported > 0;
  return (
    <InlineFacts
      tone="body"
      items={[
        freshness,
        evidence.documentsNotCollected > 0 && documents,
        pinned && checks,
      ]}
    />
  );
}

function MappedControls({ requirement, onMap }: {
  requirement: Requirement;
  onMap: () => void;
}) {
  const rows = requirement.controls.map((control) => ({ ...control }));
  const applicability = (value: string) => (value === "excluded" ? "Excluded" : "Applicable");
  const mapAction = (
    <Button label="Map control" variant="secondary" onClick={onMap} />
  );
  return (
    <Region title="Mapped controls" level={3} headingId="framework-mapped-heading" actions={mapAction}>
      <RegisterTable<MappedControl>
        kind="records"
        aria-labelledby="framework-mapped-heading"
        data={rows}
        idKey="controlId"
        emptyState={<EmptyState title="No control mapped" isCompact headingLevel={4}
          description={requirement.notAdopted.length > 0
            ? `Not adopted from the starter set: ${requirement.notAdopted.map((entry) => entry.title).join(", ")}. Map a control to cover this requirement.`
            : "Map a control to cover this requirement."} />}
        columns={[
          {
            key: "title", header: "Control",
            renderCell: (control) => (
              <TightStack>
                <Link href={controlHref(control.controlId)} hasUnderline>{control.title}</Link>
                <Text type="supporting">{applicability(control.applicability)} · mapped <CheckTimestamp value={control.mappedAt} /></Text>
              </TightStack>
            ),
          },
          { key: "owner", header: "Owner", renderCell: (control) => <Person person={control.owner ?? null} inline /> },
          { key: "evidence", header: "Evidence", renderCell: (control) => <ControlEvidenceText control={control} /> },
        ]}
        narrowColumns={[
          {
            key: "title", header: "Control",
            renderCell: (control) => (
              <TightStack>
                <Text><Link href={controlHref(control.controlId)} hasUnderline>{control.title}</Link></Text>
                <InlineFacts
                  items={[
                    applicability(control.applicability),
                    <Fragment key="mapped">mapped <CheckTimestamp value={control.mappedAt} /></Fragment>,
                    control.owner ? `Owned by ${personName(control.owner)}` : NO_OWNER_LABEL,
                    personStatus(control.owner),
                  ]}
                />
                <ControlEvidenceText control={control} inline />
              </TightStack>
            ),
          },
        ]}
      />
    </Region>
  );
}

/** Policies linked to the controls mapped to a requirement. Linking happens on the policy. */
function RequirementPolicies({ requirement }: { requirement: Requirement }) {
  const { policies } = requirement;
  return (
    <Region title="Linked policies" level={3} headingId="framework-policies-heading">
      {policies.length === 0 ? (
        <Text color="secondary">No policy is linked to the controls mapped here. <Link href={workspaceHref("policies")} type="inherit" hasUnderline>Link one from Policies</Link></Text>
      ) : (
        <DividerRows aria-label="Linked policies">
          {policies.map((policy) => (
            <TightStack key={policy.policyId}>
              <Text weight="semibold" dir="auto">{policy.title}</Text>
              <PolicyStatus state={policy.state} revision={policy.currentRevision} />
              <InForceNote policy={policy} />
            </TightStack>
          ))}
        </DividerRows>
      )}
    </Region>
  );
}

export default function GapView({ access, pack, requirement, missing, period, search = "", onNavigateSearch, onAccessChange, onAddStarter, additions }: {
  access: WorkspaceAccess;
  pack: PackKey;
  requirement: string | null;
  /** The readiness part whose missing items are listed in place of the requirements. */
  missing?: MissingPart;
  /** The closed audit period whose last day the readiness is read as of; today's without one. */
  period: string | null;
  /** Current Frameworks view search string, carrying the gap view's `state` filter and `q` search query. */
  search?: string;
  onNavigateSearch: (nextSearch: string, options?: { replace?: boolean; settled?: boolean }) => void;
  onAccessChange: (error?: ApiError) => void;
  /** Opens the starter controls flow with this framework chosen. */
  onAddStarter: () => void;
  /** Changes when the starter flow added controls, so the requirements are read again behind the open view. */
  additions: number;
}) {
  const read = useCallback((signal: AbortSignal) => readGaps(access, pack, signal), [access, pack.origin, pack.framework, pack.edition, additions]);
  const gaps = useFrameworkResource<Gaps>(read, onAccessChange);
  const queryClient = useQueryClient();
  const readiness = useQuery(readinessQuery(access, pack, period));
  // A mapping and the controls the starter flow added change this framework's figure and the list's figures.
  const readAgain = useCallback(() => {
    void queryClient.invalidateQueries({ queryKey: packKeys.readinessReadings(access, pack) });
    void queryClient.invalidateQueries({ queryKey: packKeys.list(access), exact: true });
  }, [queryClient, access, pack.origin, pack.framework, pack.edition]);
  const seenAdditions = useRef(additions);
  useEffect(() => {
    if (additions === seenAdditions.current) return;
    seenAdditions.current = additions;
    readAgain();
  }, [additions, readAgain]);
  const toast = useActionToast();
  const narrow = useIsNarrow();
  const searchParams = useMemo(() => new URLSearchParams(search), [search]);
  const filter = parseGapFilter(searchParams.get("state"));
  const query = searchParams.get("q") ?? "";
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
  const detailHeading = useRef<HTMLHeadingElement>(null);
  const lastRequirement = useRef<string | null>(null);

  const view = gaps.data?.value;
  const requirements = view?.requirements ?? [];
  const facets = useMemo(() => deriveRequirementFacets(requirements), [requirements]);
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

  const open = useCallback((id: string | null) => {
    onNavigateSearch(packSearch(pack, id ?? undefined, undefined, period, filters));
  }, [onNavigateSearch, pack, period, filters]);
  const readOn = useCallback((next: string | null) => {
    onNavigateSearch(packSearch(pack, selectedId ?? undefined, missing, next, filters));
  }, [onNavigateSearch, pack, selectedId, missing, filters]);
  const updateFilters = useCallback((patch: Partial<PackSearchFilters>) => {
    const nextFilters: PackSearchFilters = { ...filters, ...patch };
    const nextRequirement = requirementMatches(requirements, requirement, nextFilters)
      ? requirement ?? undefined
      : undefined;
    onNavigateSearch(
      packSearch(pack, nextRequirement, undefined, period, nextFilters),
      { replace: true, settled: true },
    );
  }, [filters, onNavigateSearch, pack, period, requirement, requirements]);
  const updateFacet = useCallback((key: RequirementFacetKey, value: string | undefined) => {
    const patch: RequirementFacetFilters = {};
    patch[key] = value;
    updateFilters(patch);
  }, [updateFilters]);
  const clearFilters = useCallback(() => {
    const empty: PackSearchFilters = { state: "all", q: "" };
    const nextRequirement = requirementMatches(requirements, requirement, empty)
      ? requirement ?? undefined
      : undefined;
    onNavigateSearch(
      packSearch(pack, nextRequirement, undefined, period, empty),
      { replace: true, settled: true },
    );
  }, [onNavigateSearch, pack, period, requirement, requirements]);

  // Drop a requirement from the URL once loaded data confirms it is not in the filtered requirement tree.
  useEffect(() => {
    if (gaps.status !== "ready" || !view || missing || !requirement || selected) return;
    onNavigateSearch(packSearch(pack, undefined, undefined, period, filters), { replace: true, settled: true });
  }, [gaps.status, view, missing, requirement, selected, onNavigateSearch, pack, period, filters]);

  const detailShown = Boolean(selected) && !missing;

  // On narrow screens the detail replaces the tree: move focus to its heading, and back to the node on return.
  useLayoutEffect(() => {
    if (!window.matchMedia("(width < 64rem)").matches) return;
    if (detailShown && selectedId !== lastRequirement.current) {
      detailHeading.current?.focus();
      lastRequirement.current = selectedId;
    } else if (!detailShown && lastRequirement.current) {
      document.querySelector<HTMLElement>(`[data-tree-id="${CSS.escape(lastRequirement.current)}"]`)?.focus();
      lastRequirement.current = null;
    }
  }, [selectedId, detailShown]);

  const tree = useMemo(() => buildTree(requirements, keep, selectedId, open, narrow), [requirements, keep, selectedId, open, narrow]);
  useRecordTitle(view && [selected && `${selected.identifier} ${selected.title}`, view.pack.name]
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
        <EmptyState title="Framework unavailable" headingLevel={2}
          description="This framework is not available in the current workspace."
          actions={<Link href={workspaceHref("frameworks")} hasUnderline>All frameworks</Link>} />
      </Page>
    );
  }
  if (!view || readinessInactive) {
    if ((gaps.status === "error" && gaps.failureCode === "pack_inactive") || readinessInactive) {
      return (
        <Page type="register">
          <EmptyState title="Framework not active" headingLevel={2}
            description="Activate this framework from the frameworks list to see its requirements."
            actions={<Link href={workspaceHref("frameworks")} hasUnderline>All frameworks</Link>} />
        </Page>
      );
    }
    return gaps.status === "error" ? (
      <Page type="register">
        <Banner status="error" role="alert" title={<Heading level={2}>Could not load requirements.</Heading>}
          endContent={<Button label="Retry" variant="secondary" onClick={() => void gaps.load()} />} />
      </Page>
    ) : <WorkspacePending view="frameworks" />;
  }

  const parent = selected?.parent ? requirements.find((item) => item.identifier === selected.parent) : undefined;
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
    <>Judged today, not as of <DateText value={reading.readiness.judgedOn} />.</>
  ) : undefined;
  // Refreshes that failed while the last result stays on screen share the page's one banner (DESIGN.md 4.5).
  const staleRequirements = gaps.status === "error";
  const staleReadiness = readinessFailed && reading !== undefined;
  const staleWhen = (
    <>
      {staleRequirements && <>results loaded <CheckTimestamp value={gaps.data!.loadedAt.toISOString()} /></>}
      {staleRequirements && staleReadiness && " and "}
      {staleReadiness && reading && (reading.period
        ? <>readiness as of <DateText value={reading.readiness.judgedOn} />, loaded <DateText value={reading.readiness.asOf} withTime /></>
        : <>readiness as of <DateText value={reading.readiness.asOf} withTime /></>)}
    </>
  );
  // A missing list waits for the readiness it lists in its own skeleton; if the readiness cannot be read, the tree shows.
  const missingList = !missing ? undefined
    : reading ? <MissingList pack={pack} part={missing} readiness={reading.readiness} onClose={() => open(null)} />
      : readiness.isPending || readiness.isPlaceholderData ? <MissingListSkeleton part={missing} />
        : undefined;

  const isIso27001 = pack.origin === "shipped" && pack.framework === "iso-iec-27001" && pack.edition === "2022";
  const headerPrimary = (
    <Button label="Map control" variant="primary"
      onClick={() => startMapping({ requirement: selected && selected.state !== "section" ? selected.identifier : null, controlId: null })} />
  );
  const headerSecondary = view.counts.noControl > 0 ? (
    <Button label="Add starter controls" variant="secondary"
      onClick={(event) => { event.currentTarget.focus(); onAddStarter(); }} />
  ) : undefined;

  const breadcrumbs = (
    <Breadcrumbs label="Framework navigation">
      <BreadcrumbItem href={workspaceHref("frameworks")}>Frameworks</BreadcrumbItem>
      <BreadcrumbItem isCurrent>{view.pack.name}</BreadcrumbItem>
    </Breadcrumbs>
  );

  const staleBanner = (staleRequirements || staleReadiness) ? (
    <Banner status="warning"
      title={<Heading level={2}>{`Could not refresh ${[staleRequirements && "requirements", staleReadiness && "readiness"].filter(Boolean).join(" and ")}.`}</Heading>}
      description={<>Showing {staleWhen}.</>}
      endContent={<Button label="Retry" variant="secondary" onClick={() => {
        if (staleRequirements) void gaps.load();
        if (staleReadiness) void readiness.refetch();
      }} />} />
  ) : undefined;

  const summaryFacts = [
    { label: "Edition", value: <Text>{view.pack.edition}</Text> },
    ...(view.pack.activation
      ? [{ label: "Active since", value: <Text><CheckTimestamp value={view.pack.activation.recordedAt} /></Text> }]
      : []),
    { label: "Requirements", value: <Text hasTabularNumbers>{total}</Text> },
    { label: "No control", value: <Text hasTabularNumbers>{view.counts.noControl}</Text> },
    { label: "Controls mapped", value: <Text hasTabularNumbers>{`${view.counts.mapped} of ${total} have a control`}</Text> },
  ];

  const requirementsRegion = (
    <Region title="Requirements" level={2} headingId="framework-requirements-heading" description={judgedTodayText}>
      <FilterBar label="Filter requirements" count={shown === total ? `${total} requirements` : `${shown} of ${total} requirements`}>
        <TextInput
          label="Search requirements"
          isLabelHidden
          placeholder="Search requirements"
          startIcon="search"
          hasClear
          value={query}
          onChange={(value) => updateFilters({ q: value })}
        />
        <SegmentedControl label="Requirement state" value={filter} onChange={(value) => updateFilters({ state: value as GapFilter })}>
          <SegmentedControlItem value="all" label="All" />
          <SegmentedControlItem value="no_control" label="No control" />
          <SegmentedControlItem value="mapped" label="Mapped" />
        </SegmentedControl>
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
      {tree.length ? <TreeList items={tree} aria-labelledby="framework-requirements-heading" />
        : <EmptyState title="No requirements match" headingLevel={3}
          description="Change or clear the search and filters to see more requirements."
          actions={<Button label="Clear filters" variant="secondary" onClick={clearFilters} />} />}
    </Region>
  );

  const unmappedCitations = view.unmappedCitations.length > 0 ? (
    <Region title="Unmapped citations" level={2} headingId="framework-citations-heading"
      description="Free-text citations on controls that are not yet mapped to this framework. They stay on the control as recorded.">
      <RegisterTable
        kind="records"
        aria-labelledby="framework-citations-heading"
        data={view.unmappedCitations.map((citation) => ({ ...citation, key: `${citation.controlId}:${citation.edition}:${citation.referenceCode}` }))}
        idKey="key"
        columns={[
          { key: "controlTitle", header: "Control", renderCell: (citation) => <Text>{citation.controlTitle}</Text> },
          {
            key: "referenceCode", header: "Citation",
            renderCell: (citation) => (
              <TightStack>
                <MachineText>{citation.referenceCode}</MachineText>
                <Text type="supporting">{citation.edition} edition</Text>
              </TightStack>
            ),
          },
          {
            key: "requirementIdentifier", header: "Action",
            renderCell: (citation) => citation.requirementIdentifier
              ? <Button label="Map" variant="ghost" aria-label={`Map ${citation.controlTitle} to ${citation.requirementIdentifier}`}
                onClick={() => startMapping({ requirement: citation.requirementIdentifier, controlId: citation.controlId })} />
              : <Text type="supporting">No matching requirement</Text>,
          },
        ]}
        narrowColumns={[
          {
            key: "controlTitle", header: "Control",
            renderCell: (citation) => (
              <TightStack>
                <Text>{citation.controlTitle}</Text>
                <InlineFacts
                  items={[
                    <MachineText key="code" as="span" type="supporting">{citation.referenceCode}</MachineText>,
                    `${citation.edition} edition`,
                  ]}
                />
              </TightStack>
            ),
          },
          {
            key: "requirementIdentifier", header: "Action", align: "end",
            renderCell: (citation) => citation.requirementIdentifier
              ? <Button label="Map" variant="ghost" aria-label={`Map ${citation.controlTitle} to ${citation.requirementIdentifier}`}
                onClick={() => startMapping({ requirement: citation.requirementIdentifier, controlId: citation.controlId })} />
              : <Text type="supporting">No matching requirement</Text>,
          },
        ]}
      />
    </Region>
  ) : undefined;

  const detailPane = selected && !missingList ? (
    <ContentStack as="section" aria-labelledby="framework-requirement-heading">
      <TightStack>
        <Breadcrumbs label="Requirement navigation">
          <BreadcrumbItem href={packHref(pack, undefined, undefined, period, filters)}>Requirements</BreadcrumbItem>
          {ancestors.map((ancestor) => (
            <BreadcrumbItem key={ancestor.identifier} href={packHref(pack, ancestor.identifier, undefined, period, filters)}>
              {ancestor.identifier}
            </BreadcrumbItem>
          ))}
          <BreadcrumbItem isCurrent>{selected.identifier}</BreadcrumbItem>
        </Breadcrumbs>
        <Heading id="framework-requirement-heading" level={2} ref={detailHeading} tabIndex={-1}>
          <MachineText as="span" type="inherit">{selected.identifier}</MachineText> {selected.title}
        </Heading>
        {parent && (
          <Text type="supporting" color="secondary">
            {parent.state === "section" ? "Section" : "Parent requirement"}{" "}
            <MachineText as="span" type="supporting">{parent.identifier}</MachineText> {parent.title}
          </Text>
        )}
        {selected.readiness && <ReadinessText state={selected.readiness} />}
        {judgedTodayText && <Text color="secondary">{judgedTodayText}</Text>}
        {selected.description && <Text as="p">{selected.description}</Text>}
        <RequirementLevels requirement={selected} />
      </TightStack>
      {selected.state === "section"
        ? <Text color="secondary">A section groups requirements. Map controls to the requirements inside it.</Text>
        : (
          <>
            <MappedControls requirement={selected}
              onMap={() => startMapping({ requirement: selected.identifier, controlId: null })} />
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
          onFrameworkChanged={gaps.load} />
      )}
    </ContentStack>
  ) : undefined;

  const overlays = (
    <>
      <PackLicenceDrawer pack={view.pack} isOpen={licenceOpen} onClose={() => setLicenceOpen(false)} />
      {mapOpen && (
        <MapControlDrawer access={access} pack={pack} requirements={requirements} start={mapStart} isOpen
          onClose={() => setMapOpen(false)}
          onMapped={(identifier, title) => {
            setMapOpen(false);
            toast.done(`${title} mapped to ${identifier}.`);
            const nextRequirements = requirements.map((item) =>
              item.identifier === identifier ? { ...item, state: "mapped" as const } : item,
            );
            const { keep: nextKeep } = visibleIdentifiers(nextRequirements, filters);
            if (nextKeep.has(identifier)) {
              open(identifier);
            } else if (requirement && !nextKeep.has(requirement)) {
              onNavigateSearch(packSearch(pack, undefined, undefined, period, filters), { replace: true, settled: true });
            }
            void gaps.load();
            readAgain();
          }}
          onScopeFailure={gaps.rejectScope} />
      )}
    </>
  );

  return (
    <Page
      type="overview"
      breadcrumbs={breadcrumbs}
      title={view.pack.name}
      mark={{ kind: "framework", id: view.pack.framework }}
      primaryAction={headerPrimary}
      secondaryActions={headerSecondary}
      notice={staleBanner}
      facts={<Facts placement="page" aria-label="Framework summary" items={summaryFacts} />}
      toolbar={narrow ? (
        <TightStack>
          <OriginLabel pack={view.pack} />
          <PackLicenceTrigger pack={view.pack} onOpen={() => setLicenceOpen(true)} />
          {isIso27001 && (
            <Link href={workspaceHref("iso27001-isms")} hasUnderline>
              Open ISO 27001 ISMS workspace
            </Link>
          )}
        </TightStack>
      ) : (
        <InlineRow>
          <OriginLabel pack={view.pack} />
          <Text type="supporting" color="secondary" aria-hidden="true">·</Text>
          <PackLicenceTrigger pack={view.pack} onOpen={() => setLicenceOpen(true)} />
          {isIso27001 && (
            <>
              <Text type="supporting" color="secondary" aria-hidden="true">·</Text>
              <Text type="supporting">
                <Link href={workspaceHref("iso27001-isms")} type="inherit" hasUnderline>
                  Open ISO 27001 ISMS workspace
                </Link>
              </Text>
            </>
          )}
        </InlineRow>
      )}
      overlays={overlays}
    >
      <ReadinessSummary pack={pack} reading={reading} periods={periods} period={period}
        periodUnavailable={periodUnavailable} failed={readinessFailed} active={missingList ? missing : undefined}
        onRetry={() => void readiness.refetch()} onReadOn={readOn} />
      {reading?.period?.startsOn && (
        <EvidencePeriods period={reading.period} controls={reading.evidencePeriods} />
      )}
      {missingList ?? (
        <SplitView
          embedded
          detailLabel="Selected requirement"
          list={requirementsRegion}
          detail={detailPane}
        />
      )}
      {!missingList && unmappedCitations}
    </Page>
  );
}
