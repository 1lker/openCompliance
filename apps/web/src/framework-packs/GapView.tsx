import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { SegmentedControl, SegmentedControlItem } from "@astryxdesign/core/SegmentedControl";
import { Table } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { TreeList, type TreeListItemData } from "@astryxdesign/core/TreeList";
import { VStack } from "@astryxdesign/core/VStack";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { CheckTimestamp } from "../WorkspaceOverview";
import { WorkspacePending } from "../WorkspaceFeedback";
import RequirementConnectors from "../connector-coverage/RequirementConnectors";
import MapControlDrawer, { type MapStart } from "./MapControlDrawer";
import PackLicence from "./PackLicence";
import RequirementControlTests from "./RequirementControlTests";
import RequirementLevels from "./RequirementLevels";
import { OriginLabel, packSearch } from "./pack-display";
import { readGaps, type GapView as Gaps, type MappedControl, type PackKey, type Requirement } from "./transport";
import { isScopeFailure, useFrameworkResource, useIsNarrow } from "./useFrameworkPacks";
import { packKeys, readinessQuery } from "./queries";
import { EvidencePeriods, MissingList, MissingListSkeleton, ReadinessSummary, type MissingPart } from "./Readiness";
import { ReadinessText } from "../ui/status/ReadinessText";
import { DocumentsNotCollectedText } from "../ui/status/DocumentsNotCollectedText";
import { FreshnessText } from "../ui/status/FreshnessText";
import { PinnedChecksText } from "../ui/status/PinnedChecksText";
import { DateText } from "../ui/DateText";
import { Fact } from "../ui/Fact";
import { NO_OWNER_LABEL, Person, personName, personStatus } from "../ui/Person";
import { CoverageText } from "../ui/status/CoverageText";
import PolicyStatus, { InForceNote } from "../policies/PolicyStatus";
import "./framework-packs.css";
import { useActionToast } from "../ui/feedback";
import { Mark } from "../ui/marks/Mark";
import { workspaceHref } from "../routes/paths";
import { useRecordTitle } from "../ui/documentTitle";
import { controlHref } from "../controls/links";
import { ControlApiError } from "../controls/transport";

type Filter = "all" | "no_control" | "mapped";

function Code({ children }: { children: string }) {
  return <Text className="framework-mono">{children}</Text>;
}

/**
 * The requirements that match the filter and search, and every node to keep in the tree: the
 * matches and their ancestors. An ancestor may itself be a requirement that does not match.
 */
function visibleIdentifiers(requirements: Requirement[], filter: Filter, query: string) {
  const byId = new Map(requirements.map((requirement) => [requirement.identifier, requirement]));
  const needle = query.trim().toLowerCase();
  const keep = new Set<string>();
  let matches = 0;
  for (const requirement of requirements) {
    if (requirement.state === "section") continue;
    if (filter !== "all" && requirement.state !== filter) continue;
    if (needle && !`${requirement.identifier} ${requirement.title}`.toLowerCase().includes(needle)) continue;
    matches += 1;
    let current: Requirement | undefined = requirement;
    while (current && !keep.has(current.identifier)) {
      keep.add(current.identifier);
      current = current.parent ? byId.get(current.parent) : undefined;
    }
  }
  return { keep, matches };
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
    return {
      id: requirement.identifier,
      label: <Text><Code>{requirement.identifier}</Code> {requirement.title}</Text>,
      endContent: requirement.state === "no_control" ? <CoverageText coverage="no_control" />
        : requirement.state === "mapped" && requirement.readiness
          ? <ReadinessText state={requirement.readiness} detail={narrow ? undefined : <span className="framework-count">{requirement.controls.length} mapped</span>} />
          : requirement.state === "mapped" ? <Text type="supporting" className="framework-count">{requirement.controls.length} mapped</Text>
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
  const freshness = <FreshnessText state={evidence.freshness.state} date={evidence.freshness.date} />;
  const documents = <DocumentsNotCollectedText count={evidence.documentsNotCollected} />;
  const checks = <PinnedChecksText {...evidence.checks} />;
  if (!inline) return <VStack gap={1}>{freshness}{documents}{checks}</VStack>;
  const pinned = evidence.checks.passed + evidence.checks.failed + evidence.checks.insufficientEvidence + evidence.checks.notReported > 0;
  return (
    <Text className="oc-facts-line">
      <Fact>{freshness}</Fact>
      {evidence.documentsNotCollected > 0 && <Fact>{documents}</Fact>}
      {pinned && <Fact>{checks}</Fact>}
    </Text>
  );
}

function MappedControls({ requirement, narrow, onMap }: { requirement: Requirement; narrow: boolean; onMap: () => void }) {
  const rows = requirement.controls.map((control) => ({ ...control }));
  const applicability = (value: string) => (value === "excluded" ? "Excluded" : "Applicable");
  return (
    <VStack as="section" gap={2} aria-labelledby="framework-mapped-heading">
      <HStack gap={3} wrap="wrap" hAlign="between" vAlign="center">
        <Text id="framework-mapped-heading" type="label" weight="semibold">Mapped controls</Text>
        <Button label="Map control" variant="secondary" onClick={onMap} />
      </HStack>
      <Table
        data={rows}
        idKey="controlId"
        emptyState={<EmptyState title="No control mapped" isCompact
          description={requirement.notAdopted.length > 0
            ? `Not adopted from the starter set: ${requirement.notAdopted.map((entry) => entry.title).join(", ")}. Map a control to cover this requirement.`
            : "Map a control to cover this requirement."} />}
        columns={narrow ? [
          {
            key: "title", header: "Control",
            renderCell: (control) => (
              <VStack gap={1}>
                <Text type="body"><Link href={controlHref(control.controlId)} hasUnderline>{control.title}</Link></Text>
                <Text type="supporting" className="oc-facts-line">
                  <Fact>{applicability(control.applicability)}</Fact>
                  <Fact>mapped <CheckTimestamp value={control.mappedAt} /></Fact>
                  <Fact>{control.owner ? `Owned by ${personName(control.owner)}` : NO_OWNER_LABEL}</Fact>
                  {personStatus(control.owner) && <Fact>{personStatus(control.owner)}</Fact>}
                </Text>
                <ControlEvidenceText control={control} inline />
              </VStack>
            ),
          },
        ] : [
          {
            key: "title", header: "Control",
            renderCell: (control) => (
              <VStack gap={1}>
                <Link href={controlHref(control.controlId)} hasUnderline>{control.title}</Link>
                <Text type="supporting">{applicability(control.applicability)} · mapped <CheckTimestamp value={control.mappedAt} /></Text>
              </VStack>
            ),
          },
          { key: "owner", header: "Owner", renderCell: (control) => <Person person={control.owner ?? null} inline /> },
          { key: "evidence", header: "Evidence", renderCell: (control) => <ControlEvidenceText control={control} /> },
        ]}
      />
    </VStack>
  );
}

/** Policies linked to the controls mapped to a requirement. Linking happens on the policy. */
function RequirementPolicies({ requirement }: { requirement: Requirement }) {
  const { policies } = requirement;
  return (
    <VStack as="section" gap={2} aria-labelledby="framework-policies-heading">
      <Text id="framework-policies-heading" type="label" weight="semibold">Linked policies</Text>
      {policies.length === 0 ? (
        <Text type="supporting" color="secondary">No policy is linked to the controls mapped here. <Link href={workspaceHref("policies")} type="inherit" hasUnderline>Link one from Policies</Link></Text>
      ) : (
        <VStack as="ul" gap={2} aria-label="Linked policies">
          {policies.map((policy) => (
            <VStack as="li" gap={1} key={policy.policyId}>
              <Text weight="semibold" dir="auto">{policy.title}</Text>
              <PolicyStatus state={policy.state} revision={policy.currentRevision} />
              <InForceNote policy={policy} />
            </VStack>
          ))}
        </VStack>
      )}
    </VStack>
  );
}

export default function GapView({ access, pack, requirement, missing, period, onNavigateSearch, onAccessChange, onAddStarter, additions }: {
  access: WorkspaceAccess;
  pack: PackKey;
  requirement: string | null;
  /** The readiness part whose missing items are listed in place of the requirements. */
  missing?: MissingPart;
  /** The closed audit period whose last day the readiness is read as of; today's without one. */
  period: string | null;
  onNavigateSearch: (nextSearch: string, options?: { replace?: boolean }) => void;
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
  const [filter, setFilter] = useState<Filter>("all");
  const [query, setQuery] = useState("");
  const [mapOpen, setMapOpen] = useState(false);
  const [mapStart, setMapStart] = useState<MapStart>({ requirement: null, controlId: null });
  const detailHeading = useRef<HTMLHeadingElement>(null);
  const lastRequirement = useRef<string | null>(null);

  const open = useCallback((id: string | null) => {
    onNavigateSearch(packSearch(pack, id ?? undefined, undefined, period));
  }, [onNavigateSearch, pack, period]);
  const readOn = useCallback((next: string | null) => {
    onNavigateSearch(packSearch(pack, requirement ?? undefined, missing, next));
  }, [onNavigateSearch, pack, requirement, missing]);

  const view = gaps.data?.value;
  const detailShown = Boolean(view?.requirements.some((item) => item.identifier === requirement));

  // On narrow screens the detail replaces the tree: move focus to its heading, and back to the node on return.
  useLayoutEffect(() => {
    if (!window.matchMedia("(max-width: 1023px)").matches) return;
    if (detailShown && requirement !== lastRequirement.current) {
      detailHeading.current?.focus();
      lastRequirement.current = requirement;
    } else if (!requirement && lastRequirement.current) {
      document.querySelector<HTMLElement>(`[data-tree-id="${CSS.escape(lastRequirement.current)}"]`)?.focus();
      lastRequirement.current = null;
    }
  }, [requirement, detailShown]);

  const requirements = view?.requirements ?? [];
  const { keep, matches: shown } = useMemo(() => visibleIdentifiers(requirements, filter, query), [requirements, filter, query]);
  const tree = useMemo(() => buildTree(requirements, keep, requirement, open, narrow), [requirements, keep, requirement, open, narrow]);
  const openRequirement = requirements.find((item) => item.identifier === requirement);
  useRecordTitle(view && [openRequirement && `${openRequirement.identifier} ${openRequirement.title}`, view.pack.name]
    .filter(Boolean).join(" · "));

  const readinessFailure = readiness.error;
  // A period that is not a closed audit period of this framework leaves the page as it is and offers today's figure.
  const periodUnavailable = period !== null && readinessFailure instanceof ControlApiError
    && (readinessFailure.status === 400 || (readinessFailure.status === 404 && readinessFailure.code === "audit_period_unavailable"));
  const readinessUnavailable = readinessFailure !== null && !periodUnavailable && isScopeFailure(readinessFailure);
  const readinessInactive = readinessFailure instanceof ApiError && readinessFailure.status === 409
    && "code" in readinessFailure && readinessFailure.code === "pack_inactive";

  if (gaps.status === "unavailable" || readinessUnavailable) {
    return <EmptyState title="Framework unavailable" headingLevel={2}
      description="This framework is not available in the current workspace."
      actions={<Link href={workspaceHref("frameworks")} hasUnderline>All frameworks</Link>} />;
  }
  if (!view || readinessInactive) {
    if ((gaps.status === "error" && gaps.failureCode === "pack_inactive") || readinessInactive) {
      return <EmptyState title="Framework not active" headingLevel={2}
        description="Activate this framework from the frameworks list to see its requirements."
        actions={<Link href={workspaceHref("frameworks")} hasUnderline>All frameworks</Link>} />;
    }
    return gaps.status === "error" ? (
      <Banner status="error" role="alert" title="Could not load requirements."
        endContent={<Button label="Retry" variant="secondary" onClick={() => void gaps.load()} />} />
    ) : <WorkspacePending view="frameworks" />;
  }

  const selected = requirements.find((item) => item.identifier === requirement);
  const parent = selected?.parent ? requirements.find((item) => item.identifier === selected.parent) : undefined;
  const total = view.counts.noControl + view.counts.mapped;
  const startMapping = (start: MapStart) => { setMapStart(start); setMapOpen(true); };

  const readinessFailed = readiness.isError && !periodUnavailable;
  // Another period's reading stands in only for its period list while this one is read; its figure is never shown.
  // A period that is not available withdraws the last reading of it, its periods and its lists.
  const reading = readiness.isPlaceholderData || periodUnavailable ? undefined : readiness.data;
  const periods = periodUnavailable ? [] : readiness.data?.periods ?? [];
  // The requirements and a requirement's detail are judged today, also while a closed audit period is read above.
  const judgedToday = reading?.period ? (
    <Text type="supporting" color="secondary">
      Judged today, not as of <DateText value={reading.readiness.judgedOn} />.
    </Text>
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
    : reading ? <MissingList pack={pack} part={missing} readiness={reading.readiness} narrow={narrow} onClose={() => open(null)} />
      : readiness.isPending || readiness.isPlaceholderData ? <MissingListSkeleton part={missing} />
        : undefined;

  return (
    <VStack gap={4} className="framework-packs" data-has-detail={selected && !missingList ? "true" : undefined}>
      <VStack as="header" gap={3} className="framework-strip">
        <div className="framework-strip-header">
          <VStack gap={1} className="framework-strip-summary">
            <HStack gap={3} wrap="wrap" vAlign="center">
              <Mark kind="framework" id={view.pack.framework} size="lg"><Heading level={2}>{view.pack.name}</Heading></Mark>
              <OriginLabel pack={view.pack} />
            </HStack>
            <PackLicence pack={view.pack} />
          </VStack>
          <HStack gap={2} wrap="wrap" className="framework-strip-actions">
            {view.counts.noControl > 0 && (
              <Button label="Add starter controls" variant="secondary" className="framework-strip-action"
                onClick={(event) => { event.currentTarget.focus(); onAddStarter(); }} />
            )}
            <Button label="Map control" variant="primary" className="framework-strip-action"
              onClick={() => startMapping({ requirement: selected && selected.state !== "section" ? selected.identifier : null, controlId: null })} />
          </HStack>
        </div>
        <MetadataList orientation="horizontal" aria-label="Framework summary">
          <MetadataListItem label="Edition"><Text>{view.pack.edition}</Text></MetadataListItem>
          {view.pack.activation && (
            <MetadataListItem label="Active since"><Text><CheckTimestamp value={view.pack.activation.recordedAt} /></Text></MetadataListItem>
          )}
          <MetadataListItem label="Requirements"><Text className="framework-count">{total}</Text></MetadataListItem>
          <MetadataListItem label="No control"><Text className="framework-count">{view.counts.noControl}</Text></MetadataListItem>
          <MetadataListItem label="Mapped"><Text className="framework-count">{view.counts.mapped}</Text></MetadataListItem>
        </MetadataList>
      </VStack>
      {(staleRequirements || staleReadiness) && (
        <Banner status="warning"
          title={`Could not refresh ${[staleRequirements && "requirements", staleReadiness && "readiness"].filter(Boolean).join(" and ")}.`}
          description={<>Showing {staleWhen}.</>}
          endContent={<Button label="Retry" variant="secondary" onClick={() => {
            if (staleRequirements) void gaps.load();
            if (staleReadiness) void readiness.refetch();
          }} />} />
      )}
      <ReadinessSummary pack={pack} reading={reading} periods={periods} period={period}
        periodUnavailable={periodUnavailable} failed={readinessFailed} active={missingList ? missing : undefined}
        narrow={narrow} onRetry={() => void readiness.refetch()} onReadOn={readOn} />
      {reading?.period?.startsOn && (
        <EvidencePeriods period={reading.period} controls={reading.evidencePeriods} narrow={narrow} />
      )}
      {missingList ?? (<>
      <HStack gap={4} className="framework-gap-layout">
        <VStack as="section" gap={2} aria-labelledby="framework-requirements-heading" className="framework-requirements">
          <VStack gap={1}>
            <Heading id="framework-requirements-heading" level={3}>Requirements</Heading>
            {judgedToday}
          </VStack>
          <HStack gap={3} wrap="wrap" vAlign="end" className="framework-filters">
            <TextInput label="Search requirements" value={query} onChange={setQuery} />
            <SegmentedControl label="Requirement state" value={filter} onChange={(value) => setFilter(value as Filter)}>
              <SegmentedControlItem value="all" label="All" />
              <SegmentedControlItem value="no_control" label="No control" />
              <SegmentedControlItem value="mapped" label="Mapped" />
            </SegmentedControl>
            <Text type="supporting" role="status" className="framework-result-count">
              {shown === total ? `${total} requirements` : `${shown} of ${total} requirements`}
            </Text>
          </HStack>
          {tree.length ? <TreeList items={tree} density="compact" aria-labelledby="framework-requirements-heading" />
            : <EmptyState title="No requirements match" headingLevel={2}
              actions={<Button label="Clear filters" variant="secondary" onClick={() => { setFilter("all"); setQuery(""); }} />} />}
        </VStack>
        {selected && (
          <VStack gap={4} className="framework-detail" as="section" aria-labelledby="framework-requirement-heading">
            <Button label="Back to requirements" variant="ghost" className="framework-detail-back" onClick={() => open(null)} />
            <VStack gap={2}>
              <Heading id="framework-requirement-heading" level={3} ref={detailHeading} tabIndex={-1}>
                <Code>{selected.identifier}</Code> {selected.title}
              </Heading>
              {parent && (
                <Text type="supporting">
                  {parent.state === "section" ? "Section" : "Parent requirement"}{" "}
                  <Text type="supporting" className="framework-mono">{parent.identifier}</Text> {parent.title}
                </Text>
              )}
              {selected.readiness && <ReadinessText state={selected.readiness} />}
              {judgedToday}
              {selected.description && <Text as="p">{selected.description}</Text>}
              <RequirementLevels requirement={selected} />
            </VStack>
            {selected.state === "section"
              ? <Text type="supporting">A section groups requirements. Map controls to the requirements inside it.</Text>
              : (
                <>
                  <MappedControls requirement={selected} narrow={narrow}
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
          </VStack>
        )}
      </HStack>
      {view.unmappedCitations.length > 0 && (
        <VStack gap={2} as="section" aria-labelledby="framework-citations-heading">
          <Heading id="framework-citations-heading" level={3}>Unmapped citations</Heading>
          <Text type="supporting">Free-text citations on controls that are not yet mapped to this framework. They stay on the control as recorded.</Text>
          <Table
            data={view.unmappedCitations.map((citation) => ({ ...citation, key: `${citation.controlId}:${citation.edition}:${citation.referenceCode}` }))}
            idKey="key"
            columns={[
              { key: "controlTitle", header: "Control", renderCell: (citation) => <Text>{citation.controlTitle}</Text> },
              {
                key: "referenceCode", header: "Citation",
                renderCell: (citation) => (
                  <VStack gap={1}>
                    <Code>{citation.referenceCode}</Code>
                    <Text type="supporting">{citation.edition} edition</Text>
                  </VStack>
                ),
              },
              {
                key: "requirementIdentifier", header: "Action",
                renderCell: (citation) => citation.requirementIdentifier
                  ? <Button label="Map" size="sm" variant="secondary" aria-label={`Map ${citation.controlTitle} to ${citation.requirementIdentifier}`}
                    onClick={() => startMapping({ requirement: citation.requirementIdentifier, controlId: citation.controlId })} />
                  : <Text type="supporting">No matching requirement</Text>,
              },
            ]}
          />
        </VStack>
      )}
      </>)}
      <MapControlDrawer access={access} pack={pack} requirements={requirements} start={mapStart} isOpen={mapOpen}
        onClose={() => setMapOpen(false)}
        onMapped={(identifier, title) => {
          setMapOpen(false);
          toast.done(`${title} mapped to ${identifier}.`);
          open(identifier);
          void gaps.load();
          readAgain();
        }}
        onScopeFailure={gaps.rejectScope} />
    </VStack>
  );
}
