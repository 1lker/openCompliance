import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Icon } from "@astryxdesign/core/Icon";
import { Link } from "@astryxdesign/core/Link";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { SegmentedControl, SegmentedControlItem } from "@astryxdesign/core/SegmentedControl";
import { Table } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { TreeList, type TreeListItemData } from "@astryxdesign/core/TreeList";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useLayoutEffect, useMemo, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { WorkspacePending } from "../WorkspaceFeedback";
import { OriginLabel, packHref } from "./FrameworkPacks";
import MapControlDrawer from "./MapControlDrawer";
import { readGaps, type GapView as Gaps, type PackKey, type Requirement } from "./transport";
import { useFrameworkResource } from "./useFrameworkPacks";

type Filter = "all" | "no_control" | "mapped";

function NoControl() {
  return (
    <HStack gap={1} vAlign="center" className="framework-no-control">
      <Icon icon="warning" color="warning" size="sm" />
      <Text>No control</Text>
    </HStack>
  );
}

function visibleIdentifiers(requirements: Requirement[], filter: Filter, query: string) {
  const byId = new Map(requirements.map((requirement) => [requirement.identifier, requirement]));
  const needle = query.trim().toLowerCase();
  const keep = new Set<string>();
  for (const requirement of requirements) {
    if (requirement.state === "section") continue;
    if (filter !== "all" && requirement.state !== filter) continue;
    if (needle && !`${requirement.identifier} ${requirement.title}`.toLowerCase().includes(needle)) continue;
    let current: Requirement | undefined = requirement;
    while (current && !keep.has(current.identifier)) {
      keep.add(current.identifier);
      current = current.parent ? byId.get(current.parent) : undefined;
    }
  }
  return keep;
}

function buildTree(requirements: Requirement[], keep: Set<string>, selected: string | null, open: (id: string) => void) {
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
      label: <Text><Text className="framework-mono">{requirement.identifier}</Text> {requirement.title}</Text>,
      endContent: requirement.state === "no_control" ? <NoControl />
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

export default function GapView({ access, pack, requirement, onNavigateSearch, onAccessChange }: {
  access: WorkspaceAccess;
  pack: PackKey;
  requirement: string | null;
  onNavigateSearch: (nextSearch: string, options?: { replace?: boolean }) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const read = useCallback((signal: AbortSignal) => readGaps(access, pack, signal), [access, pack.origin, pack.framework, pack.edition]); // eslint-disable-line react-hooks/exhaustive-deps
  const gaps = useFrameworkResource<Gaps>(read, onAccessChange);
  const [filter, setFilter] = useState<Filter>("all");
  const [query, setQuery] = useState("");
  const [mapOpen, setMapOpen] = useState(false);
  const [mapped, setMapped] = useState("");
  const detailHeading = useRef<HTMLHeadingElement>(null);
  const mapButton = useRef<HTMLButtonElement>(null);
  const lastRequirement = useRef<string | null>(null);

  const open = useCallback((id: string | null) => {
    onNavigateSearch(packHref(pack, id ?? undefined).slice(1));
  }, [onNavigateSearch, pack]);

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
  const keep = useMemo(() => visibleIdentifiers(requirements, filter, query), [requirements, filter, query]);
  const tree = useMemo(() => buildTree(requirements, keep, requirement, open), [requirements, keep, requirement, open]);

  if (gaps.status === "unavailable") {
    return <EmptyState title="Framework unavailable" headingLevel={2}
      description="This framework is not available in the current workspace."
      actions={<Link href="/?view=frameworks" hasUnderline>Back to frameworks</Link>} />;
  }
  if (!view) {
    if (gaps.status === "error" && gaps.failureCode === "pack_inactive") {
      return <EmptyState title="Framework not active" headingLevel={2}
        description="Activate this framework from the frameworks list to see its requirements."
        actions={<Link href="/?view=frameworks" hasUnderline>Back to frameworks</Link>} />;
    }
    return gaps.status === "error" ? (
      <Banner status="error" role="alert" title="Could not load requirements."
        endContent={<Button label="Retry" variant="secondary" onClick={() => void gaps.load()} />} />
    ) : <WorkspacePending view="frameworks" />;
  }

  const selected = requirements.find((item) => item.identifier === requirement);
  const total = view.counts.noControl + view.counts.mapped;
  const mappable = selected && selected.state !== "section";

  return (
    <VStack gap={4} className="framework-packs">
      <Link href="/?view=frameworks" hasUnderline>Back to frameworks</Link>
      <HStack gap={3} wrap="wrap" hAlign="between" vAlign="center" className="framework-packs-header">
        <VStack gap={1}>
          <Heading level={2}>{view.pack.name}</Heading>
          <HStack gap={2} vAlign="center" wrap="wrap">
            <Text type="supporting">Edition <Text className="framework-mono">{view.pack.edition}</Text></Text>
            <OriginLabel pack={view.pack} />
          </HStack>
        </VStack>
        <HStack gap={2} vAlign="center" wrap="wrap">
          {!mappable && <Text type="supporting">Select a requirement to map a control.</Text>}
          <Button ref={mapButton} label="Map control" isDisabled={!mappable} onClick={() => setMapOpen(true)} />
        </HStack>
      </HStack>
      {gaps.status === "error" && (
        <Banner status="error" role="alert" title="Could not refresh requirements."
          description={`Showing results loaded ${gaps.data!.loadedAt.toISOString().slice(0, 16).replace("T", " ")} UTC.`}
          endContent={<Button label="Retry" variant="secondary" onClick={() => void gaps.load()} />} />
      )}
      {mapped && <Text as="p" role="status">{mapped}</Text>}
      <Text as="p" className="framework-count">
        {view.counts.noControl} of {total} requirements have no control · {view.counts.mapped} of {total} mapped
      </Text>
      <HStack gap={3} wrap="wrap" vAlign="end" className="framework-filters">
        <TextInput label="Search requirements" value={query} onChange={setQuery} />
        <SegmentedControl label="Requirement state" value={filter} onChange={(value) => setFilter(value as Filter)}>
          <SegmentedControlItem value="all" label="All" />
          <SegmentedControlItem value="no_control" label="No control" />
          <SegmentedControlItem value="mapped" label="Mapped" />
        </SegmentedControl>
      </HStack>
      <HStack gap={4} className="framework-gap-layout" data-has-detail={selected ? "true" : undefined}>
        <VStack gap={2} className="framework-tree">
          {tree.length ? <TreeList items={tree} density="compact" header={<Heading level={3}>Requirements</Heading>} />
            : <EmptyState title="No requirements match" headingLevel={2}
              actions={<Button label="Clear filters" variant="secondary" onClick={() => { setFilter("all"); setQuery(""); }} />} />}
        </VStack>
        {selected && (
          <VStack gap={3} className="framework-detail" as="section" aria-labelledby="framework-requirement-heading">
            <Button label="Back to requirements" variant="ghost" className="framework-detail-back" onClick={() => open(null)} />
            <Heading id="framework-requirement-heading" level={3} ref={detailHeading} tabIndex={-1}>
              <Text className="framework-mono">{selected.identifier}</Text> {selected.title}
            </Heading>
            <MetadataList label={{ position: "top" }}>
              <MetadataListItem label="State">
                {selected.state === "no_control" ? <NoControl /> : selected.state === "mapped"
                  ? <Text>{selected.controls.length} mapped</Text> : <Text>Section</Text>}
              </MetadataListItem>
              {selected.parent && <MetadataListItem label="Section"><Text className="framework-mono">{selected.parent}</Text></MetadataListItem>}
              {selected.description && <MetadataListItem label="Description"><Text>{selected.description}</Text></MetadataListItem>}
            </MetadataList>
            {selected.state !== "section" && (
              <Table
                data={selected.controls.map((control) => ({ ...control }))}
                idKey="controlId"
                emptyState={<EmptyState title="No control mapped" description="Use Map control to link a control to this requirement." isCompact />}
                columns={[
                  { key: "title", header: "Control", renderCell: (control) => <Link href={`/?view=controls&control=${encodeURIComponent(control.controlId)}`} hasUnderline>{control.title}</Link> },
                  { key: "ownerMemberId", header: "Owner", renderCell: (control) => <Text className="framework-mono">{control.ownerMemberId}</Text> },
                  { key: "applicability", header: "Applicability", renderCell: (control) => <Text>{control.applicability === "excluded" ? "Excluded" : "Applicable"}</Text> },
                ]}
              />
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
              { key: "referenceCode", header: "Citation", renderCell: (citation) => <Text className="framework-mono">{citation.referenceCode} ({citation.edition})</Text> },
              {
                key: "requirementIdentifier", header: "Action",
                renderCell: (citation) => citation.requirementIdentifier
                  ? <Link href={packHref(pack, citation.requirementIdentifier)} hasUnderline>Map to {citation.requirementIdentifier}</Link>
                  : <Text type="supporting">No matching requirement</Text>,
              },
            ]}
          />
        </VStack>
      )}
      {selected && mappable && (
        <MapControlDrawer access={access} pack={pack} requirement={selected} isOpen={mapOpen}
          onClose={() => { setMapOpen(false); mapButton.current?.focus(); }}
          onMapped={(title) => { setMapOpen(false); setMapped(`${title} mapped to ${selected.identifier}.`); void gaps.load(); mapButton.current?.focus(); }}
          onScopeFailure={gaps.rejectScope} />
      )}
    </VStack>
  );
}
