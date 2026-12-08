import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { Selector } from "@astryxdesign/core/Selector";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useMemo, useState } from "react";
import { controlRecordHref } from "../controls/links";
import { packHref } from "../framework-packs/pack-display";
import { riskRecordHref } from "../risk-register/route";
import { workspaceHref } from "../routes/paths";
import {
  FilterBar,
  InlineFact,
  InlineFacts,
  ItemLines,
  MachineText,
  Region,
  RegisterTable,
} from "../ui/layout";
import { GAP_KIND_LABELS } from "./labels";
import { ISO27001_PACK_KEY, type Iso27001Route } from "./route";
import type { IsmsGap, IsmsGapKind } from "./transport";

const GAP_KIND_OPTIONS = [
  { value: "", label: "All gap kinds" },
  ...(Object.keys(GAP_KIND_LABELS) as IsmsGapKind[]).map((kind) => ({
    value: kind,
    label: GAP_KIND_LABELS[kind],
  })),
];

function gapHref(gap: IsmsGap): string {
  switch (gap.targetKind) {
    case "soa_entry":
      return packHref(ISO27001_PACK_KEY, gap.targetId);
    case "evidence_item":
      return controlRecordHref(gap.targetId, { tab: "evidence" });
    case "control":
      return controlRecordHref(gap.targetId, { tab: "evidence" });
    case "check":
      return workspaceHref("evidence", { check: gap.targetId });
    case "policy":
    case "policies":
      return workspaceHref("policies");
    case "risk":
      return riskRecordHref(gap.targetId);
    default:
      return workspaceHref("frameworks");
  }
}

function gapActionLabel(gap: IsmsGap): string {
  switch (gap.targetKind) {
    case "soa_entry":
      return "Map control";
    case "evidence_item":
      return "Open evidence item";
    case "control":
      return gap.kind === "annex_a_evidence_not_defined" ? "Define evidence" : "Open control";
    case "check":
      return "Open check";
    case "policy":
    case "policies":
      return "Open policies";
    case "risk":
      return "Open risk";
    default:
      return "Open record";
  }
}

export default function GapsSection({
  gaps,
  route,
  onNavigate,
}: {
  gaps: readonly IsmsGap[];
  route: Iso27001Route;
  onNavigate: (next: Partial<Iso27001Route>, replace?: boolean) => void;
}) {
  const [searchTerm, setSearchTerm] = useState("");

  const filteredGaps = useMemo(() => {
    const term = searchTerm.trim().toLowerCase();
    return gaps.filter((gap) => {
      if (route.gapKind && gap.kind !== route.gapKind) return false;
      if (term) {
        const hay = `${gap.referenceCode ?? ""} ${gap.title} ${gap.detail} ${GAP_KIND_LABELS[gap.kind]}`.toLowerCase();
        if (!hay.includes(term)) return false;
      }
      return true;
    });
  }, [gaps, route.gapKind, searchTerm]);

  const hasFilters = Boolean(route.gapKind || searchTerm.trim());

  const columns: TableColumn<IsmsGap>[] = [
    {
      key: "kind",
      header: "Gap kind",
      width: proportional(1.4, { minWidth: 0 }),
      renderCell: (gap) => (
        <Text weight={gap.kind === "annex_a_evidence_not_defined" ? "semibold" : undefined}>
          {GAP_KIND_LABELS[gap.kind]}
        </Text>
      ),
    },
    {
      key: "reference",
      header: "Reference",
      width: proportional(0.8, { minWidth: 0 }),
      renderCell: (gap) => (
        gap.referenceCode ? <MachineText>{gap.referenceCode}</MachineText> : <Text color="secondary">—</Text>
      ),
    },
    {
      key: "title",
      header: "Record & detail",
      width: proportional(2.8, { minWidth: 0 }),
      renderCell: (gap) => (
        <ItemLines
          lead={(
            <Link href={gapHref(gap)} hasUnderline>
              {gap.title}
            </Link>
          )}
          body={gap.detail}
        />
      ),
    },
    {
      key: "action",
      header: "Next step",
      width: proportional(1.0, { minWidth: 0 }),
      renderCell: (gap) => (
        <Link href={gapHref(gap)} hasUnderline>
          {gapActionLabel(gap)}
        </Link>
      ),
    },
  ];

  const narrowColumns: TableColumn<IsmsGap>[] = [
    {
      key: "title",
      header: "Gap",
      renderCell: (gap) => (
        <ItemLines
          lead={(
            <Link href={gapHref(gap)} hasUnderline>
              {gap.title}
            </Link>
          )}
          supporting={(
            <InlineFacts>
              <InlineFact>{GAP_KIND_LABELS[gap.kind]}</InlineFact>
              {gap.referenceCode && <InlineFact><MachineText as="span">{gap.referenceCode}</MachineText></InlineFact>}
            </InlineFacts>
          )}
          body={gap.detail}
        />
      ),
    },
  ];

  return (
    <Region
      title="ISO 27001 ISMS gaps"
      description="Applicable Annex A controls without a linked control or defined/current evidence, untreated risks, unapproved accepted risks, and overdue treatment items."
    >
      <FilterBar
        label="Filter ISMS gaps"
        count={`Showing ${filteredGaps.length} of ${gaps.length} open ${gaps.length === 1 ? "gap" : "gaps"}`}
      >
        <TextInput
          label="Search gaps"
          isLabelHidden
          placeholder="Search code, title, or detail"
          type="search"
          value={searchTerm}
          onChange={setSearchTerm}
        />
        <Selector
          label="Gap kind"
          isLabelHidden
          options={GAP_KIND_OPTIONS}
          value={route.gapKind ?? ""}
          onChange={(value) => {
            const nextKind = value && Object.hasOwn(GAP_KIND_LABELS, value)
              ? (value as IsmsGapKind)
              : null;
            onNavigate({ gapKind: nextKind }, true);
          }}
        />
      </FilterBar>

      <RegisterTable<IsmsGap>
        kind="records"
        aria-label="ISO 27001 ISMS gaps"
        data={filteredGaps}
        idKey="id"
        columns={columns}
        narrowColumns={narrowColumns}
        emptyState={hasFilters ? (
          <EmptyState
            isCompact
            headingLevel={3}
            title="No gaps match the current filter"
            description="Change or clear the filters to see all open gaps."
            actions={(
              <Button
                label="Clear filters"
                variant="secondary"
                onClick={() => {
                  setSearchTerm("");
                  onNavigate({ gapKind: null }, true);
                }}
              />
            )}
          />
        ) : (
          <EmptyState
            isCompact
            headingLevel={3}
            title="No open ISMS gaps found"
            description="Applicable Annex A controls, risk treatments, acceptances, and treatment plan items have no open gaps right now."
          />
        )}
      />
    </Region>
  );
}
