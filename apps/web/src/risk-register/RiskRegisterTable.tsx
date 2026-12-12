import { Link } from "@astryxdesign/core/Link";
import { proportional, type TableColumn, type TablePlugin } from "@astryxdesign/core/Table";
import type { ReactNode, Ref } from "react";
import { InlineFacts, ItemLines, RegisterTable } from "../ui/layout";
import { personName, personStatus, UNKNOWN_MEMBER_LABEL } from "../ui/Person";
import { isPlainLinkClick } from "../ui/plainLinkClick";
import { riskPeekHref, riskRecordHref } from "./route";
import { riskRatingCompact, RiskStatusCell, riskTreatmentLabel, treatmentActivitySummary } from "./riskStatus";
import type { Risk } from "./transport";

function ownerFact(risk: Risk): string {
  const name = risk.owner ? personName(risk.owner) : UNKNOWN_MEMBER_LABEL;
  const status = personStatus(risk.owner, risk.ownerActive);
  return status ? `${name} (${status})` : name;
}

/** The facts that sit under a risk's title: owner, likelihood and impact, treatment. */
function riskMetaFacts(risk: Risk) {
  const treatment = riskTreatmentLabel(risk);
  const activity = risk.treatment ? null : treatmentActivitySummary(risk);
  return [
    ownerFact(risk),
    riskRatingCompact(risk) ?? "Not assessed",
    activity ? `${treatment}, strategy not set` : (treatment ?? "Treatment not set"),
  ];
}

/**
 * Below 640 px a register row stacks into three layers (DESIGN.md 4.3, DESIGN-GATE check 5):
 * title link straight to the full risk record page, one supporting line of separated facts, and status.
 */
function NarrowRiskRow({
  risk,
  isCurrent,
  searchQuery,
}: {
  risk: Risk;
  isCurrent: boolean;
  searchQuery?: string;
}) {
  return (
    <ItemLines
      lead={(
        <Link href={riskRecordHref(risk.id, undefined, searchQuery)} aria-current={isCurrent ? "true" : undefined}>
          {risk.title}
        </Link>
      )}
      supporting={<InlineFacts items={riskMetaFacts(risk)} />}
    >
      <RiskStatusCell risk={risk} />
    </ItemLines>
  );
}

/**
 * The Risk register as one row per risk (DESIGN.md 1.9, 4.3): the title with one line of owner, likelihood
 * and impact, and treatment under it, then the status. The whole row opens the peek beside the list (or the
 * full page below 640 px).
 */
export default function RiskRegisterTable({
  risks,
  currentId,
  onOpenPeek,
  pagination,
  recentlySavedRowId,
  onRecentlySavedEnd,
  plugins,
  tableRef,
  ariaBusy,
  searchQuery,
}: {
  risks: readonly Risk[];
  /** Risk ID currently open in the side peek, marked with aria-current. */
  currentId: string | null;
  onOpenPeek?: (riskId: string) => void;
  pagination?: ReactNode;
  recentlySavedRowId?: string | number | null;
  onRecentlySavedEnd?: () => void;
  plugins?: Record<string, TablePlugin<Risk>>;
  tableRef?: Ref<HTMLTableElement>;
  ariaBusy?: boolean;
  searchQuery?: string;
}) {
  const narrowColumns: TableColumn<Risk>[] = [{
    key: "risk",
    header: "Risk",
    width: proportional(1, { minWidth: 0 }),
    renderCell: (risk) => <NarrowRiskRow risk={risk} isCurrent={currentId === risk.id} searchQuery={searchQuery} />,
  }];

  const columns: TableColumn<Risk>[] = [
    {
      key: "title",
      header: "Risk",
      width: proportional(3, { minWidth: 0 }),
      renderCell: (risk) => (
        <ItemLines
          lead={(
            <Link
              href={riskPeekHref(risk.id, searchQuery)}
              color="inherit"
              aria-current={currentId === risk.id ? "true" : undefined}
              onClick={onOpenPeek ? (event) => {
                if (!isPlainLinkClick(event)) return;
                event.preventDefault();
                onOpenPeek(risk.id);
              } : undefined}
            >
              {risk.title}
            </Link>
          )}
          supporting={<InlineFacts items={riskMetaFacts(risk)} />}
        />
      ),
    },
    {
      key: "status",
      header: "Status",
      width: proportional(1, { minWidth: 168 }),
      renderCell: (risk) => <RiskStatusCell risk={risk} />,
    },
  ];

  return (
    <RegisterTable
      kind="records"
      tableRef={tableRef}
      aria-label="Recorded risks"
      aria-busy={ariaBusy}
      data={risks}
      idKey="id"
      columns={columns}
      narrowColumns={narrowColumns}
      plugins={plugins}
      pagination={pagination}
      recentlySavedRowId={recentlySavedRowId}
      onRecentlySavedEnd={onRecentlySavedEnd}
    />
  );
}
