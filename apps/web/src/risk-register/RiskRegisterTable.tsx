import { Link } from "@astryxdesign/core/Link";
import { pixel, proportional, type TableColumn, type TablePlugin } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import type { ReactNode, Ref } from "react";
import { MemberPerson } from "../people/useMemberPeople";
import { InlineFacts, ItemLines, RegisterTable } from "../ui/layout";
import { personName, personStatus, UNKNOWN_MEMBER_LABEL } from "../ui/Person";
import { isPlainLinkClick } from "../ui/plainLinkClick";
import { riskPeekHref, riskRecordHref } from "./route";
import { riskRatingCompact, riskRatingPair, RiskStatusCell, riskTreatmentLabel } from "./riskStatus";
import type { Risk } from "./transport";

function ownerFact(risk: Risk): string {
  const name = risk.owner ? personName(risk.owner) : UNKNOWN_MEMBER_LABEL;
  const status = personStatus(risk.owner, risk.ownerActive);
  return status ? `${name} (${status})` : name;
}

/**
 * Below 640 px a register row stacks into three layers (DESIGN.md 4.3, DESIGN-GATE check 5):
 * title link straight to the full risk record page, one supporting line of separated facts, and status.
 */
function NarrowRiskRow({ risk, isCurrent }: { risk: Risk; isCurrent: boolean }) {
  const rating = riskRatingCompact(risk);
  const treatment = riskTreatmentLabel(risk);
  return (
    <ItemLines
      lead={(
        <Link href={riskRecordHref(risk.id)} aria-current={isCurrent ? "true" : undefined}>
          {risk.title}
        </Link>
      )}
      supporting={<InlineFacts items={[ownerFact(risk), rating, treatment]} />}
    >
      <RiskStatusCell risk={risk} />
    </ItemLines>
  );
}

/**
 * The Risk register as one row per risk (DESIGN.md 1.9, 4.3): title link, owner, likelihood and impact,
 * treatment, and status. Clicking a title opens the peek beside the list (or the full page below 640 px).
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
    renderCell: (risk) => <NarrowRiskRow risk={risk} isCurrent={currentId === risk.id} />,
  }];

  const columns: TableColumn<Risk>[] = [
    {
      key: "title",
      header: "Risk",
      width: proportional(3, { minWidth: 140 }),
      renderCell: (risk) => (
        <Link
          href={riskPeekHref(risk.id, searchQuery)}
          aria-current={currentId === risk.id ? "true" : undefined}
          onClick={onOpenPeek ? (event) => {
            if (!isPlainLinkClick(event)) return;
            event.preventDefault();
            onOpenPeek(risk.id);
          } : undefined}
        >
          {risk.title}
        </Link>
      ),
    },
    {
      key: "owner",
      header: "Owner",
      width: proportional(2, { minWidth: 108 }),
      renderCell: (risk) => <MemberPerson person={risk.owner} operator={risk.ownerActive} />,
    },
    {
      key: "rating",
      header: "Likelihood & impact",
      width: proportional(2, { minWidth: 120 }),
      renderCell: (risk) => {
        const pair = riskRatingPair(risk);
        return <Text color={pair ? "primary" : "secondary"}>{pair ?? "Not assessed"}</Text>;
      },
    },
    {
      key: "treatment",
      header: "Treatment",
      width: pixel(112),
      renderCell: (risk) => {
        const treatment = riskTreatmentLabel(risk);
        return <Text color={treatment ? "primary" : "secondary"}>{treatment ?? "None"}</Text>;
      },
    },
    {
      key: "status",
      header: "Status",
      width: proportional(3, { minWidth: 168 }),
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
