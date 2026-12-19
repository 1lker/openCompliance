import type { RegisterSort } from "../ui/layout/RegisterSort";
import { visibleProperties } from "../ui/listDisplay";
import { GroupedRegister, type PageGroups } from "../ui/layout/GroupedRegister";
import type { SelectAllState } from "../ui/layout/useBulkSelection";
import { useTranslation } from "react-i18next";
import { commentColumn } from "../comments/CommentCount";
import { type CommentCounts, commentFact } from "../comments/transport";
import { translate } from "../i18n/policiesRisksChecks";
import { Link } from "@astryxdesign/core/Link";
import { proportional, type TableColumn, type TablePlugin } from "@astryxdesign/core/Table";
import type { ReactNode, Ref } from "react";
import { useIsNarrow } from "../ui/breakpoints";
import { InlineFacts, RowSummary, type RowColumn } from "../ui/layout";
import { StatusMark } from "../ui/status/StatusMark";
import { Person, unknownMemberLabel } from "../ui/Person";
import { isPlainLinkClick } from "../ui/plainLinkClick";
import { riskPeekHref, riskRecordHref, type RiskFacets, type RiskList } from "./route";
import { riskRatingCompact, RiskStatusCell, riskTreatmentLabel, treatmentActivitySummary } from "./riskStatus";
import { riskRating, riskRatingLabel, withMatrix, type MatrixCell } from "./RiskMatrix";
import type { Risk, RiskLevel } from "./transport";

function showLifecycle(risk: Risk) {
  return !risk.closure && (risk.draft || risk.treatment?.strategy === "accept");
}

/** The facts that sit under a risk's title: owner, rating and inputs, treatment. */
function riskFacts(risk: Risk, grouped: boolean) {
  const level = riskRating(risk);
  const rating = riskRatingLabel(risk);
  const inputs = riskRatingCompact(risk);
  const treatment = riskTreatmentLabel(risk);
  const activity = risk.treatment ? null : treatmentActivitySummary(risk);
  const label = rating ? translate("risks.riskWithInputs", { rating, inputs }) : (inputs ?? translate("risks.notAssessed"));
  return {
    owner: <Person person={risk.owner ?? null} operator={risk.ownerActive} emptyLabel={unknownMemberLabel()} inline size="supporting" />,
    rating: grouped ? inputs : level && !showLifecycle(risk)
      ? <StatusMark form="badge" tone={level === "high" ? "error" : level === "medium" ? "warning" : "neutral"} label={label} />
      : label,
    treatment: activity ? translate("risks.activityWithoutStrategy", { treatment }) : (treatment ?? translate("risks.noTreatment")),
  };
}

/**
 * The Risk register as Controls' one-column list (list-row spec): each row is the risk's title with its lifecycle
 * status in the title line's end slot, over one muted line of owner, likelihood and impact, and treatment. The
 * whole row opens the peek beside the list; below 640 px the title links straight to the full risk record.
 */
export default function RiskRegisterTable({
  sortHeaders,
  groups,
  onAddRating,
  selectAll,
  risks,
  rowMenu,
  currentId,
  onOpenPeek,
  pagination,
  recentlySavedRowId,
  onRecentlySavedEnd,
  plugins,
  tableRef,
  ariaBusy,
  searchQuery,
  list,
  page,
  matrix,
  facets,
  commentCounts,
}: {
  /** Comment counts by risk ID; a risk not listed has none. */
  commentCounts?: ReadonlyMap<string, CommentCounts>;
  sortHeaders: RegisterSort;
  groups: PageGroups<Risk>;
  onAddRating?: (rating: RiskLevel, openerId: string) => void;
  selectAll?: SelectAllState;
  risks: readonly Risk[];
  rowMenu: (risk: Risk) => ReactNode;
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
  /** The register list the rows belong to, kept in the links they open. */
  list?: RiskList;
  /** The register's page, kept in the peek links. */
  page?: number;
  /** What narrows the register list, kept in the peek links. */
  facets?: RiskFacets;
  matrix?: MatrixCell | null;
}) {
  const { t } = useTranslation("policies-risks-checks");
  const shown = visibleProperties(facets ?? {});
  const riskMetaFacts = (risk: Risk) => {
    const facts = riskFacts(risk, Boolean(facets?.grouped));
    return [shown("owner") && facts.owner, shown("rating") && facts.rating, shown("treatment") && facts.treatment];
  };
  const narrow = useIsNarrow();
  const titleLink = (risk: Risk) => (narrow ? (
    <Link id={`risk-row-${risk.id}`} href={riskRecordHref(risk.id, undefined, searchQuery, list)} aria-current={currentId === risk.id ? "true" : undefined}>
      {risk.title}
    </Link>
  ) : (
    <Link
      id={`risk-row-${risk.id}`}
      href={withMatrix(riskPeekHref(risk.id, searchQuery, list, page, facets), matrix ?? null)}
      aria-current={currentId === risk.id ? "true" : undefined}
      onClick={onOpenPeek ? (event) => {
        if (!isPlainLinkClick(event)) return;
        event.preventDefault();
        onOpenPeek(risk.id);
      } : undefined}
    >
      {risk.title}
    </Link>
  ));

  const rowColumns = (risk: Risk): RowColumn[] => {
    const facts = riskFacts(risk, Boolean(facets?.grouped));
    return [
      { key: "rating", size: "date", content: facts.rating },
      { key: "treatment", size: "text", content: facts.treatment },
      { key: "owner", size: "date", content: facts.owner },
      // A place for comments only while a row of the list has one, so no register carries an empty column.
      ...(commentCounts && commentCounts.size > 0
        ? [commentColumn(commentCounts.get(risk.id))]
        : []),
    ];
  };

  const columns: TableColumn<Risk>[] = [{
    key: "title",
    header: t("risks.risk"),
    width: proportional(1, { minWidth: 0 }),
    renderCell: (risk) => (
      <RowSummary
        title={titleLink(risk)}
        menu={rowMenu(risk)}
        // An active risk in the Open tab and a closed one in the Closed tab are what the tab already says: the row shows
        // a status only when it is something else (a draft, an acceptance).
        status={showLifecycle(risk) ? <RiskStatusCell risk={risk} isOneLine /> : undefined}
        meta={<InlineFacts items={riskMetaFacts(risk)} />}
        columns={rowColumns(risk).filter(({ key }) => shown(key))}
        // The end slot, not the meta line: a phone cuts that line's end, and an open thread waits on someone.
        date={shown("threads") && commentFact(commentCounts?.get(risk.id))}
      />
    ),
  }];

  return (
    <GroupedRegister
      groups={groups}
      selectAll={selectAll}
      groupAdd={onAddRating && ((row, label) => {
        const rating = riskRating(row);
        if (!rating) return undefined;
        const id = `add-risk-${rating}`;
        return { id, label: t("risks.addWithRating", { rating: label }), onClick: () => onAddRating(rating, id) };
      })}
      groupLabel={(row) => riskRatingLabel(row) ?? t("risks.notAssessed")}
      kind="records"
      tableRef={tableRef}
      aria-label={t("risks.recordedRisks")}
      aria-busy={ariaBusy}
      data={risks}
      idKey="id"
      columns={columns}
      sortHeaders={sortHeaders}
      isOneColumnList
      plugins={plugins}
      pagination={pagination}
      recentlySavedRowId={recentlySavedRowId}
      onRecentlySavedEnd={onRecentlySavedEnd}
    />
  );
}
