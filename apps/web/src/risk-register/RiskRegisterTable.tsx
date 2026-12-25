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
import { personInSentence } from "../program-scope/ScopeRecords";
import { useIsNarrow } from "../ui/breakpoints";
import { InlineFacts, RowSummary, useRowColumns, type RowColumn } from "../ui/layout";
import { PersonCell } from "../ui/layout/RowFacts";
import { LevelMark } from "../ui/status/LevelMark";
import { personStatus, unknownMemberLabel } from "../ui/Person";
import { isPlainLinkClick } from "../ui/plainLinkClick";
import { RiskReviewFact, riskReviewTiming } from "./RiskReviewDate";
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
  const ownerStatus = personStatus(risk.owner, risk.ownerActive);
  const rating = riskRatingLabel(risk);
  const inputs = riskRatingCompact(risk);
  const treatment = riskTreatmentLabel(risk);
  const suggested = (value: string) => translate("risks.suggested", { value });
  const activity = risk.treatment ? null : treatmentActivitySummary(risk);
  const label = risk.suggested && inputs ? suggested(inputs) : rating ? translate("risks.riskWithInputs", { rating, inputs }) : (inputs ?? translate("risks.notAssessed"));
  return {
    owner: risk.owner
      ? <PersonCell person={risk.owner} label={personInSentence(risk.owner, risk.ownerActive)} />
      : ownerStatus ? translate("risks.ownerWithStatus", { name: unknownMemberLabel(), status: ownerStatus }) : unknownMemberLabel(),
    rating: grouped && !risk.suggested ? inputs : level && !showLifecycle(risk)
      ? <LevelMark level={level} label={label} />
      : label,
    treatment: activity ? translate("risks.activityWithoutStrategy", { treatment }) : (treatment ? (risk.suggested ? suggested(treatment) : treatment) : translate("risks.noTreatment")),
  };
}

/** Keep the rating under its sort header, or beside the title when the table stacks. */
function RiskRow({ risk, title, menu, columns, threads, hasLifecycle }: {
  hasLifecycle: boolean;
  risk: Risk;
  title: ReactNode;
  menu: ReactNode;
  columns: RowColumn[];
  threads: ReactNode;
}) {
  const wide = useRowColumns();
  const lifecycle = showLifecycle(risk);
  const rating = columns.find(({ key }) => key === "rating")?.content;
  const timing = riskReviewTiming(risk);
  const meta = columns
    .filter(({ key }) => key === "owner" || key === "treatment" || (lifecycle && key === "rating")
      || (key === "review" && (timing === "overdue" || timing === "due_today")));
  return (
    <RowSummary
      title={title}
      menu={menu}
      statusSize={hasLifecycle ? undefined : "none"}
      status={lifecycle ? <RiskStatusCell risk={risk} isOneLine /> : !wide && rating}
      meta={<InlineFacts items={meta.map(({ key, content }) => (key === "review" ? <RiskReviewFact key={key} risk={risk} /> : content))} />}
      columns={columns}
      date={threads}
    />
  );
}

export default function RiskRegisterTable({
  sortHeaders,
  factHeaders,
  groups,
  hasReviewDates,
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
  /** Every column's name, in order. */
  factHeaders: { key: string; label: string }[];
  groups: PageGroups<Risk>;
  /** Whether a row of the page has a next review, so the list gives reviews a column. */
  hasReviewDates: boolean;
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
  const hasLifecycle = risks.some(showLifecycle);
  // "Suggested" before the treatment needs the wider column.
  const hasSuggested = risks.some((risk) => risk.suggested);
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
      { key: "rating", size: "rating", content: facts.rating },
      { key: "treatment", size: hasSuggested ? "rating" : "short", content: facts.treatment },
      { key: "owner", size: "person", content: facts.owner },
      ...(hasReviewDates ? [{ key: "review", size: "due" as const, content: <RiskReviewFact risk={risk} inColumn /> }] : []),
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
      <RiskRow
        risk={risk}
        hasLifecycle={hasLifecycle}
        title={titleLink(risk)}
        menu={rowMenu(risk)}
        columns={rowColumns(risk).filter(({ key }) => shown(key))}
        threads={shown("threads") && commentFact(commentCounts?.get(risk.id))}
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
      factHeaders={factHeaders}
      isOneColumnList
      plugins={plugins}
      pagination={pagination}
      recentlySavedRowId={recentlySavedRowId}
      onRecentlySavedEnd={onRecentlySavedEnd}
    />
  );
}
