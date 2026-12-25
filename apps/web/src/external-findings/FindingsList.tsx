import { formatCount } from "../ui/format";
import { auditText } from "../i18n/audit-review";
import { Trans, useTranslation } from "react-i18next";
import { LIFECYCLES } from "../ui/status/LifecycleText";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { EmptyState as OcEmptyState } from "../ui/states/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { MultiSelector } from "@astryxdesign/core/MultiSelector";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { type MemberViewer, useMemberPeople } from "../people/useMemberPeople";
import { hrefForViewSearch } from "../routes/paths";
import { DateText } from "../ui/DateText";
import { useIsNarrow } from "../ui/breakpoints";
import { PersonCell } from "../ui/layout/RowFacts";
import { ContentStack, FilterBar, InlineFacts, RegisterTable, RowSummary } from "../ui/layout";
import { personFact } from "../ui/Person";
import { Pager } from "../ui/states";
import { isPlainLinkClick } from "../ui/plainLinkClick";
import { StatusMark } from "../ui/status/StatusMark";
import {
  buildFindingsRouteSearch,
  FINDING_STATUS_OPTIONS,
  findingStatus,
  normalizeFindingsSearch,
  type FindingsRoute,
  type FindingStatus,
} from "./helpers";
import { EXTERNAL_FINDINGS_PAGE_SIZE, type Finding } from "./transport";

export interface FindingsListProps {
  findings: Finding[];
  busy?: boolean;
  route: FindingsRoute;
  selectedPeekId: string | null;
  viewer: MemberViewer;
  nextAfter: string | null;
  pageNumber: number;
  getPageHref: (targetPage: number) => string;
  onClearFilters: () => void;
  onOpenPeek?: (findingId: string) => void;
}

function findingCountText(
  pageCount: number,
  total: number | null,
  pageNumber: number,
  hasMore: boolean,
): string {
  const hasMultiplePages = pageNumber > 1 || hasMore;
  if (total !== null) {
    if (hasMultiplePages || pageCount < total) {
      return auditText("findingRange", { shown: formatCount(pageCount), count: total, total: formatCount(total) });
    }
    return auditText("findingCount", { count: total, total: formatCount(total) });
  }
  if (hasMultiplePages) {
    return auditText("pageFindings", { count: pageCount, total: formatCount(pageCount), page: formatCount(pageNumber) });
  }
  return auditText("findingCount", { count: pageCount, total: formatCount(pageCount) });
}

export function FindingsFilterBar({
  pageCount,
  total,
  pageNumber,
  hasMore,
  route,
  onSearchChange,
  onStatusChange,
}: {
  pageCount: number;
  total: number | null;
  pageNumber: number;
  hasMore: boolean;
  route: FindingsRoute;
  onSearchChange: (q: string) => void;
  onStatusChange: (status: FindingStatus[]) => void;
}) {
  const { t } = useTranslation("audit-review");
  const narrow = useIsNarrow();
  const countText = findingCountText(pageCount, total, pageNumber, hasMore);
  return (
    <FilterBar
      count={narrow ? <VisuallyHidden role="status">{countText}</VisuallyHidden> : (
        <Text type="supporting" color="secondary" hasTabularNumbers aria-live="polite">
          {countText}
        </Text>
      )}
    >
      <TextInput
        label={t("searchFindings")}
        isLabelHidden
        placeholder={t("searchFindings")}
        type="search"
        startIcon="search"
        value={route.q}
        onChange={(value) => onSearchChange(normalizeFindingsSearch(value))}
      />
      <MultiSelector
        label={t("status")}
        isLabelHidden
        placeholder={t("status")}
        hasClear
        value={route.status}
        options={FINDING_STATUS_OPTIONS.map((option) => ({ value: option.value, label: option.label }))}
        onChange={(values) => onStatusChange(values as FindingStatus[])}
      />
    </FilterBar>
  );
}

/** Full-width register table of external findings with URL-persisted filters and Pagination. */
export function FindingsList({
  findings,
  busy = false,
  route,
  selectedPeekId,
  viewer,
  nextAfter,
  pageNumber,
  getPageHref,
  onClearFilters,
  onOpenPeek,
}: FindingsListProps) {
  const { t } = useTranslation("audit-review");
  const people = useMemberPeople(viewer);
  const narrow = useIsNarrow();

  /** "Tester: Lena Fischer (you)": the role as the fact's label, since a name alone does not say which of the two it is. */
  const named = (person: Finding["tester"], memberId: string, label: string) => {
    if (!person) return <Trans ns="audit-review" i18nKey="memberRole" values={{ role: label }} components={{ member: <>{people(memberId)}</> }} />;
    const notes = memberId === viewer.memberId ? [t("youNote")] : [];
    return t("personRole", { role: label, person: personFact(person, notes) });
  };

  /** The person in a named column: initials and name, without the role the column heading already gives. */
  const inColumn = (person: Finding["tester"], memberId: string) => person
    ? <PersonCell person={person} label={personFact(person, memberId === viewer.memberId ? [t("youNote")] : [])} />
    : people(memberId);

  const peekHref = (findingId: string) =>
    hrefForViewSearch(buildFindingsRouteSearch({ ...route, findingId: null, peekId: findingId }));
  const recordHref = (findingId: string) =>
    hrefForViewSearch(buildFindingsRouteSearch({ ...route, peekId: null, findingId, tab: "reports" }));

  // Wide: the title opens the peek in place; narrow: it opens the record, as before.
  const titleLink = (finding: Finding) => (narrow ? (
    <Link href={recordHref(finding.id)} aria-current={finding.id === selectedPeekId ? "true" : undefined}>
      {finding.title}
    </Link>
  ) : (
    <Link
      href={peekHref(finding.id)}
      aria-current={finding.id === selectedPeekId ? "true" : undefined}
      onClick={onOpenPeek ? (event) => {
        if (!isPlainLinkClick(event)) return;
        event.preventDefault();
        onOpenPeek(finding.id);
      } : undefined}
    >
      {finding.title}
    </Link>
  ));

  // One column of two-line rows at every width (list-row spec): the title with its status at the end of the title
  // line, over tester and owner, each named by its role, and the date the finding was created in the row's date slot,
  // where a narrow screen gives it its own line instead of clipping it.
  const columns: TableColumn<Finding>[] = [{
    key: "title",
    header: t("finding"),
    width: proportional(1, { minWidth: 0 }),
    renderCell: (finding) => {
      const status = findingStatus(finding);
      const tester = named(finding.tester, finding.testerMemberId, t("tester"));
      const owner = named(finding.remediationOwner, finding.remediationOwnerMemberId, t("owner"));
      // A long name may end in an ellipsis on the one meta line; the whole names stay on hover.
      const people = [tester, owner].filter((fact): fact is string => typeof fact === "string");
      return (
        <RowSummary
          title={titleLink(finding)}
          status={<StatusMark form={LIFECYCLES.finding[status].form} label={t(status)} />}
          meta={<InlineFacts items={[tester, owner]} />}
          date={<><Trans ns="audit-review" i18nKey="createdOn" components={{ date: <DateText value={finding.createdAt} /> }} /></>}
          metaTitle={people.length > 0 ? people.join(", ") : undefined}
          statusSize="long"
          columns={[
            { key: "tester", size: "date", content: inColumn(finding.tester, finding.testerMemberId) },
            { key: "owner", size: "date", content: inColumn(finding.remediationOwner, finding.remediationOwnerMemberId) },
            { key: "created", size: "date", content: <DateText value={finding.createdAt} /> },
          ]}
        />
      );
    },
  }];

  const pagination = (route.after !== null || nextAfter !== null) ? (
    <Pager
      label={t("externalFindingsPages")}
      page={pageNumber}
      pageSize={EXTERNAL_FINDINGS_PAGE_SIZE}
      itemCount={findings.length}
      hasMore={nextAfter !== null}
      getPageHref={getPageHref}
    />
  ) : undefined;

  if (findings.length === 0) {
    if (route.after !== null) {
      return (
        <ContentStack>
          <EmptyState
            isCompact
            title={t("noFindingsOnThisPage")}
            description={t("theFindingsListChangedSinceThisPageWas")}
            headingLevel={2}
            actions={<Button label={t("goToTheFirstPage")} variant="secondary" href={getPageHref(1)} />}
          />
          {pagination}
        </ContentStack>
      );
    }
    return (
      <OcEmptyState variant="no-results"
        headingLevel={2}
        hint={t("filterFindingsHint")}
        action={<Button label={t("clearFilters")} variant="secondary" onClick={onClearFilters} />}>
        {t("noFindingsMatch")}
      </OcEmptyState>
    );
  }

  return (
    <RegisterTable
      kind="records"
      aria-label={t("findings")}
      aria-busy={busy || undefined}
      data={findings}
      idKey="id"
      emptyState={false}
      columns={columns}
      factHeaders={[
        { key: "tester", label: t("tester") },
        { key: "owner", label: t("owner") },
        { key: "created", label: t("created") },
        { key: "status", label: t("status") },
      ]}
      isOneColumnList
      pagination={pagination}
    />
  );
}
