import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { MultiSelector } from "@astryxdesign/core/MultiSelector";
import { Pagination } from "@astryxdesign/core/Pagination";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { type MemberViewer, useMemberPeople } from "../people/useMemberPeople";
import { hrefForViewSearch } from "../routes/paths";
import { TITLE_MAX } from "../shared/limits";
import { useIsCompact } from "../ui/breakpoints";
import { DateText } from "../ui/DateText";
import { ContentStack, FilterBar, InlineFacts, RegisterTable, TightStack } from "../ui/layout";
import { isPlainLinkClick } from "../ui/plainLinkClick";
import { LifecycleText } from "../ui/status/LifecycleText";
import {
  buildFindingsRouteSearch,
  FINDING_STATUS_OPTIONS,
  findingStatus,
  type FindingsRoute,
  type FindingStatus,
} from "./helpers";
import type { Finding } from "./transport";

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
    const noun = total === 1 ? "finding" : "findings";
    if (hasMultiplePages || pageCount < total) {
      return `Showing ${pageCount} of ${total} ${noun}`;
    }
    return `${total} ${noun}`;
  }
  const noun = pageCount === 1 ? "finding" : "findings";
  if (hasMultiplePages) {
    return `Showing ${pageCount} on page ${pageNumber}`;
  }
  return `${pageCount} ${noun}`;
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
  return (
    <FilterBar
      count={(
        <Text type="supporting" color="secondary" hasTabularNumbers aria-live="polite">
          {findingCountText(pageCount, total, pageNumber, hasMore)}
        </Text>
      )}
    >
      <TextInput
        label="Search findings"
        isLabelHidden
        placeholder="Search findings"
        type="search"
        value={route.q}
        onChange={(value) => onSearchChange(Array.from(value).slice(0, TITLE_MAX).join(""))}
      />
      <MultiSelector
        label="Status"
        isLabelHidden
        placeholder="Any status"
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
  const compact = useIsCompact();
  const people = useMemberPeople(viewer);

  const peekHref = (findingId: string) =>
    hrefForViewSearch(buildFindingsRouteSearch({ ...route, findingId: null, peekId: findingId }));
  const recordHref = (findingId: string) =>
    hrefForViewSearch(buildFindingsRouteSearch({ ...route, peekId: null, findingId, tab: "reports" }));

  const narrowColumns: TableColumn<Finding>[] = [
    {
      key: "title",
      header: "Finding",
      width: proportional(1),
      renderCell: (finding) => (
        <TightStack>
          <Link
            href={recordHref(finding.id)}
            aria-current={finding.id === selectedPeekId ? "true" : undefined}
          >
            {finding.title}
          </Link>
          <InlineFacts
            items={[
              people(finding.tester ?? finding.testerMemberId, "Tester"),
              <DateText value={finding.createdAt} />,
            ]}
          />
          <LifecycleText kind="finding" state={findingStatus(finding)} />
        </TightStack>
      ),
    },
  ];

  const columns: TableColumn<Finding>[] = [
    {
      key: "title",
      header: "Finding",
      width: proportional(3),
      renderCell: (finding) => {
        const isCurrent = finding.id === selectedPeekId;
        return (
          <Link
            href={peekHref(finding.id)}
            aria-current={isCurrent ? "true" : undefined}
            onClick={onOpenPeek ? (event) => {
              if (!isPlainLinkClick(event)) return;
              event.preventDefault();
              onOpenPeek(finding.id);
            } : undefined}
          >
            {finding.title}
          </Link>
        );
      },
    },
    {
      key: "status",
      header: "Status",
      width: proportional(2),
      renderCell: (finding) => <LifecycleText kind="finding" state={findingStatus(finding)} />,
    },
    {
      key: "tester",
      header: "Assigned tester",
      width: proportional(2),
      renderCell: (finding) => people(finding.tester ?? finding.testerMemberId),
    },
    {
      key: "remediationOwner",
      header: "Remediation owner",
      width: proportional(2),
      renderCell: (finding) => people(finding.remediationOwner ?? finding.remediationOwnerMemberId),
    },
    ...(compact
      ? []
      : [
          {
            key: "createdAt",
            header: "Created",
            width: proportional(1.5),
            renderCell: (finding: Finding) => <DateText value={finding.createdAt} />,
          },
        ]),
  ];

  const pagination = (route.after !== null || nextAfter !== null) ? (
    <Pagination
      variant="none"
      label="External findings pages"
      page={pageNumber}
      hasMore={nextAfter !== null}
      onChange={() => undefined}
      getPageHref={getPageHref}
    />
  ) : undefined;

  if (findings.length === 0) {
    if (route.after !== null) {
      return (
        <ContentStack>
          <EmptyState
            isCompact
            title="No findings on this page"
            description="The findings list changed since this page was opened; start again on the first page."
            headingLevel={2}
            actions={<Button label="Go to the first page" variant="secondary" href={getPageHref(1)} />}
          />
          {pagination}
        </ContentStack>
      );
    }
    return (
      <EmptyState
        isCompact
        title="No findings match"
        description="Change or clear the filters to see more findings."
        headingLevel={2}
        actions={<Button label="Clear filters" variant="secondary" onClick={onClearFilters} />}
      />
    );
  }

  return (
    <RegisterTable
      kind="records"
      aria-label="Findings"
      aria-busy={busy || undefined}
      data={findings}
      idKey="id"
      emptyState={false}
      columns={columns}
      narrowColumns={narrowColumns}
      pagination={pagination}
    />
  );
}
