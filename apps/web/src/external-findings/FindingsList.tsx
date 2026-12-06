import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { MultiSelector } from "@astryxdesign/core/MultiSelector";
import { Pagination } from "@astryxdesign/core/Pagination";
import { proportional, Table, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { useMediaQuery } from "@astryxdesign/core/hooks";
import { type MemberViewer, useMemberPeople } from "../people/useMemberPeople";
import { hrefForViewSearch } from "../routes/paths";
import { DateText } from "../ui/DateText";
import { LifecycleText } from "../ui/status/LifecycleText";
import {
  buildFindingsRouteSearch,
  filterFindings,
  FINDING_STATUS_OPTIONS,
  findingStatus,
  type FindingsRoute,
  type FindingStatus,
} from "./helpers";
import type { Finding } from "./transport";

/** Below 640 px a register row stacks and row titles link straight to the finding record page (DESIGN.md 1.2, 4.3). */
const NARROW_QUERY = "(width < 40rem)";
/** Below 1024 px drop the lowest-priority Created column so 4 core columns fit at 768 px without clipping (DESIGN.md 4.8). */
const COMPACT_QUERY = "(width < 64rem)";

export interface FindingsListProps {
  findings: Finding[];
  route: FindingsRoute;
  selectedPeekId: string | null;
  viewer: MemberViewer;
  nextAfter: string | null;
  pageNumber: number;
  getPageHref: (targetPage: number) => string;
  onSearchChange: (q: string) => void;
  onStatusChange: (status: FindingStatus[]) => void;
  onClearFilters: () => void;
}

function findingCountText(visibleCount: number, totalCount: number, narrowed: boolean): string {
  const noun = totalCount === 1 ? "finding" : "findings";
  if (narrowed) return `Showing ${visibleCount} of ${totalCount} ${noun}`;
  return `${totalCount} ${noun}`;
}

/** Full-width register table of external findings with URL-persisted filters and Pagination. */
export function FindingsList({
  findings,
  route,
  selectedPeekId,
  viewer,
  nextAfter,
  pageNumber,
  getPageHref,
  onSearchChange,
  onStatusChange,
  onClearFilters,
}: FindingsListProps) {
  const narrow = useMediaQuery(NARROW_QUERY);
  const compact = useMediaQuery(COMPACT_QUERY);
  const people = useMemberPeople(viewer);
  const narrowed = route.q.trim().length > 0 || route.status.length > 0;
  const visible = filterFindings(findings, route.q, route.status);

  const peekHref = (findingId: string) =>
    hrefForViewSearch(buildFindingsRouteSearch({ ...route, findingId: null, peekId: findingId }));
  const recordHref = (findingId: string) =>
    hrefForViewSearch(buildFindingsRouteSearch({ ...route, peekId: null, findingId, tab: "reports" }));

  const columns: TableColumn<Finding>[] = narrow
    ? [
        {
          key: "title",
          header: "Finding",
          width: proportional(1),
          renderCell: (finding) => (
            <VStack gap={1}>
              <Link href={recordHref(finding.id)}>{finding.title}</Link>
              <HStack gap={1.5} wrap="wrap" vAlign="center">
                {people(finding.tester ?? finding.testerMemberId, "Tester")}
                <Text as="span" type="supporting" color="secondary" aria-hidden="true">·</Text>
                <Text as="span" type="supporting" color="secondary">
                  <DateText value={finding.createdAt} />
                </Text>
              </HStack>
              <LifecycleText kind="finding" state={findingStatus(finding)} />
            </VStack>
          ),
        },
      ]
    : [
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

  const filterControls = (
    <>
      <TextInput
        label="Search findings"
        isLabelHidden
        placeholder="Search findings"
        type="search"
        value={route.q}
        onChange={onSearchChange}
        width={narrow ? "100%" : "16rem"}
      />
      <MultiSelector
        label="Status"
        isLabelHidden
        placeholder="Any status"
        hasClear
        width={narrow ? "100%" : undefined}
        value={route.status}
        options={FINDING_STATUS_OPTIONS.map((option) => ({ value: option.value, label: option.label }))}
        onChange={(values) => onStatusChange(values as FindingStatus[])}
      />
    </>
  );

  const count = (
    <Text type="supporting" color="secondary" hasTabularNumbers aria-live="polite">
      {findingCountText(visible.length, findings.length, narrowed)}
    </Text>
  );

  return (
    <VStack gap={4}>
      {narrow ? (
        <VStack gap={2}>
          {filterControls}
          {count}
        </VStack>
      ) : (
        <HStack gap={3} wrap="wrap" vAlign="center" justify="between">
          <HStack gap={2} wrap="wrap" vAlign="center">
            {filterControls}
          </HStack>
          {count}
        </HStack>
      )}

      {visible.length === 0 ? (
        route.after !== null && findings.length === 0 ? (
          <EmptyState
            isCompact
            title="No findings on this page"
            description="The findings list changed since this page was opened; start again on the first page."
            headingLevel={2}
            actions={<Button label="Go to the first page" variant="secondary" href={getPageHref(1)} />}
          />
        ) : (
          <EmptyState
            isCompact
            title="No findings match"
            description="Change or clear the filters to see more findings."
            headingLevel={2}
            actions={<Button label="Clear filters" variant="secondary" onClick={onClearFilters} />}
          />
        )
      ) : (
        <Table
          aria-label="Findings"
          data={visible}
          idKey="id"
          density="compact"
          dividers="rows"
          hasHover
          verticalAlign="middle"
          emptyState={false}
          columns={columns}
        />
      )}

      {(route.after !== null || nextAfter !== null) && (
        <Pagination
          variant="none"
          label="External findings pages"
          page={pageNumber}
          hasMore={nextAfter !== null}
          onChange={() => undefined}
          getPageHref={getPageHref}
        />
      )}
    </VStack>
  );
}
