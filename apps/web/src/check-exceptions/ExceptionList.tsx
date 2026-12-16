import { Link } from "@astryxdesign/core/Link";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { useInfiniteQuery } from "@tanstack/react-query";
import { useEffect } from "react";
import type { WorkspaceAccess } from "../api";
import { useInfinitePageNumber } from "../data/useInfinitePageNumber";
import { EvidenceSections } from "../evidence-documents/EvidenceSections";
import { hrefForViewSearch } from "../routes/paths";
import { ApiError, isAuthError } from "../shared/apiError";
import { REGISTER_PAGE_SIZE } from "../shared/limits";
import { DateText } from "../ui/DateText";
import { formatCount } from "../ui/format";
import {
  ContentStack, EmptyState, InlineFacts, Page, PageFailure, RecordPages, RegisterTable, RowSummary, ViewTabs,
} from "../ui/layout";
import { personFact } from "../ui/Person";
import { PageSkeleton } from "../ui/states/PageSkeleton";
import { ExceptionStateText, expiryLabel } from "../ui/status/ExceptionStateText";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import { NO_INDEPENDENT_APPROVER } from "./approvalMark";
import {
  exceptionListSearch, exceptionRecordHref, parseExceptionListScope, type ExceptionListScope,
} from "./readinessRoute";
import {
  exceptionListKeys, listWorkspaceExceptions, type ExceptionCounts, type ExceptionCursor, type ExceptionListRow,
} from "./readinessTransport";
import { ExceptionScopeError } from "./transport";

const SCOPES: readonly { id: ExceptionListScope; label: string }[] = [
  { id: "open", label: "Open" },
  { id: "closed", label: "Closed" },
];

/** The states behind each tab that have exceptions, as muted facts: "2 pending decision · 5 approved". */
function countFacts(scope: ExceptionListScope, counts: ExceptionCounts): string[] {
  const parts: [number, string][] = scope === "open"
    ? [[counts.pending, "pending decision"], [counts.approved, "approved"]]
    : [
      [counts.expired, "expired"],
      [counts.rejected, "rejected"],
      [counts.lapsed, "not decided in time"],
      [counts.withdrawn, "withdrawn"],
      [counts.undecidable, "can no longer be decided"],
    ];
  return parts.filter(([count]) => count > 0).map(([count, label]) => `${formatCount(count)} ${label}`);
}

function rowFacts(row: ExceptionListRow): string[] {
  return [
    `Owner ${personFact(row.owner, row.ownerActive ? [] : ["no longer an operator"])}`,
    ...(row.singleOperator ? [NO_INDEPENDENT_APPROVER] : []),
    ...(row.hasVerifiedRetest ? ["Retest verified"] : []),
  ];
}

const columns: TableColumn<ExceptionListRow>[] = [{
  key: "exception",
  header: "Exception",
  width: proportional(1, { minWidth: 0 }),
  renderCell: (row) => {
    const dateLabel = expiryLabel(row.state);
    const facts = rowFacts(row);
    return (
      <RowSummary
        title={<Link href={exceptionRecordHref(row)}><bdi>{row.checkTitle}</bdi></Link>}
        status={<ExceptionStateText state={row.state} expiresAt={row.expiresAt} />}
        meta={<InlineFacts items={facts} />}
        metaTitle={facts.join(", ")}
        date={dateLabel && row.state !== "expired" ? <>{dateLabel} <DateText value={row.expiresAt} /></> : undefined}
      />
    );
  },
}];

/**
 * DESIGN.md pattern 1 (register list): every check exception of the workspace in one place, soonest date first, so an
 * approver sees what waits for a decision and what is about to expire. Open (pending and approved) and Closed are
 * tabs kept in the URL; each row opens the exception on the evidence revision it was proposed for.
 */
export default function ExceptionList({ access, search, onNavigateSearch, onAccessChange }: {
  access: WorkspaceAccess;
  search: string;
  onNavigateSearch: (search: string, options?: NavigateSearchOptions) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const scope = parseExceptionListScope(search);
  const query = useInfiniteQuery({
    queryKey: exceptionListKeys.scope(access, scope),
    queryFn: ({ pageParam, signal }) => listWorkspaceExceptions(access, scope, pageParam, signal),
    initialPageParam: null as ExceptionCursor | null,
    getNextPageParam: (last) => last.nextAfter,
  });
  const pages = useInfinitePageNumber(query);
  const rows = pages.shown?.exceptions ?? [];
  const counts = query.data?.pages[0]?.counts;

  const failure = query.error;
  useEffect(() => {
    if (failure instanceof ExceptionScopeError) onAccessChange();
    else if (isAuthError(failure)) onAccessChange(failure);
  }, [failure, onAccessChange]);

  const facts = counts ? countFacts(scope, counts) : [];
  const toolbar = (
    <ViewTabs
      label="Exception status"
      level="secondary"
      tabs={SCOPES.map((tab) => ({ ...tab, href: hrefForViewSearch(exceptionListSearch(tab.id)) }))}
      currentId={scope}
      onSelect={(id) => onNavigateSearch(
        exceptionListSearch(id === "closed" ? "closed" : "open"),
        { replace: true, settled: true },
      )}
      end={facts.length > 0 ? <InlineFacts items={facts} /> : undefined}
    />
  );

  return (
    <Page type="register" tabs={<EvidenceSections current="exceptions" hasDivider={false} />} toolbar={toolbar}>
      <ContentStack>
        {query.isPending ? (
          <PageSkeleton kind="register" label="Loading exceptions" />
        ) : query.isError && !pages.shown ? (
          <PageFailure
            kind="load"
            headingLevel={2}
            title="Could not load exceptions"
            description="Try loading exceptions again."
            onRetry={() => void query.refetch()}
          />
        ) : rows.length === 0 ? (
          <EmptyState
            headingLevel={2}
            variant="first-use"
            hint={scope === "open"
              ? "An exception proposed on a failed check appears here until it is decided and while it is in force."
              : "Exceptions that expired, were rejected or withdrawn, or were never decided appear here."}
          >
            {scope === "open" ? "No open exceptions" : "No closed exceptions"}
          </EmptyState>
        ) : (
          <RegisterTable
            kind="records"
            aria-label={scope === "open" ? "Open exceptions" : "Closed exceptions"}
            data={rows}
            idKey="id"
            columns={columns}
            isOneColumnList
            pagination={(
              <RecordPages label="Exception pages" page={pages.page} hasMore={pages.hasMore}
                pageSize={REGISTER_PAGE_SIZE} itemCount={rows.length}
                isDisabled={query.isFetching} onChange={pages.goTo}
                failure={pages.pageFailed
                  ? { title: "Could not load this page of exceptions.", onRetry: pages.retry, isRetrying: query.isFetching }
                  : undefined} />
            )}
          />
        )}
      </ContentStack>
    </Page>
  );
}
