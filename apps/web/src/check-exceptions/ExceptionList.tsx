import { useTranslation } from "react-i18next";
import { translate } from "../i18n/policiesRisksChecks";
import { testTitle } from "../i18n/testTitles";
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
import { formatNumber } from "../i18n";
import {
  ContentStack, EmptyState, InlineFacts, Page, PageFailure, RecordPages, RegisterTable, RowSummary, ViewTabs,
} from "../ui/layout";
import { personFact } from "../ui/Person";
import { PageSkeleton } from "../ui/states/PageSkeleton";
import { ExceptionStateText, expiryLabel } from "../ui/status/ExceptionStateText";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import {
  exceptionListSearch, exceptionRecordHref, parseExceptionListScope, type ExceptionListScope,
} from "./readinessRoute";
import {
  exceptionListKeys, listWorkspaceExceptions, type ExceptionCounts, type ExceptionCursor, type ExceptionListRow,
} from "./readinessTransport";
import { ExceptionScopeError } from "./transport";

const SCOPES = ["open", "closed"] as const;

/** The states behind each tab that have exceptions, as muted facts: "2 pending decision · 5 approved". */
function countFacts(scope: ExceptionListScope, counts: ExceptionCounts): string[] {
  const parts: [number, string][] = scope === "open"
    ? [[counts.pending, "exceptions.countPending"], [counts.approved, "exceptions.countApproved"]]
    : [
      [counts.passed, "exceptions.countPassed"],
      [counts.expired, "exceptions.countExpired"],
      [counts.rejected, "exceptions.countRejected"],
      [counts.lapsed, "exceptions.countLapsed"],
      [counts.withdrawn, "exceptions.countWithdrawn"],
      [counts.undecidable, "exceptions.countUndecidable"],
    ];
  return parts.filter(([count]) => count > 0)
    .map(([count, key]) => translate(key, { count, value: formatNumber(count) }));
}

function rowFacts(row: ExceptionListRow): string[] {
  return [
    translate("exceptions.ownerName", {
      name: personFact(row.owner, row.ownerActive ? [] : [translate("exceptions.formerOperator")]),
    }),
    ...(row.singleOperator ? [translate("exceptions.noIndependentApprover")] : []),
    ...(row.hasVerifiedRetest ? [translate("exceptions.retestVerified")] : []),
  ];
}

/**
 * DESIGN.md pattern 1 (register list): every check exception of the workspace in one place, soonest date first, so an
 * approver sees what waits for a decision and what is about to expire. Open (pending and approved) and Closed are
 * tabs kept in the URL; a row opens the exception on the evidence revision it was proposed for, or on its check while it
 * waits for a decision.
 */
export default function ExceptionList({ access, search, onNavigateSearch, onAccessChange }: {
  access: WorkspaceAccess;
  search: string;
  onNavigateSearch: (search: string, options?: NavigateSearchOptions) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("policies-risks-checks");
  const scope = parseExceptionListScope(search);
  const query = useInfiniteQuery({
    queryKey: exceptionListKeys.scope(access, scope),
    queryFn: ({ pageParam, signal }) => listWorkspaceExceptions(access, scope, pageParam, signal),
    initialPageParam: null as ExceptionCursor | null,
    getNextPageParam: (last) => last.nextAfter,
  });
  const pages = useInfinitePageNumber(query);
  const rows = pages.shown?.exceptions ?? [];
  const rowDateLabel = (row: ExceptionListRow) => row.passedAt ? t("exceptions.testPassed")
    : row.state === "expired" ? null : expiryLabel(row.state);
  const showDate = rows.some(rowDateLabel);
  const columns: TableColumn<ExceptionListRow>[] = [{
    key: "exception",
    header: t("exceptions.exception"),
    width: proportional(1, { minWidth: 0 }),
    renderCell: (row) => {
      const dateLabel = rowDateLabel(row);
      const date = dateLabel ? <>{dateLabel} <DateText value={row.passedAt ?? row.expiresAt} withTime="whenSet" /></> : undefined;
      const facts = rowFacts(row);
      return (
        <RowSummary
          title={<Link href={exceptionRecordHref(row)}><bdi>{testTitle(row.checkTitle)}</bdi></Link>}
          status={<ExceptionStateText state={row.state} expiresAt={row.expiresAt} />}
          meta={<InlineFacts items={facts} />}
          metaTitle={facts.join(", ")}
          date={date}
          columns={[
            { key: "facts", size: "time", content: <InlineFacts items={facts} /> },
            ...(showDate ? [{ key: "date", size: "long-time" as const, content: date }] : []),
          ]}
        />
      );
    },
  }];

  const counts = query.data?.pages[0]?.counts;

  const failure = query.error;
  useEffect(() => {
    if (failure instanceof ExceptionScopeError) onAccessChange();
    else if (isAuthError(failure)) onAccessChange(failure);
  }, [failure, onAccessChange]);

  const facts = counts ? countFacts(scope, counts) : [];
  // The Open and Closed tabs sit at the end of the Evidence sections row, as the other Evidence tabs' filters do.
  const toolbar = (
    <EvidenceSections current="exceptions" end={(
    <ViewTabs
      label={t("exceptions.status")}
      level="secondary"
      tabs={SCOPES.map((id) => ({
        id, label: t(id === "open" ? "exceptions.open" : "exceptions.closed"), href: hrefForViewSearch(exceptionListSearch(id)),
      }))}
      currentId={scope}
      onSelect={(id) => onNavigateSearch(
        exceptionListSearch(id === "closed" ? "closed" : "open"),
        { replace: true, settled: true },
      )}
      end={facts.length > 0 ? <InlineFacts items={facts} /> : undefined}
    />
    )} />
  );

  return (
    <Page type="register" toolbar={toolbar}>
      <ContentStack>
        {query.isPending ? (
          <PageSkeleton kind="register" label={t("exceptions.loadingList")} />
        ) : query.isError && !pages.shown ? (
          <PageFailure
            kind="load"
            headingLevel={2}
            title={t("exceptions.listFailed")}
            description={t("exceptions.listRetry")}
            onRetry={() => void query.refetch()}
          />
        ) : rows.length === 0 ? (
          <EmptyState
            headingLevel={2}
            variant="first-use"
            hint={scope === "open"
              ? t("exceptions.openHint")
              : t("exceptions.closedHint")}
          >
            {scope === "open" ? t("exceptions.noOpen") : t("exceptions.noClosed")}
          </EmptyState>
        ) : (
          <RegisterTable
            kind="records"
            aria-label={scope === "open" ? t("exceptions.openList") : t("exceptions.closedList")}
            data={rows}
            idKey="id"
            columns={columns}
            isOneColumnList
            pagination={(
              <RecordPages label={t("exceptions.pages")} page={pages.page} hasMore={pages.hasMore}
                pageSize={REGISTER_PAGE_SIZE} itemCount={rows.length}
                isDisabled={query.isFetching} onChange={pages.goTo}
                failure={pages.pageFailed
                  ? { title: t("exceptions.pageFailed"), onRetry: pages.retry, isRetrying: query.isFetching }
                  : undefined} />
            )}
          />
        )}
      </ContentStack>
    </Page>
  );
}
