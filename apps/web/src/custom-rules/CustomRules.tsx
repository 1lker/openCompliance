import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import type { WorkspaceAccess } from "../api";
import type { ApiError } from "../shared/apiError";
import { REGISTER_PAGE_SIZE } from "../shared/limits";
import { DateText } from "../ui/DateText";
import {
  ContentStack,
  InlineFacts,
  InlineRow,
  MachineText,
  PageFailure,
  Region,
  RegisterTable,
  RowSummary,
} from "../ui/layout";
import { Pager } from "../ui/states";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { LifecycleText } from "../ui/status/LifecycleText";
import { MANAGE_CONTROL_REQUIRES, meets } from "../workspace-session/capabilities";
import type { useCustomCatalog } from "./queries";
import {
  type CustomCatalogEntry, type CustomCatalogPage, type CustomResultCounts,
} from "./transport";
import { customRuleHref } from "./useDefineCustomRule";

export { customRuleHref };

type CustomRuleRow = CustomCatalogEntry & { id: string };

/**
 * Whether a rule had a result within its cadence. A rule that is not reported is never shown as passed; a retired
 * rule is no longer expected.
 */
export function ReportStateText({ entry }: { entry: CustomCatalogEntry }) {
  if (entry.state === "retired") return <LifecycleText kind="record" state="retired" />;
  return entry.state === "reported"
    ? <LifecycleText kind="custom_rule" state="reported" />
    : <LifecycleText kind="custom_rule" state="not_reported" />;
}

/** Worst first: the outcome a rule's subjects are summed up by. */
const WORST_FIRST = [
  ["failed", "failed"],
  ["insufficient_evidence", "insufficientEvidence"],
  ["passed", "passed"],
  ["not_applicable", "notApplicable"],
] as const;

/**
 * Each subject's latest result, summed up by the worst of them and how many subjects have it.
 */
export function ResultCounts({ results }: { results: CustomResultCounts }) {
  const worst = WORST_FIRST.find(([, count]) => results[count] > 0);
  if (!worst) return <Text color="secondary">No result yet</Text>;
  const [result, count] = worst;
  return (
    <InlineRow>
      <CheckResultBadge result={result} />
      <Text type="supporting" color="secondary" hasTabularNumbers>
        {results[count]} of {results.subjects} {results.subjects === 1 ? "subject" : "subjects"}
      </Text>
    </InlineRow>
  );
}

/** The row's one status: the worst latest result of the rule's subjects, or that none has reported yet. */
function WorstResult({ results }: { results: CustomResultCounts }) {
  const worst = WORST_FIRST.find(([, count]) => results[count] > 0);
  return worst ? <CheckResultBadge result={worst[0]} /> : <Text type="supporting" color="secondary">No result yet</Text>;
}

/** How many subjects have the worst result, as one fact of the row's meta line. */
function subjectsFact(results: CustomResultCounts): string | undefined {
  const worst = WORST_FIRST.find(([, count]) => results[count] > 0);
  if (!worst) return undefined;
  return `${results[worst[1]]} of ${results.subjects} ${results.subjects === 1 ? "subject" : "subjects"}`;
}

/**
 * Whether the rule reported within its cadence, in the row's date slot: a rule that has not reported is ranked by
 * ink, as an overdue review is, so it never reads as quietly fine.
 */
function ReportFact({ entry }: { entry: CustomCatalogEntry }) {
  if (entry.rule.retirement) return <>Retired <DateText value={entry.rule.retirement.retiredAt} /></>;
  if (entry.state === "reported") {
    return entry.latestReportedAt ? <>Reported <DateText value={entry.latestReportedAt} withTime /></> : <>Reported</>;
  }
  return (
    <Text type="supporting" color="primary">
      {entry.latestReportedAt ? <>Not reported since <DateText value={entry.latestReportedAt} withTime /></> : "Never reported"}
    </Text>
  );
}

/** The custom rules count shown at the end of the tabs row when the catalogue has tabs. */
export function customRulesCount(catalog: ReturnType<typeof useCustomCatalog>): string | undefined {
  const page = catalog.searchable ? catalog.data : { total: 0 };
  if (!page || catalog.unavailable) return undefined;
  return catalog.searched
    ? `${page.total} ${page.total === 1 ? "rule matches" : "rules match"}`
    : `${page.total} ${page.total === 1 ? "rule" : "rules"}`;
}

/**
 * DESIGN.md 4.1: the catalog's region of custom rules, one server page at a time. Their results come from the
 * workspace's own scripts, so each is labelled self-reported; a rule with no result within its cadence is not
 * reported.
 */
export default function CustomRules({
  access,
  catalog,
  showEmptyForReviewer = false,
  isTabbed = false,
  recentlySavedRowId,
  onRecentlySavedEnd,
  onAccessChange,
  archived = false,
}: {
  access: WorkspaceAccess;
  catalog: ReturnType<typeof useCustomCatalog>;
  /** The list shows the retired rules in place of the rules in use. */
  archived?: boolean;
  showEmptyForReviewer?: boolean;
  /** The catalogue's tabs name this list and hold its count, so the region heading would repeat the tab. */
  isTabbed?: boolean;
  recentlySavedRowId?: string | number | null;
  onRecentlySavedEnd?: () => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const reviewer = access.role === "reviewer";
  const defines = access.role === "operator" && meets(access, MANAGE_CONTROL_REQUIRES);
  const page: Pick<CustomCatalogPage, "rules" | "total"> | undefined = catalog.searchable
    ? catalog.data
    : { rules: [], total: 0 };

  // Out of scope (an unreadable or mismatched reply, or access denied): withdraw any loaded rules
  // and settle as unavailable so the person can recheck access by hand.
  if (catalog.unavailable) {
    return (
      <Region title="Custom rules" headingId="custom-rules-heading">
        <PageFailure
          kind="denied"
          title="Custom rules unavailable"
          description="Could not confirm access to custom rules in this workspace."
          action={<Button label="Recheck access" variant="secondary" onClick={() => onAccessChange()} />}
        />
      </Region>
    );
  }
  if (reviewer && !showEmptyForReviewer && catalog.unfiltered && page?.total === 0 && !catalog.failure) return null;

  // One column of two-line rows (list-row spec): the rule with its worst latest result at the end of the title line,
  // over its identifier, that it is self-reported and how many subjects have that result, with whether it reported
  // in the end slot of that line.
  const columns: TableColumn<CustomRuleRow>[] = [{
    key: "rule",
    header: "Rule",
    width: proportional(1, { minWidth: 0 }),
    renderCell: (entry) => (
      <RowSummary
        title={<Link href={customRuleHref(entry.rule.id)} color="inherit">{entry.rule.title}</Link>}
        status={<WorstResult results={entry.results} />}
        meta={(
          <InlineFacts
            items={[
              <MachineText key="id" as="span" type="supporting">{entry.rule.id}</MachineText>,
              "Self-reported",
              subjectsFact(entry.results),
            ]}
          />
        )}
        date={<ReportFact entry={entry} />}
      />
    ),
  }];

  const meta = page
    ? catalog.searched
      ? `${page.total} ${page.total === 1 ? "rule matches" : "rules match"}`
      : `${page.total} ${page.total === 1 ? "rule" : "rules"}`
    : undefined;

  const body = (
    <>
      {page && catalog.failure && (
        <PageFailure kind="refresh" title="Could not refresh custom rules." onRetry={catalog.retry} />
      )}
      {!page ? (
        catalog.failure && !catalog.isFetching
          ? <PageFailure kind="load" title="Could not load custom rules." onRetry={catalog.retry} />
          : <RegionSkeleton label="Loading custom rules" rows={3} />
      ) : page.rules.length === 0 && catalog.page === 1 ? (
        catalog.searched
          ? <EmptyState isCompact headingLevel={3} title="No custom rules match" description="Try another word from a rule's title or identifier." />
          : archived
            ? <EmptyState isCompact headingLevel={3} title="No retired custom rules" description="A retired rule is listed here with the checks it took." />
            : (
            <EmptyState
              isCompact
              headingLevel={3}
              title={reviewer ? "No shared custom rules" : "No custom rules yet"}
              description={reviewer
                ? "Custom rules appear here once self-reported results are shared with your audit engagement."
                : defines
                  ? "Define one, then create an API token that reports its results."
                  : "A member who manages the program defines them."}
            />
          )
      ) : (
        <RegisterTable
          kind="records"
          data={page.rules.map((entry) => ({ ...entry, id: entry.rule.id }))}
          idKey="id"
          aria-label="Custom rules"
          columns={columns}
          isOneColumnList
          recentlySavedRowId={recentlySavedRowId ?? null}
          onRecentlySavedEnd={onRecentlySavedEnd}
          pagination={(catalog.page > 1 || catalog.hasMore) ? (
            <Pager
              page={catalog.page}
              pageSize={REGISTER_PAGE_SIZE}
              totalItems={page.total}
              hasMore={catalog.hasMore}
              onChange={catalog.goTo}
              isDisabled={!catalog.settled}
              label="Custom rules pages"
            />
          ) : undefined}
        />
      )}
    </>
  );

  if (isTabbed) return <ContentStack as="section" aria-label="Custom rules">{body}</ContentStack>;
  return (
    <Region
      title="Custom rules"
      headingId="custom-rules-heading"
      meta={meta}
      description={reviewer
        ? "Self-reported checks shared with your audit engagement."
        : "Self-reported checks pushed by your own scripts through an API token."}
    >
      {body}
    </Region>
  );
}
