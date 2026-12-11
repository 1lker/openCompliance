import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { Pagination } from "@astryxdesign/core/Pagination";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import type { WorkspaceAccess } from "../api";
import type { ApiError } from "../shared/apiError";
import { DateText } from "../ui/DateText";
import {
  InlineFact,
  InlineFacts,
  InlineRow,
  ItemLines,
  MachineText,
  PageFailure,
  Region,
  RegisterTable,
} from "../ui/layout";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { LifecycleText } from "../ui/status/LifecycleText";
import { MANAGE_CONTROL_REQUIRES, meets } from "../workspace-session/capabilities";
import type { useCustomCatalog } from "./queries";
import {
  cadenceLabel, type CustomCatalogEntry, type CustomCatalogPage, type CustomResultCounts,
} from "./transport";
import { customRuleHref } from "./useDefineCustomRule";

export { customRuleHref };

type CustomRuleRow = CustomCatalogEntry & { id: string };

/** Whether a rule had a result within its cadence. A rule that is not reported is never shown as passed. */
export function ReportStateText({ entry }: { entry: CustomCatalogEntry }) {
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

function LastReported({ entry }: { entry: CustomCatalogEntry }) {
  return entry.latestReportedAt
    ? <DateText value={entry.latestReportedAt} withTime />
    : <>Never</>;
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
  recentlySavedRowId,
  onRecentlySavedEnd,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  catalog: ReturnType<typeof useCustomCatalog>;
  showEmptyForReviewer?: boolean;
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

  const narrowColumns: TableColumn<CustomRuleRow>[] = [{
    key: "rule",
    header: "Rule",
    renderCell: (entry) => (
      <ItemLines
        lead={<Link href={customRuleHref(entry.rule.id)} hasUnderline>{entry.rule.title}</Link>}
        supporting={(
          <InlineFacts>
            <InlineFact><ReportStateText entry={entry} /></InlineFact>
            <InlineFact><LastReported entry={entry} /></InlineFact>
          </InlineFacts>
        )}
      >
        <InlineRow>
          <ResultCounts results={entry.results} />
          <Text type="supporting" color="secondary">Self-reported</Text>
        </InlineRow>
      </ItemLines>
    ),
  }];

  const columns: TableColumn<CustomRuleRow>[] = [
    // The rule's identifier reads whole beside its title.
    {
      key: "rule",
      header: "Rule",
      width: proportional(2),
      renderCell: (entry) => (
        <ItemLines
          lead={<Link href={customRuleHref(entry.rule.id)} hasUnderline>{entry.rule.title}</Link>}
          supporting={(
            <InlineFacts>
              <InlineFact><MachineText as="span" type="supporting">{entry.rule.id}</MachineText></InlineFact>
              <InlineFact>Self-reported</InlineFact>
            </InlineFacts>
          )}
        />
      ),
    },
    { key: "state", header: "State", renderCell: (entry) => <ReportStateText entry={entry} /> },
    { key: "results", header: "Latest results", renderCell: (entry) => <ResultCounts results={entry.results} /> },
    {
      key: "reported",
      header: "Last reported",
      renderCell: (entry) => <Text><LastReported entry={entry} /></Text>,
    },
    { key: "cadence", header: "Expected", renderCell: (entry) => <Text>{cadenceLabel(entry.rule.cadenceHours)}</Text> },
  ];
  const meta = page
    ? catalog.searched
      ? `${page.total} ${page.total === 1 ? "rule matches" : "rules match"}`
      : `${page.total} ${page.total === 1 ? "rule" : "rules"}`
    : undefined;

  return (
    <Region
      title="Custom rules"
      headingId="custom-rules-heading"
      meta={meta}
      description={reviewer
        ? "Self-reported checks shared with your audit engagement."
        : "Self-reported checks pushed by your own scripts through an API token."}
    >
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
          columns={columns}
          narrowColumns={narrowColumns}
          recentlySavedRowId={recentlySavedRowId ?? null}
          onRecentlySavedEnd={onRecentlySavedEnd}
          pagination={(catalog.page > 1 || catalog.hasMore) ? (
            <Pagination
              variant="none"
              page={catalog.page}
              hasMore={catalog.hasMore}
              onChange={catalog.goTo}
              isDisabled={!catalog.settled}
              label="Custom rules pages"
            />
          ) : undefined}
        />
      )}
    </Region>
  );
}
