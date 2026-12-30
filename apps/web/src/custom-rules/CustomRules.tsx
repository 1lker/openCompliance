import { Trans, useTranslation } from "react-i18next";
import { formatInlineCount, translate } from "../i18n/policiesRisksChecks";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { EmptyState as OcEmptyState } from "../ui/states/EmptyState";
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
import { CONNECTOR_HEALTH_FORMS } from "../ui/status/ConnectorHealthText";
import { LifecycleText } from "../ui/status/LifecycleText";
import { MANAGE_CONTROL_REQUIRES, meets } from "../workspace-session/capabilities";
import CustomLists from "../custom-lists/CustomLists";
import { sourcesLabel } from "./conditions";
import type { useCustomCatalog } from "./queries";
import {
  isConnectedTest, type CustomCatalogEntry, type CustomCatalogPage, type CustomResultCounts,
} from "./transport";
import { customRuleHref } from "./useDefineCustomRule";

export { customRuleHref };

type CustomRuleRow = CustomCatalogEntry & { id: string };

/**
 * Whether a rule had a result within its cadence. A rule that is not reported is never shown as passed; a retired
 * rule is no longer expected, and a test whose source is disconnected is disabled, as a built-in one is.
 */
export function ReportStateText({ entry }: { entry: CustomCatalogEntry }) {
  if (entry.state === "retired") return <LifecycleText kind="record" state="retired" />;
  if (entry.state === "source_disconnected") return <LifecycleText kind="test" state="disabled" />;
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
 * Whether a test's source is disconnected, or not read since it was connected again, and its last result decided
 * nothing that still stands: a failure or insufficient evidence stays shown, but nothing confirms a pass any more.
 */
export function hidesOldPass({ state, results }: CustomCatalogEntry): boolean {
  return (state === "source_disconnected" || state === "source_waiting") && results.failed === 0 && results.insufficientEvidence === 0;
}

/**
 * Each subject's latest result, summed up by the worst of them and how many subjects have it.
 */
export function ResultCounts({ results }: { results: CustomResultCounts }) {
  const { t } = useTranslation("policies-risks-checks");
  const worst = WORST_FIRST.find(([, count]) => results[count] > 0);
  if (!worst) return <Text color="secondary">{t("rules.noResult")}</Text>;
  const [result, count] = worst;
  return (
    <InlineRow>
      <CheckResultBadge result={result} />
      <Text type="supporting" color="secondary" hasTabularNumbers>
        {subjectCount(results[count], results.subjects)}
      </Text>
    </InlineRow>
  );
}

/** The row's one status: the worst latest result of the rule's subjects, or that none has reported yet. */
function WorstResult({ entry }: { entry: CustomCatalogEntry }) {
  const { t } = useTranslation("policies-risks-checks");
  if (hidesOldPass(entry)) return <ReportStateText entry={entry} />;
  const worst = WORST_FIRST.find(([, count]) => entry.results[count] > 0);
  return worst ? <CheckResultBadge result={worst[0]} /> : <Text type="supporting" color="secondary">{t("rules.noResult")}</Text>;
}

function subjectCount(affected: number, total: number) {
  return translate("rules.subjects", {
    count: total, affected: formatInlineCount(affected), total: formatInlineCount(total),
  });
}

/** Where the results come from: the connected source a test judges, or the workspace's own script. */
function sourceFact({ rule }: CustomCatalogEntry): string {
  return isConnectedTest(rule) ? sourcesLabel(rule.conditions) : translate("rules.selfReported");
}

/**
 * Why a test on connected data is disabled, or its last result stays old: its source is not connected, or not read
 * since. A reviewer sees only the results shared with them, so newer runs may stand behind the second.
 */
function connectionFact({ state }: CustomCatalogEntry, isReviewer: boolean): string | undefined {
  if (state === "source_waiting" && !isReviewer) return CONNECTOR_HEALTH_FORMS.configured.label;
  return state === "source_disconnected" ? CONNECTOR_HEALTH_FORMS.not_configured.label : undefined;
}

/** The identifier a script sends results to. A test on connected data is named from its title, so its row leaves it out. */
function identifierFact({ rule }: CustomCatalogEntry) {
  return isConnectedTest(rule) ? undefined : <MachineText key="id" as="span" type="supporting">{rule.id}</MachineText>;
}

/** How many subjects have the worst result, as one fact of the row's meta line. */
function subjectsFact({ rule, results }: CustomCatalogEntry): string | undefined {
  // A test on connected data has one result for its whole source, so there is nothing to count.
  if (isConnectedTest(rule)) return undefined;
  const worst = WORST_FIRST.find(([, count]) => results[count] > 0);
  if (!worst) return undefined;
  return subjectCount(results[worst[1]], results.subjects);
}

/**
 * Whether the rule reported within its cadence, in the row's date slot: a rule that has not reported is ranked by
 * ink, as an overdue review is, so it never reads as quietly fine.
 */
function ReportFact({ entry }: { entry: CustomCatalogEntry }) {
  const { t } = useTranslation("policies-risks-checks");
  const connected = isConnectedTest(entry.rule);
  if (entry.rule.retirement) return <Trans ns="policies-risks-checks" i18nKey="rules.retiredOn" components={{ date: <DateText value={entry.rule.retirement.retiredAt} /> }} />;
  if (entry.state === "reported") {
    return entry.latestReportedAt
      ? <Trans ns="policies-risks-checks" i18nKey={connected ? "customTests.ran" : "rules.reportedOn"} components={{ date: <DateText value={entry.latestReportedAt} withTime /> }} />
      : t("rules.reported");
  }
  return (
    <Text type="supporting" color="primary">
      {entry.latestReportedAt
        ? <Trans ns="policies-risks-checks" i18nKey={connected ? "customTests.notRunSince" : "rules.notReportedSince"} components={{ date: <DateText value={entry.latestReportedAt} withTime /> }} />
        : t(connected ? "customTests.neverRun" : "rules.neverReported")}
    </Text>
  );
}

/** The custom rules count shown at the end of the tabs row when the catalogue has tabs. */
export function customRulesCount(catalog: ReturnType<typeof useCustomCatalog>): string | undefined {
  const page = catalog.searchable ? catalog.data : { total: 0 };
  if (!page || catalog.unavailable) return undefined;
  return ruleCount(page.total, catalog.searched);
}

function ruleCount(total: number, searched: boolean) {
  return translate(searched ? "rules.matches" : "rules.count", { count: total, value: formatInlineCount(total) });
}

/**
 * DESIGN.md 4.1: the catalog's region of custom rules, one server page at a time. A result the workspace's own script
 * reported is labelled self-reported, and a test on connected data names its source; a rule with no result within its cadence is not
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
  const { t } = useTranslation("policies-risks-checks");
  const reviewer = access.role === "reviewer";
  const defines = access.role === "operator" && meets(access, MANAGE_CONTROL_REQUIRES);
  const page: Pick<CustomCatalogPage, "rules" | "total"> | undefined = catalog.searchable
    ? catalog.data
    : { rules: [], total: 0 };

  // Out of scope (an unreadable or mismatched reply, or access denied): withdraw any loaded rules
  // and settle as unavailable so the person can recheck access by hand.
  if (catalog.unavailable) {
    return (
      <Region title={t("rules.title")} headingId="custom-rules-heading">
        <PageFailure
          kind="denied"
          title={t("rules.unavailable")}
          description={t("rules.accessFailed")}
          action={<Button label={t("rules.recheck")} variant="secondary" onClick={() => onAccessChange()} />}
        />
      </Region>
    );
  }
  if (reviewer && !showEmptyForReviewer && catalog.unfiltered && page?.total === 0 && !catalog.failure) return null;

  // One column of two-line rows (list-row spec): the rule with its worst latest result at the end of the title line,
  // over its identifier, that it is self-reported and how many subjects have that result, with whether it reported
  // in the end slot of that line.
  // A place exists only while a row can fill it: a test on connected data has no identifier to send results to and no
  // subjects to count, and a source is named not connected only where one is.
  const hasScripts = page?.rules.some(({ rule }) => !isConnectedTest(rule)) ?? false;
  const hasDisconnected = page?.rules.some((entry) => connectionFact(entry, reviewer) !== undefined) ?? false;
  const factHeaders = [
    ...(hasScripts ? [{ key: "id", label: t("rules.identifier") }] : []),
    { key: "source", label: t("rules.source") },
    ...(hasDisconnected ? [{ key: "connection", label: t("customTests.connection") }] : []),
    ...(hasScripts ? [{ key: "subjects", label: t("rules.subject") }] : []),
    { key: "report", label: t("customTests.lastResult") },
  ];
  const columns: TableColumn<CustomRuleRow>[] = [{
    key: "rule",
    header: t("rules.rule"),
    width: proportional(1, { minWidth: 0 }),
    renderCell: (entry) => (
      <RowSummary
        title={<Link href={customRuleHref(entry.rule.id)} color="inherit">{entry.rule.title}</Link>}
        status={<WorstResult entry={entry} />}
        statusSize="long"
        meta={(
          <InlineFacts
            items={[
              identifierFact(entry),
              sourceFact(entry),
              connectionFact(entry, reviewer),
              subjectsFact(entry),
            ]}
          />
        )}
        date={<ReportFact entry={entry} />}
        columns={[
          ...(hasScripts ? [{ key: "id", size: "reference" as const, content: identifierFact(entry) }] : []),
          { key: "source", size: "date", content: sourceFact(entry) },
          ...(hasDisconnected ? [{ key: "connection", size: "person" as const, content: connectionFact(entry, reviewer) }] : []),
          ...(hasScripts ? [{ key: "subjects", size: "short" as const, content: subjectsFact(entry) }] : []),
          { key: "report", size: "time", content: <ReportFact entry={entry} /> },
        ]}
      />
    ),
  }];

  // The lists tests read stand below the tests: only people who manage the program add or see them.
  const lists = defines && !archived && meets(access, "program_management:workspace")
    ? <CustomLists access={access} onAccessChange={onAccessChange} /> : null;
  const meta = page ? ruleCount(page.total, catalog.searched) : undefined;

  const body = (
    <>
      {page && catalog.failure && (
        <PageFailure kind="refresh" title={t("rules.refreshFailed")} onRetry={catalog.retry} />
      )}
      {!page ? (
        catalog.failure && !catalog.isFetching
          ? <PageFailure kind="load" title={t("rules.loadFailed")} onRetry={catalog.retry} />
          : <RegionSkeleton label={t("rules.loading")} rows={3} />
      ) : page.rules.length === 0 && catalog.page === 1 ? (
        catalog.searched
          ? <OcEmptyState variant="no-results">{t("rules.noMatches")}</OcEmptyState>
          : archived
            ? <EmptyState isCompact headingLevel={2} title={t("rules.noRetired")} />
            : (
            <EmptyState
              isCompact
              headingLevel={2}
              title={reviewer ? t("rules.noShared") : t("rules.empty")}
              description={reviewer
                ? t("rules.reviewerHint")
                : defines
                  ? t("rules.defineHint")
                  : t("rules.memberHint")}
            />
          )
      ) : (
        <RegisterTable
          kind="records"
          data={page.rules.map((entry) => ({ ...entry, id: entry.rule.id }))}
          idKey="id"
          aria-label={t("rules.title")}
          columns={columns}
          factHeaders={factHeaders}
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
              label={t("rules.pages")}
            />
          ) : undefined}
        />
      )}
    </>
  );

  if (isTabbed) {
    return (
      <>
        <ContentStack as="section" aria-label={t("rules.title")}>{body}</ContentStack>
        {lists}
      </>
    );
  }
  return (
    <>
      <Region
        title={t("rules.title")}
        headingId="custom-rules-heading"
        meta={meta}
        description={reviewer
          ? t("rules.sharedChecks")
          : t("rules.pushedChecks")}
      >
        {body}
      </Region>
      {lists}
    </>
  );
}
