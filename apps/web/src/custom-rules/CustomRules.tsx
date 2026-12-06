import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { Pagination } from "@astryxdesign/core/Pagination";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { proportional, Table } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useLayoutEffect, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../api";
import { ControlApiError, ControlScopeError } from "../controls/transport";
import { withRequestTimeout } from "../requestTimeout";
import { workspaceHref } from "../routes/paths";
import { DateText } from "../ui/DateText";
import { Fact } from "../ui/Fact";
import { useActionToast } from "../ui/feedback";
import { Region } from "../ui/Region";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { LifecycleText } from "../ui/status/LifecycleText";
import { MANAGE_CONTROL_REQUIRES, meets } from "../workspace-session/capabilities";
import DefineCustomRuleDrawer from "./DefineCustomRuleDrawer";
import { useCustomRulesChanged, type useCustomCatalog } from "./queries";
import {
  cadenceLabel, createCustomRule, type CustomCatalogEntry, type CustomCatalogPage, type CustomResultCounts, type NewCustomRule,
} from "./transport";

export function customRuleHref(ruleId: string) {
  return workspaceHref("tests", { custom: ruleId });
}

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
 * Each subject's latest result, summed up by the worst of them and how many subjects have it. `inline`: one fact of a
 * supporting line.
 */
export function ResultCounts({ results, inline }: { results: CustomResultCounts; inline?: boolean }) {
  const worst = WORST_FIRST.find(([, count]) => results[count] > 0);
  if (!worst) return <Text type="supporting" color="secondary">No result yet</Text>;
  const [result, count] = worst;
  return (
    <HStack as={inline ? "span" : undefined} gap={2} vAlign="center" wrap="wrap">
      <CheckResultBadge result={result} />
      <Text type="supporting" color="secondary" hasTabularNumbers>
        {results[count]} of {results.subjects} {results.subjects === 1 ? "subject" : "subjects"}
      </Text>
    </HStack>
  );
}

function LastReported({ entry }: { entry: CustomCatalogEntry }) {
  return entry.latestReportedAt
    ? <DateText value={entry.latestReportedAt} withTime />
    : <>Never</>;
}

const REFUSALS: Record<string, { message: string; field?: "id" }> = {
  rule_id_taken: { field: "id", message: "Another rule has this identifier. Choose another." },
  request_id_reused: { message: "This request conflicts with one already saved. Review the details and try again." },
  invalid_custom_rule: { message: "Check the rule's details and try again." },
};

const PENDING_ROWS = [0, 1, 2];

/**
 * DESIGN.md 4.1: the catalog's region of custom rules, one server page at a time. Their results come from the
 * workspace's own scripts, so each is labelled self-reported; a rule with no result within its cadence is not
 * reported.
 */
export default function CustomRules({ access, catalog, narrow, onAccessChange }: {
  access: WorkspaceAccess;
  catalog: ReturnType<typeof useCustomCatalog>;
  narrow: boolean;
  onAccessChange: (error?: ApiError) => void;
}) {
  const defines = access.role === "operator" && meets(access, MANAGE_CONTROL_REQUIRES);
  const [drawer, setDrawer] = useState(false);
  const [busy, setBusy] = useState(false);
  const busyRef = useRef(false);
  const [error, setError] = useState<{ message: string; field?: "id" }>();
  const [requestId, setRequestId] = useState(() => crypto.randomUUID());
  const lifetime = useRef<AbortController | null>(null);
  const toast = useActionToast();
  const changed = useCustomRulesChanged(access);

  useLayoutEffect(() => {
    const controller = new AbortController();
    lifetime.current = controller;
    return () => controller.abort();
  }, []);

  const page: Pick<CustomCatalogPage, "rules" | "total"> | undefined = catalog.searchable
    ? catalog.data
    : { rules: [], total: 0 };
  // Out of scope: the session changed under the read, so the region shows nothing it read.
  if (catalog.unavailable) return null;
  if (access.role === "reviewer" && !catalog.searching && page?.total === 0) return null;

  async function define(input: NewCustomRule) {
    const signal = lifetime.current?.signal;
    if (!signal || signal.aborted || busyRef.current) return;
    busyRef.current = true;
    setBusy(true);
    setError(undefined);
    try {
      const rule = await createCustomRule(access, input, requestId, withRequestTimeout(signal));
      if (signal.aborted) return;
      setRequestId(crypto.randomUUID());
      setDrawer(false);
      toast.done(`Defined ${rule.title}`, { href: customRuleHref(rule.id) });
      changed();
    } catch (failure) {
      if (signal.aborted) return;
      if (failure instanceof ControlScopeError || (failure instanceof ApiError && [401, 403].includes(failure.status))) {
        setDrawer(false);
        onAccessChange(failure instanceof ApiError ? failure : undefined);
        return;
      }
      const code = failure instanceof ControlApiError ? failure.code : undefined;
      if (code === "request_id_reused") setRequestId(crypto.randomUUID());
      // A fresh object each time, so a second refusal like the first still shows and moves focus.
      setError({ ...((code && REFUSALS[code]) || { message: "Could not define the rule. Try again." }) });
    } finally {
      busyRef.current = false;
      if (!signal.aborted) setBusy(false);
    }
  }

  const ruleCell = (entry: CustomCatalogEntry) => narrow ? (
    <VStack gap={1}>
      <Link href={customRuleHref(entry.rule.id)} hasUnderline>{entry.rule.title}</Link>
      <Text type="supporting" color="secondary" className="oc-facts-line">
        <Fact><ReportStateText entry={entry} /></Fact>
        <Fact><LastReported entry={entry} /></Fact>
      </Text>
      <Text type="supporting" color="secondary" className="oc-facts-line">
        <Fact><ResultCounts results={entry.results} inline /></Fact>
        <Fact>Self-reported</Fact>
      </Text>
    </VStack>
  ) : (
    <VStack gap={1}>
      <Link href={customRuleHref(entry.rule.id)} hasUnderline>{entry.rule.title}</Link>
      <Text type="supporting" color="secondary" className="oc-facts-line">
        <Fact><span className="test-catalog-mono">{entry.rule.id}</span></Fact>
        <Fact>Self-reported</Fact>
      </Text>
    </VStack>
  );
  const columns = narrow
    ? [{ key: "rule", header: "Rule", renderCell: ruleCell }]
    : [
      // The rule's identifier reads whole beside its title.
      { key: "rule", header: "Rule", width: proportional(2), renderCell: ruleCell },
      { key: "state", header: "State", renderCell: (entry: CustomCatalogEntry) => <ReportStateText entry={entry} /> },
      { key: "results", header: "Latest results", renderCell: (entry: CustomCatalogEntry) => <ResultCounts results={entry.results} /> },
      {
        key: "reported", header: "Last reported",
        renderCell: (entry: CustomCatalogEntry) => <Text type="body"><LastReported entry={entry} /></Text>,
      },
      { key: "cadence", header: "Expected", renderCell: (entry: CustomCatalogEntry) => <Text type="body">{cadenceLabel(entry.rule.cadenceHours)}</Text> },
    ];
  const retry = <Button label="Retry" variant="secondary" onClick={catalog.retry} />;
  const meta = page
    ? `${page.total} ${page.total === 1 ? "rule" : "rules"}${catalog.searching ? " match" : ""}`
    : undefined;

  return (
    <Region title="Custom rules" headingId="custom-rules-heading" meta={meta}
      description="Checks no connector covers. Your own scripts report their results through an API token, so every result is self-reported."
      actions={defines ? <Button label="Define custom rule" variant="secondary" onClick={() => { setError(undefined); setDrawer(true); }} /> : undefined}>
      {page && catalog.failure && (
        <Banner status="warning" role="status" title="Could not refresh custom rules." endContent={retry} />
      )}
      {!page ? (
        catalog.failure
          ? <Banner status="error" role="alert" title="Could not load custom rules." endContent={retry} />
          : (
            <VStack gap={2}>
              {PENDING_ROWS.map((row) => <Skeleton key={row} height="var(--spacing-10)" />)}
            </VStack>
          )
      ) : page.rules.length === 0 && catalog.page === 1 ? (
        catalog.searching
          ? <EmptyState isCompact headingLevel={3} title="No custom rules match" description="Try another word from a rule's title or identifier." />
          : (
            <EmptyState isCompact headingLevel={3} title="No custom rules yet"
              description={defines
                ? "Define one, then create an API token that reports its results."
                : "A member who manages the program defines them."} />
          )
      ) : (
        <VStack gap={3}>
          <Table data={page.rules.map((entry) => ({ ...entry, id: entry.rule.id }))} idKey="id" columns={columns} />
          {(catalog.page > 1 || catalog.hasMore) && (
            <Pagination variant="none" page={catalog.page} hasMore={catalog.hasMore} onChange={catalog.goTo}
              isDisabled={!catalog.settled} label="Custom rules pages" />
          )}
        </VStack>
      )}
      {drawer && (
        <DefineCustomRuleDrawer busy={busy} error={error} onClose={() => setDrawer(false)} onSubmit={(input) => void define(input)} />
      )}
    </Region>
  );
}
