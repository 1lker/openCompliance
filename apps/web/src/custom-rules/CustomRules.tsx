import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { Pagination } from "@astryxdesign/core/Pagination";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { useLayoutEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { ControlScopeError } from "../controls/transport";
import { workspaceHref } from "../routes/paths";
import { apiErrorCode, isAuthError, type ApiError } from "../shared/apiError";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import {
  InlineFact,
  InlineFacts,
  InlineRow,
  ItemLines,
  MachineText,
  Region,
  RegisterTable,
} from "../ui/layout";
import { useRecentlySavedRow } from "../ui/motion/useRecentlySavedRow";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { LifecycleText } from "../ui/status/LifecycleText";
import { MANAGE_CONTROL_REQUIRES, meets } from "../workspace-session/capabilities";
import DefineCustomRuleDrawer from "./DefineCustomRuleDrawer";
import { useCustomRulesChanged, type useCustomCatalog } from "./queries";
import {
  cadenceLabel, createCustomRule, type CustomCatalogEntry, type CustomCatalogPage, type CustomResultCounts, type NewCustomRule,
} from "./transport";

type CustomRuleRow = CustomCatalogEntry & { id: string };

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

const REFUSALS: Record<string, { message: string; field?: "id" }> = {
  rule_id_taken: { field: "id", message: "Another rule has this identifier. Choose another." },
  request_id_reused: { message: "This request conflicts with one already saved. Review the details and try again." },
  invalid_custom_rule: { message: "Check the rule's details and try again." },
};

/**
 * DESIGN.md 4.1: the catalog's region of custom rules, one server page at a time. Their results come from the
 * workspace's own scripts, so each is labelled self-reported; a rule with no result within its cadence is not
 * reported.
 */
export default function CustomRules({ access, catalog, onAccessChange }: {
  access: WorkspaceAccess;
  catalog: ReturnType<typeof useCustomCatalog>;
  onAccessChange: (error?: ApiError) => void;
}) {
  const defines = access.role === "operator" && meets(access, MANAGE_CONTROL_REQUIRES);
  const [drawer, setDrawer] = useState(false);
  const [busy, setBusy] = useState(false);
  const busyRef = useRef(false);
  const [error, setError] = useState<{ message: string; field?: "id" }>();
  const [requestId, setRequestId] = useState(() => createRequestId());
  const lifetime = useRef<AbortController | null>(null);
  const toast = useActionToast();
  const changed = useCustomRulesChanged(access);
  const savedRowScopeKey = JSON.stringify([
    catalog.data?.search ?? "",
    catalog.searching,
    catalog.searchable,
    catalog.page,
  ]);
  const { recentlySavedRowId, markSaved, clearSaved } = useRecentlySavedRow(savedRowScopeKey);

  useLayoutEffect(() => {
    const controller = new AbortController();
    lifetime.current = controller;
    return () => controller.abort();
  }, []);

  const page: Pick<CustomCatalogPage, "rules" | "total"> | undefined = catalog.searchable
    ? catalog.data
    : { rules: [], total: 0 };
  // Out of scope (an unreadable or mismatched reply, or access denied): withdraw any loaded rules
  // and settle as unavailable so the person can recheck access by hand.
  if (catalog.unavailable) {
    return (
      <Region title="Custom rules" headingId="custom-rules-heading">
        <Banner
          status="warning"
          role="alert"
          title="Custom rules unavailable"
          description="Could not confirm access to custom rules in this workspace."
          endContent={<Button label="Recheck access" variant="secondary" onClick={() => onAccessChange()} />}
        />
      </Region>
    );
  }
  if (access.role === "reviewer" && catalog.unfiltered && page?.total === 0 && !catalog.failure) return null;

  async function define(input: NewCustomRule) {
    const signal = lifetime.current?.signal;
    if (!signal || signal.aborted || busyRef.current) return;
    busyRef.current = true;
    setBusy(true);
    setError(undefined);
    try {
      const rule = await createCustomRule(access, input, requestId, withRequestTimeout(signal));
      if (signal.aborted) return;
      setRequestId(createRequestId());
      setDrawer(false);
      markSaved(rule.id);
      toast.done(`Defined ${rule.title}`, { href: customRuleHref(rule.id) });
      changed();
    } catch (failure) {
      if (signal.aborted) return;
      if (failure instanceof ControlScopeError || isAuthError(failure)) {
        setDrawer(false);
        catalog.withdraw();
        if (isAuthError(failure)) onAccessChange(failure);
        return;
      }
      const code = apiErrorCode(failure);
      if (code === "request_id_reused") setRequestId(createRequestId());
      // A fresh object each time, so a second refusal like the first still shows and moves focus.
      setError({ ...((code && REFUSALS[code]) || { message: "Could not define the rule. Try again." }) });
    } finally {
      busyRef.current = false;
      if (!signal.aborted) setBusy(false);
    }
  }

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
  const retry = <Button label="Retry" variant="secondary" onClick={catalog.retry} />;
  const meta = page
    ? catalog.searched
      ? `${page.total} ${page.total === 1 ? "rule matches" : "rules match"}`
      : `${page.total} ${page.total === 1 ? "rule" : "rules"}`
    : undefined;

  return (
    <Region title="Custom rules" headingId="custom-rules-heading" meta={meta}
      description="Checks no connector covers. Your own scripts report their results through an API token, so every result is self-reported."
      actions={defines ? <Button label="Define custom rule" variant="secondary" onClick={() => { setError(undefined); setDrawer(true); }} /> : undefined}>
      {page && catalog.failure && (
        <Banner status="warning" role="status" title="Could not refresh custom rules." endContent={retry} />
      )}
      {!page ? (
        catalog.failure && !catalog.isFetching
          ? <Banner status="error" role="alert" title="Could not load custom rules." endContent={retry} />
          : <RegionSkeleton label="Loading custom rules" rows={3} />
      ) : page.rules.length === 0 && catalog.page === 1 ? (
        catalog.searched
          ? <EmptyState isCompact headingLevel={3} title="No custom rules match" description="Try another word from a rule's title or identifier." />
          : (
            <EmptyState isCompact headingLevel={3} title="No custom rules yet"
              description={defines
                ? "Define one, then create an API token that reports its results."
                : "A member who manages the program defines them."} />
          )
      ) : (
        <RegisterTable
          kind="records"
          data={page.rules.map((entry) => ({ ...entry, id: entry.rule.id }))}
          idKey="id"
          columns={columns}
          narrowColumns={narrowColumns}
          recentlySavedRowId={recentlySavedRowId}
          onRecentlySavedEnd={clearSaved}
          pagination={(catalog.page > 1 || catalog.hasMore) ? (
            <Pagination variant="none" page={catalog.page} hasMore={catalog.hasMore} onChange={catalog.goTo}
              isDisabled={!catalog.settled} label="Custom rules pages" />
          ) : undefined}
        />
      )}
      <OverlayPresence value={drawer}>
        <DefineCustomRuleDrawer busy={busy} error={error} onClose={() => setDrawer(false)} onSubmit={(input) => void define(input)} />
      </OverlayPresence>
    </Region>
  );
}
