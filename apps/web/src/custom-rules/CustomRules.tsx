import { Button } from "@astryxdesign/core/Button";
import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { Table } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useState } from "react";
import type { WorkspaceAccess } from "../api";
import { ControlApiError } from "../controls/transport";
import { workspaceHref } from "../routes/paths";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { Region } from "../ui/Region";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { LifecycleText } from "../ui/status/LifecycleText";
import { MANAGE_CONTROL_REQUIRES, meets } from "../workspace-session/capabilities";
import DefineCustomRuleDrawer from "./DefineCustomRuleDrawer";
import { cadenceLabel, COVERAGE_LABELS, createCustomRule, type CustomCatalogEntry, type CustomSubjectResult, type NewCustomRule } from "./transport";

export function customRuleHref(ruleId?: string) {
  return workspaceHref("tests", ruleId ? { custom: ruleId } : undefined);
}

/** Whether a rule had a result within its cadence. A rule that is not reported is never shown as passed. */
export function ReportStateText({ entry }: { entry: CustomCatalogEntry }) {
  return entry.state === "reported"
    ? <LifecycleText kind="custom_rule" state="reported" />
    : <LifecycleText kind="custom_rule" state="not_reported" />;
}

/** One subject's latest result, with why its coverage kept it from passing. */
export function SubjectResult({ subject, showSubject }: { subject: CustomSubjectResult; showSubject: boolean }) {
  return (
    <VStack gap={1}>
      <HStack gap={2} vAlign="center" wrap="wrap">
        <CheckResultBadge result={subject.result} />
        {showSubject && <Text type="supporting" className="test-catalog-mono">{subject.subject}</Text>}
      </HStack>
      {subject.coverage !== "complete" && (
        <Text type="supporting" color="secondary">Coverage {COVERAGE_LABELS[subject.coverage].toLowerCase()}</Text>
      )}
    </VStack>
  );
}

function LatestResults({ entry }: { entry: CustomCatalogEntry }) {
  return (
    <VStack gap={2}>
      <ReportStateText entry={entry} />
      {entry.subjects.map((subject) => (
        <SubjectResult key={subject.subject} subject={subject} showSubject />
      ))}
    </VStack>
  );
}

const REFUSALS: Record<string, { message: string; field?: "id" }> = {
  rule_id_taken: { field: "id", message: "Another rule has this identifier. Choose another." },
  request_id_reused: { message: "This request conflicts with one already saved. Review the details and try again." },
  invalid_custom_rule: { message: "Check the rule's details and try again." },
};

/**
 * DESIGN.md 4.1: the catalog's region of custom rules. Their results come from the workspace's own scripts, so each
 * is labelled self-reported; a rule with no result within its cadence is not reported.
 */
export default function CustomRules({ access, entries, narrow, onDefined }: {
  access: WorkspaceAccess;
  entries: CustomCatalogEntry[];
  narrow: boolean;
  onDefined: () => void;
}) {
  const defines = access.role === "operator" && meets(access, MANAGE_CONTROL_REQUIRES);
  const [drawer, setDrawer] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<{ message: string; field?: "id" }>();
  const [requestId, setRequestId] = useState(() => crypto.randomUUID());
  const toast = useActionToast();
  if (entries.length === 0 && access.role === "reviewer") return null;

  async function define(input: NewCustomRule) {
    setBusy(true);
    try {
      const rule = await createCustomRule(access, input, requestId, new AbortController().signal);
      setRequestId(crypto.randomUUID());
      setDrawer(false);
      setError(undefined);
      toast.done(`Defined ${rule.title}`, { href: customRuleHref(rule.id) });
      onDefined();
    } catch (failure) {
      const code = failure instanceof ControlApiError ? failure.code : undefined;
      if (code === "request_id_reused") setRequestId(crypto.randomUUID());
      setError((code && REFUSALS[code]) || { message: "Could not define the rule. Try again." });
    } finally {
      setBusy(false);
    }
  }

  const ruleCell = (entry: CustomCatalogEntry) => (
    <VStack gap={1}>
      <Link href={customRuleHref(entry.rule.id)} hasUnderline>{entry.rule.title}</Link>
      <Text type="supporting" color="secondary">
        <span className="test-catalog-mono">{entry.rule.id}</span> · Self-reported
      </Text>
      {narrow && <LatestResults entry={entry} />}
      {narrow && <Text type="supporting" color="secondary">{cadenceLabel(entry.rule.cadenceHours)}</Text>}
    </VStack>
  );
  const columns = narrow
    ? [{ key: "rule", header: "Rule", renderCell: ruleCell }]
    : [
      { key: "rule", header: "Rule", renderCell: ruleCell },
      { key: "state", header: "Latest result", renderCell: (entry: CustomCatalogEntry) => <LatestResults entry={entry} /> },
      {
        key: "reported", header: "Last reported",
        renderCell: (entry: CustomCatalogEntry) => entry.latestReportedAt
          ? <Text type="body"><DateText value={entry.latestReportedAt} withTime /></Text>
          : <Text type="body" color="secondary">Never</Text>,
      },
      { key: "cadence", header: "Expected", renderCell: (entry: CustomCatalogEntry) => <Text type="body">{cadenceLabel(entry.rule.cadenceHours)}</Text> },
    ];

  return (
    <Region title="Custom rules" headingId="custom-rules-heading"
      meta={entries.length > 0 ? `${entries.length} ${entries.length === 1 ? "rule" : "rules"}` : undefined}
      description="Checks no connector covers. Your own scripts report their results through an API token, so every result is self-reported."
      actions={defines ? <Button label="Define custom rule" variant="secondary" onClick={() => { setError(undefined); setDrawer(true); }} /> : undefined}>
      {entries.length === 0 ? (
        <Text type="body" color="secondary">
          {defines
            ? "No custom rule yet. Define one, then create an API token that reports its results."
            : "No custom rule yet. A member who manages the program defines them."}
        </Text>
      ) : (
        <Table data={entries.map((entry) => ({ ...entry, id: entry.rule.id }))} idKey="id" columns={columns} />
      )}
      {drawer && (
        <DefineCustomRuleDrawer busy={busy} error={error} onClose={() => setDrawer(false)} onSubmit={(input) => void define(input)} />
      )}
    </Region>
  );
}
