import { Text } from "@astryxdesign/core/Text";
import type { ReactNode } from "react";
import { useQuery } from "@tanstack/react-query";
import type { Check, WorkspaceAccess } from "../api";
import { i18n } from "../i18n";
import { evidenceText } from "./messages";
import { evidenceHref } from "../overview-workflow/workflowState";
import { formatCount } from "../ui/format";
import { TextLink } from "../ui/layout/TextLink";
import { meets, viewRequirements } from "../workspace-session/capabilities";
import { TightStack } from "../ui/layout";
import { WrittenText } from "../ui/WrittenText";
import { checkDetailQuery, openingFinding, summaryBesideRule } from "./checkFinding";
import { STALE_TIME } from "../shared/queryTiming";

/** Whether this member may read a check's own record, so a screen may read and link it beside a test. */
export function readsChecks(access: WorkspaceAccess): boolean {
  const requirement = viewRequirements.evidence;
  return requirement !== undefined && meets(access, requirement.requires);
}

/** What a check's finding counted, as a sentence and the records it leaves unnamed. */
export function findingSentence(check: Check): { sentence: string; remaining: number } | null {
  if (!check.finding) return null;
  const { unit, failing, total, itemLabels } = check.finding;
  const remaining = failing - itemLabels.length;
  const incomplete = check.status === "insufficient_evidence";
  const key = unit === "resource" && total == null ? "resourceUnknownTotal"
    : incomplete && unit === "region" ? "unreadRegions"
    : incomplete && unit === "bucket" ? "unreadBuckets"
    : unit;
  const values = {
    count: failing,
    failing: formatCount(failing),
    total: total == null ? undefined : formatCount(total),
    items: new Intl.ListFormat(i18n.language, { type: "conjunction" }).format(itemLabels),
  };
  return { sentence: evidenceText(`evidence.finding.${key}`, values), remaining };
}

/** State the measured population only when the connector counted it. */
export function FindingSentence({ check }: { check: Check }) {
  const finding = findingSentence(check);
  if (!finding) return null;
  const { sentence, remaining } = finding;
  return <>{sentence}{remaining > 0 && <> <MoreFindings check={check} remaining={remaining} /></>}</>;
}

function MoreFindings({ check, remaining }: { check: Check; remaining: number }) {
  return <TextLink href={evidenceHref(check.id)}>{evidenceText("evidence.finding.more", { amount: formatCount(remaining) })}</TextLink>;
}

/** The longest finding a page's opening sentence holds; a longer one stands under it whole. */
const LEAD_LENGTH = 180;

/** What a failed check found, when it is short enough to open a page with. */
export function leadFinding(check: Check): string | undefined {
  const finding = check.status === "failed" ? openingFinding(check) : undefined;
  // A single observation is a record of what was read, not always a sentence to open a page with.
  const text = check.finding ? findingSentence(check)?.sentence
    : finding?.from === "observation" ? undefined : finding?.text;
  return text && text.length <= LEAD_LENGTH && !text.includes("\n") ? text : undefined;
}

/** The check behind a test's result, for a member who may read it. */
export function useReadableCheck(access: WorkspaceAccess, checkId: string | undefined) {
  return useQuery({
    ...checkDetailQuery(access, checkId ?? ""),
    enabled: Boolean(checkId) && readsChecks(access),
    staleTime: STALE_TIME.standard,
    meta: { shellBackground: true },
  });
}

/** What the check looks for, under its own label so that it never reads as the result. */
function CheckDescription({ text }: { text: string }) {
  return (
    <TightStack>
      <Text type="supporting" color="secondary">{evidenceText("evidence.peekDescription")}</Text>
      <WrittenText color="secondary">{text}</WrittenText>
    </TightStack>
  );
}

/** A single opened test can also explain a legacy result using its observations. */
export function FailingFinding({ access, checkId, fallback = null, isLeadSaid = false }: {
  access: WorkspaceAccess;
  checkId: string;
  fallback?: ReactNode;
  /** The page opens with `leadFinding`, so only what it leaves out is shown. */
  isLeadSaid?: boolean;
}) {
  const readable = readsChecks(access);
  const check = useReadableCheck(access, checkId);
  if (readable && check.isPending) return null;
  if (!readable || !check.isSuccess) return <>{fallback}</>;
  const finding = check.data.status === "failed" ? openingFinding(check.data) : undefined;
  const isSaid = isLeadSaid && leadFinding(check.data) !== undefined;
  if (!check.data.finding) {
    // The summary of most sources says what the test looks at, so under a failure it never stands without its label.
    const summary = check.data.status === "failed" && finding?.from !== "summary" ? summaryBesideRule(check.data) : undefined;
    // One that only names the test beside its rule adds nothing to the page's own title.
    const title = check.data.title.trim();
    const restates = summary && (summary.hadRule ? summary.text.startsWith(title) : summary.text === title);
    const description = summary && !restates ? summary.text : "";
    const said = isSaid ? undefined : finding?.text;
    if (!said && !description) return isSaid ? null : <>{fallback}</>;
    return (
      <TightStack>
        {said && <WrittenText>{said}</WrittenText>}
        {description && <CheckDescription text={description} />}
      </TightStack>
    );
  }
  const remaining = findingSentence(check.data)?.remaining ?? 0;
  // A saved description can state the expected condition even when the measured result failed.
  const observations = finding?.observations.length ? finding.text : undefined;
  return (
    <TightStack>
      {isSaid
        ? remaining > 0 && <Text><MoreFindings check={check.data} remaining={remaining} /></Text>
        : <Text><FindingSentence check={check.data} /></Text>}
      {observations ? (
        <WrittenText color="secondary">{observations}</WrittenText>
      ) : check.data.description?.trim() && (
        <CheckDescription text={check.data.description} />
      )}
    </TightStack>
  );
}
