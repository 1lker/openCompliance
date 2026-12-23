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
import { checkDetailQuery, failingFinding, openingFinding } from "./checkFinding";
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

/** A single opened test can also explain a legacy result using its observations. */
export function FailingFinding({ access, checkId, fallback = null }: {
  access: WorkspaceAccess;
  checkId: string;
  fallback?: ReactNode;
}) {
  const readable = readsChecks(access);
  const check = useQuery({
    ...checkDetailQuery(access, checkId),
    enabled: readable,
    staleTime: STALE_TIME.standard,
    meta: { shellBackground: true },
  });
  if (readable && check.isPending) return null;
  if (!readable || !check.isSuccess) return <>{fallback}</>;
  const finding = check.data.status === "failed" ? failingFinding(check.data) : undefined;
  if (!check.data.finding) {
    return finding ? <WrittenText>{finding.text}</WrittenText> : <>{fallback}</>;
  }
  // A saved description can state the expected condition even when the measured result failed.
  const observations = finding?.observations.length ? finding.text : undefined;
  return (
    <TightStack>
      <Text><FindingSentence check={check.data} /></Text>
      {observations ? (
        <WrittenText color="secondary">{observations}</WrittenText>
      ) : check.data.description?.trim() && (
        <TightStack>
          <Text type="supporting" color="secondary">{evidenceText("evidence.peekDescription")}</Text>
          <WrittenText color="secondary">{check.data.description}</WrittenText>
        </TightStack>
      )}
    </TightStack>
  );
}
