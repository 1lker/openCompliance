import { Text } from "@astryxdesign/core/Text";
import type { ReactNode } from "react";
import { useQueries, useQuery } from "@tanstack/react-query";
import { loadCheckPage, type Check, type WorkspaceAccess } from "../api";
import { sessionScopeKey, sameMemberScope } from "../shared/access";
import { withRequestTimeout } from "../shared/timeouts";
import { i18n } from "../i18n";
import { evidenceText } from "./messages";
import { evidenceHref } from "../overview-workflow/workflowState";
import { formatCount } from "../ui/format";
import { TextLink } from "../ui/layout/TextLink";
import { meets, viewRequirements } from "../workspace-session/capabilities";
import { TightStack } from "../ui/layout";
import { checkDetailQuery, CheckScopeError, failingFinding } from "./checkFinding";
import { STALE_TIME } from "../shared/queryTiming";

/** Whether this member may read a check's own record, so a screen may read and link it beside a test. */
export function readsChecks(access: WorkspaceAccess): boolean {
  const requirement = viewRequirements.evidence;
  return requirement !== undefined && meets(access, requirement.requires);
}

type Finding = NonNullable<Check["finding"]>;

/** Same full wording for the banner, peek, record and row tooltip. */
function findingText(finding: Finding, status: Check["status"]) {
  const { unit, failing, total, itemLabels } = finding;
  const remaining = failing - itemLabels.length;
  const incomplete = status === "insufficient_evidence";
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
  const sentence = evidenceText(`evidence.finding.${key}`, values);
  const compact = evidenceText(total == null ? "evidence.finding.rowFailed" : "evidence.finding.row", {
    ...values,
    items: new Intl.ListFormat(i18n.language, { type: "unit" }).format(itemLabels),
  });
  const more = remaining > 0 ? evidenceText("evidence.finding.more", { amount: formatCount(remaining) }) : null;
  return { sentence, compact, more };
}

export function FindingSentence({ check }: { check: Check }) {
  if (!check.finding) return null;
  const { sentence, more } = findingText(check.finding, check.status);
  return <>{sentence}{more && <> <TextLink href={evidenceHref(check.id)}>{more}</TextLink></>}</>;
}

/** Maximum IDs accepted per check-summaries request (checks::MAX_PAGE_SIZE). */
const FINDING_BATCH_SIZE = 100;

/** One query per page of IDs, above both table layouts. Each page must match the current session. */
export function useRowFindings(access: WorkspaceAccess | undefined, ids: readonly (string | null | undefined)[]) {
  const batches: string[][] = [];
  if (access && readsChecks(access)) {
    const unique = [...new Set(ids.filter((id): id is string => Boolean(id)))].sort();
    for (let start = 0; start < unique.length; start += FINDING_BATCH_SIZE) {
      batches.push(unique.slice(start, start + FINDING_BATCH_SIZE));
    }
  }
  const pages = useQueries({
    queries: batches.map((findingIds) => ({
      queryKey: ["connector-findings", access && sessionScopeKey(access), findingIds],
      queryFn: async ({ signal }: { signal: AbortSignal }) => {
        const page = await loadCheckPage({ findingIds }, withRequestTimeout(signal));
        if (!access || !page.access || !sameMemberScope(page.access, access)) throw new CheckScopeError();
        return page.checks;
      },
      staleTime: STALE_TIME.standard,
      retry: false,
      meta: { shellBackground: true },
    })),
  });
  const findings = new Map<string, ReturnType<typeof findingText>>();
  for (const page of pages) {
    if (!page.isSuccess) continue;
    for (const check of page.data) {
      if (check.finding) findings.set(check.id, findingText(check.finding, check.status));
    }
  }
  return findings;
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
    return finding ? <Text color="secondary">{finding.text}</Text> : <>{fallback}</>;
  }
  // The recorded explanation remains visible alongside the connector's count and names.
  return (
    <TightStack>
      <Text color="secondary"><FindingSentence check={check.data} /></Text>
      <Text color="secondary">{finding?.text ?? check.data.description}</Text>
    </TightStack>
  );
}
