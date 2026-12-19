import { Text } from "@astryxdesign/core/Text";
import { useQuery } from "@tanstack/react-query";
import { loadCheckPage, type Check, type CheckSummary, type WorkspaceAccess } from "../api";
import { sessionScopeKey, sameMemberScope } from "../shared/access";
import { withRequestTimeout } from "../shared/timeouts";
import { useTranslation } from "react-i18next";
import { evidenceHref } from "../overview-workflow/workflowState";
import { formatCount } from "../ui/format";
import { TextLink } from "../ui/layout/TextLink";
import { lacksViewCapability } from "../workspace-session/capabilities";
import { checkDetailQuery, CheckScopeError, failingFinding } from "./checkFinding";
import { STALE_TIME } from "../shared/queryTiming";

/** Whether this member may read a check's own record, so a screen may read and link it beside a test. */
export function readsChecks(access: WorkspaceAccess): boolean {
  return access.role === "operator" && !lacksViewCapability(access, "evidence");
}

/** Use the population the connector counted, even if the observations were shortened for export. */
export function FindingSentence({ check }: { check: Pick<Check, "id" | "status" | "finding"> }) {
  const { t, i18n } = useTranslation("evidence-connectors");
  if (!check.finding) return null;
  const { unit, failing, total, itemLabels } = check.finding;
  const remaining = failing - itemLabels.length;
  const incomplete = check.status === "insufficient_evidence";
  const key = unit === "resource" && total == null ? "resourceUnknownTotal"
    : incomplete && unit === "region" ? "unreadRegions"
    : incomplete && unit === "bucket" ? "unreadBuckets"
    : unit;
  const sentence = t(`evidence.finding.${key}`, {
    count: failing,
    failing: formatCount(failing),
    total: total == null ? undefined : formatCount(total),
    items: new Intl.ListFormat(i18n.language, { type: "conjunction" }).format(itemLabels),
  });
  return (
    <>
      {sentence}
      {remaining > 0 && <> <TextLink href={evidenceHref(check.id)}>
        {t("evidence.finding.more", { amount: formatCount(remaining) })}
      </TextLink></>}
    </>
  );
}

/** One scoped request for the table. Failed reads never reuse a previous member’s evidence. */
export function useRowFindings(access: WorkspaceAccess | undefined, ids: readonly (string | null | undefined)[]) {
  const findingIds = [...new Set(ids.filter((id): id is string => Boolean(id)))].sort();
  const enabled = !!access && readsChecks(access) && findingIds.length > 0;
  const query = useQuery({
    queryKey: ["connector-findings", access && sessionScopeKey(access), findingIds],
    enabled,
    // Keep the scoped read in flight across the table's narrow/wide remount.
    queryFn: async () => {
      const page = await loadCheckPage({ findingIds }, withRequestTimeout());
      if (!access || !page.access || !sameMemberScope(page.access, access)) throw new CheckScopeError();
      return new Map(page.checks.map((check) => [check.id, check]));
    },
    staleTime: STALE_TIME.standard,
    retry: false,
    meta: { shellBackground: true },
  });
  return (id: string | null | undefined) => {
    const check: CheckSummary | undefined = enabled && query.isSuccess && id ? query.data.get(id) : undefined;
    return check?.finding ? <Text color="secondary"><FindingSentence check={check} /></Text> : null;
  };
}

/** Only the opened test reads a detail. Preserve the legacy explanation for other providers. */
export function FailingFinding({ access, checkId }: { access: WorkspaceAccess; checkId: string }) {
  const readable = readsChecks(access);
  const check = useQuery({
    ...checkDetailQuery(access, checkId),
    enabled: readable,
    staleTime: STALE_TIME.standard,
    meta: { shellBackground: true },
  });
  if (!readable || !check.isSuccess) return null;
  if (check.data.finding) return <Text color="secondary"><FindingSentence check={check.data} /></Text>;
  if (itemFindingsOnly(check.data)) return null;
  const finding = check.data.status === "failed" ? failingFinding(check.data) : undefined;
  return finding ? <Text color="secondary" maxLines={2}>{finding.text}</Text> : null;
}

export function itemFindingsOnly(check: Check): boolean {
  const provider = check.source?.provider;
  return provider === "aws" || provider === "vercel" || provider === "netlify"
    || provider === "supabase" || provider === "cloudflare";
}
