import { Text } from "@astryxdesign/core/Text";
import { useQuery } from "@tanstack/react-query";
import type { ReactNode } from "react";
import type { Check, WorkspaceAccess } from "../api";
import { useTranslation } from "react-i18next";
import { evidenceHref } from "../overview-workflow/workflowState";
import { formatCount } from "../ui/format";
import { TextLink } from "../ui/layout/TextLink";
import { lacksViewCapability } from "../workspace-session/capabilities";
import { checkDetailQuery, failingFinding } from "./checkFinding";
import { STALE_TIME } from "../shared/queryTiming";

/** Whether this member may read a check's own record, so a screen may read and link it beside a test. */
export function readsChecks(access: WorkspaceAccess): boolean {
  return access.role === "operator" && !lacksViewCapability(access, "evidence");
}

/** Use the population the connector counted, even if the observations were shortened for export. */
export function FindingSentence({ check }: { check: Check }) {
  const { t, i18n } = useTranslation("evidence-connectors");
  if (!check.finding) return null;
  const { unit, failing, total, itemLabels } = check.finding;
  const remaining = failing - itemLabels.length;
  const key = check.status === "insufficient_evidence"
    ? unit === "region" ? "unreadRegions" : unit === "bucket" ? "unreadBuckets" : "unreadTarget"
    : unit;
  const sentence = t(`evidence.finding.${key}`, {
    count: failing,
    failing: formatCount(failing),
    total: formatCount(total),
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

/**
 * What a failed check found, in at most two secondary lines (the rest in its tooltip), read from the check. Nothing
 * while it loads; `fallback` when the member may not read checks or the check cannot tell. The read never refuses the
 * screen around it, which only borrows it.
 */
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
  if (!readable) return <>{fallback}</>;
  if (check.isPending) return null;
  if (check.data?.finding) return <Text color="secondary"><FindingSentence check={check.data} /></Text>;
  const finding = check.data?.status === "failed" ? failingFinding(check.data) : undefined;
  return finding ? <Text color="secondary" maxLines={2}>{finding.text}</Text> : <>{fallback}</>;
}
