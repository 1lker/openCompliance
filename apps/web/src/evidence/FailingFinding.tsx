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
import { checkDetailQuery, failingFinding } from "./checkFinding";
import { STALE_TIME } from "../shared/queryTiming";

/** Whether this member may read a check's own record, so a screen may read and link it beside a test. */
export function readsChecks(access: WorkspaceAccess): boolean {
  const requirement = viewRequirements.evidence;
  return requirement !== undefined && meets(access, requirement.requires);
}

/** State the measured population only when the connector counted it. */
export function FindingSentence({ check }: { check: Check }) {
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
  const sentence = evidenceText(`evidence.finding.${key}`, values);
  const more = remaining > 0 ? evidenceText("evidence.finding.more", { amount: formatCount(remaining) }) : null;
  return <>{sentence}{more && <> <TextLink href={evidenceHref(check.id)}>{more}</TextLink></>}</>;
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
