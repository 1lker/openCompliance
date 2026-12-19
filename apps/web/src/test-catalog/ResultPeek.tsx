import { Text } from "@astryxdesign/core/Text";
import { useQuery } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import type { Check, WorkspaceAccess } from "../api";
import { proposalHref } from "../check-exceptions/route";
import { checkDetailQuery, failingFinding } from "../evidence/checkFinding";
import { FailingFinding, readsChecks } from "../evidence/FailingFinding";
import { evidenceHref } from "../overview-workflow/workflowState";
import { STALE_TIME } from "../shared/queryTiming";
import { Actions, TightStack } from "../ui/layout";
import { ActionLink } from "../ui/layout/ActionLink";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { WrittenText } from "../ui/WrittenText";
import { reachesSection } from "../workspace-session/capabilities";
import { reasonText, ScopeResult, scopeReason, testEntryResult } from "./display";
import type { TestCatalogEntry } from "./transport";

function sameText(a: string, b: string) {
  return a.trim().toLocaleLowerCase() === b.trim().toLocaleLowerCase();
}

/** A run can explain its outcome. The catalog can only describe the rule. */
export function ResultPeek({ access, entry, check, settingsHref }: {
  access: WorkspaceAccess;
  entry?: TestCatalogEntry;
  check?: Check;
  settingsHref?: string;
}) {
  const { t } = useTranslation("security-operations");
  const reviewer = access.role === "reviewer";
  const result = check?.status ?? (entry && testEntryResult(entry, reviewer));
  const scopes = entry?.scopes ?? [];
  const primary = scopes.find((scope) => scope.result === result && scope.checkId)
    ?? scopes.find((scope) => scope.result === result);
  const needsReason = result === "failed" || result === "insufficient_evidence";
  const checkId = check?.id ?? primary?.checkId;
  const mayRead = readsChecks(access);
  const latest = useQuery({
    ...checkDetailQuery(access, checkId ?? ""),
    enabled: !check && mayRead && needsReason && Boolean(checkId),
    staleTime: STALE_TIME.standard,
    meta: { shellBackground: true },
  });
  const run = check ?? (mayRead && !latest.isError && latest.data?.id === checkId && latest.data?.status === result
    ? latest.data : undefined);
  const source = run?.source;
  const gap = result === "insufficient_evidence" && source?.coverageReasons.length
    ? reasonText(source.coverageReasons, source.unsetSettings, source.overlappingSettings)
    : !check && primary ? scopeReason(primary, entry?.ruleId) : undefined;
  const finding = run && needsReason ? failingFinding(run) : undefined;
  const explanation = gap || finding?.text;
  const reads = entry?.resourceScope.trim();
  const passes = entry?.current.passesWhen.trim();
  const checks = entry?.current.checks.trim();
  const seen = [entry?.title, check?.title, checks, passes, reads];
  const reason = explanation && !seen.some((text) => text && sameText(explanation, text)) ? explanation : undefined;
  const open = !check && needsReason && mayRead && checkId;
  const propose = result === "failed" && mayRead && checkId && access.workspaceId !== "demo"
    && reachesSection(access, "proposeException");
  const settings = settingsHref && scopes.some((scope) =>
    scope.coverageReasons.some((item) => item === "setting_not_set" || item === "overlapping_settings"));
  return (
    <PeekBlock isFramed>
      {result && (
        <WrittenText>
          <CheckResultBadge result={result} />{" "}
          {run && needsReason && "finding" in run && run.finding && mayRead
            ? <FailingFinding access={access} checkId={run.id} fallback={reason} />
            : reason}
        </WrittenText>
      )}
      {!check && primary && (scopes.length > 1 || entry?.provider === "github") && (
        <Text color="secondary">{primary.targetName}</Text>
      )}
      {!check && scopes.map((scope) => scope !== primary && (
        <ScopeResult key={scope.targetId} scope={scope} showTarget ruleId={entry?.ruleId} />
      ))}
      {reads && (
        <TightStack>
          <Text type="label" weight="semibold">{t("tests.reads")}</Text>
          <WrittenText>{reads}</WrittenText>
        </TightStack>
      )}
      {passes && passes !== reads && (
        <TightStack>
          <Text type="label" weight="semibold">{t("tests.passesWhen")}</Text>
          <WrittenText>{passes}</WrittenText>
        </TightStack>
      )}
      {(open || propose || settings) && (
        <Actions isFlush>
          {open && <ActionLink href={evidenceHref(open)} label={t("tests.openCheck")} />}
          {propose && <ActionLink href={proposalHref(checkId)} label={t("tests.proposeException")} />}
          {settings && <ActionLink href={settingsHref} label={t("tests.openSettings")} />}
        </Actions>
      )}
    </PeekBlock>
  );
}
