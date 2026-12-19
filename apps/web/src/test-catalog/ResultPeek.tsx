import { Text } from "@astryxdesign/core/Text";
import { useQuery } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import type { Check, WorkspaceAccess } from "../api";
import { proposalHref } from "../check-exceptions/route";
import { checkDetailQuery, failingFinding, partOf } from "../evidence/checkFinding";
import { FailingFinding, readsChecks } from "../evidence/FailingFinding";
import { evidenceHref } from "../overview-workflow/workflowState";
import { STALE_TIME } from "../shared/queryTiming";
import { DescriptionTip } from "../ui/DescriptionTip";
import { Actions, TightStack } from "../ui/layout";
import { ActionLink } from "../ui/layout/ActionLink";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { CheckResultLine } from "../ui/status/CheckResultLine";
import { LifecycleText } from "../ui/status/LifecycleText";
import { WrittenText } from "../ui/WrittenText";
import { reachesSection } from "../workspace-session/capabilities";
import { firstSentence, reasonText, ScopeResult, scopeReason, testEntryResult } from "./display";
import type { TestCatalogEntry } from "./transport";

function normalized(text: string) {
  return text.trim().replace(/\s+/g, " ").toLowerCase();
}

function sameText(a: string, b: string) {
  return normalized(a) === normalized(b);
}

/** A summary may include a preamble before quoting the entire rule. Neither is a finding. */
function recordedFinding(run: Check, entry?: TestCatalogEntry) {
  const finding = failingFinding(run);
  if (!finding) return undefined;
  const text = normalized(finding.text);
  const ruleText = [run.rule, entry?.current.checks, entry?.current.passesWhen, entry?.resourceScope];
  if (ruleText.some((value) => value?.trim() && text.includes(normalized(value)))) return undefined;
  return finding;
}

/** Keep extra evidence in the peek, leaving repeated observations in the full record. */
export function additionalObservations(check: Check, entry?: TestCatalogEntry) {
  const passes = entry?.current.passesWhen;
  const finding = check.status === "failed" && !("finding" in check && check.finding)
    ? recordedFinding(check, entry) : undefined;
  return check.observations.filter(({ detail, label }) => {
    const text = partOf(detail).text;
    if (finding?.observations.includes(label) && finding.text.includes(text.trim())) return false;
    return !passes || !sameText(passes, text);
  });
}

/** A run can explain its outcome. The catalog can only describe the rule. */
export function ResultPeek({ access, entry, check, observations, settingsHref }: {
  access: WorkspaceAccess;
  entry?: TestCatalogEntry;
  check?: Check;
  observations?: Check["observations"];
  settingsHref?: string;
}) {
  const { t } = useTranslation("security-operations");
  const reviewer = access.role === "reviewer";
  const result = check?.status ?? (entry && testEntryResult(entry, reviewer));
  const scopes = check || !result ? [] : entry?.scopes ?? [];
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
  const finding = run && needsReason ? recordedFinding(run, entry) : undefined;
  const reason = result === "failed" ? finding?.text || gap : gap || finding?.text;
  const current = entry?.current;
  const why = current && "whyItMatters" in current && typeof current.whyItMatters === "string"
    ? current.whyItMatters.trim() : undefined;
  const scope = entry?.resourceScope.trim() || current?.checks.trim();
  // Keep the actual observation, including its source, time and any details following the scope.
  const repeatsScope = scope && observations?.some(({ detail }) =>
    normalized(partOf(detail).text).includes(normalized(scope)));
  const reads = repeatsScope ? undefined : scope;
  const passes = current?.passesWhen.trim();
  const checks = current?.checks.trim();
  const detail = checks && firstSentence(checks);
  const showDetail = detail && ![reads, passes, entry?.title].some((text) => text && sameText(detail, text));
  // The Evidence drawer already has its own full-record link, preserving the list filters.
  const open = !check && mayRead && checkId;
  const propose = result === "failed" && mayRead && checkId && access.workspaceId !== "demo"
    && reachesSection(access, "proposeException");
  const settings = settingsHref && scopes.some((scope) =>
    scope.coverageReasons.some((item) => item === "setting_not_set" || item === "overlapping_settings"));
  return (
    <PeekBlock isFramed>
      {result && (
        <CheckResultLine result={result}>
          {run && needsReason && "finding" in run && run.finding && mayRead
            ? <FailingFinding access={access} checkId={run.id} fallback={reason} />
            : reason}
        </CheckResultLine>
      )}
      {primary && !primary.versionKnown && <LifecycleText kind="test_rule" state="unknown_version" />}
      {primary && (scopes.length > 1 || entry?.provider === "github") && (
        <Text color="secondary">{primary.targetName}</Text>
      )}
      {scopes.map((scope) => scope !== primary && (
        <ScopeResult key={scope.targetId} scope={scope} showTarget ruleId={entry?.ruleId} />
      ))}
      {why && (
        <TightStack>
          <Text type="label" weight="semibold">{t("tests.whyItMatters")}</Text>
          <WrittenText>{why}</WrittenText>
        </TightStack>
      )}
      {reads && (
        <TightStack>
          <Text type="label" weight="semibold">
            {t("tests.reads")}
            {showDetail && <DescriptionTip inline title={t("tests.whatItChecks")} description={detail} />}
          </Text>
          <WrittenText>{reads}</WrittenText>
        </TightStack>
      )}
      {passes && !sameText(passes, reads ?? "") && (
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
