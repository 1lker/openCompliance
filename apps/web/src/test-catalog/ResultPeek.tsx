import { Button } from "@astryxdesign/core/Button";
import { useMutation, useQuery } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import type { Check, WorkspaceAccess } from "../api";
import { proposalHref } from "../check-exceptions/route";
import { canOpenProviderSetup, providerDisplay } from "../connectors/providerDisplay";
import { checkDetailQuery, failingFinding, partOf } from "../evidence/checkFinding";
import { readsChecks } from "../evidence/FailingFinding";
import { evidenceHref } from "../overview-workflow/workflowState";
import { STALE_TIME } from "../shared/queryTiming";
import { useActionToast } from "../ui/feedback";
import { formatCount } from "../ui/format";
import { TextLink } from "../ui/layout/TextLink";
import type { CheckResult } from "../ui/status/CheckResultBadge";
import { ResultCard } from "../ui/overlay/ResultCard";
import { reachesSection } from "../workspace-session/capabilities";
import { PEEK_FINDING_ITEMS } from "./constants";
import { firstSentence, reasonText, scopeReason } from "./display";
import { testRecordHref } from "./route";
import { runFromPeek } from "./runFromPeek";
import { changesSettings } from "./TestSettings";
import type { TestCatalogEntry } from "./transport";

function normalized(text: string) {
  return text.trim().replace(/\s+/g, " ").toLowerCase();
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

// The check decoder supplies this optional field only on releases with structured findings.
type PeekCheck = Check & {
  finding?: { failing: number; total?: number | null; itemLabels: string[]; unit: string } | null;
};

/** Keep the underlying evidence, omitting only details already represented by the result. */
export function additionalObservations(check: PeekCheck) {
  const gap = check.status === "insufficient_evidence";
  const finding = !check.finding && (check.status === "failed" || (gap && !check.source?.coverageReasons.length)) ? recordedFinding(check) : undefined;
  const shown = finding && firstSentence(finding.text);
  const reasons = check.source?.coverageReasons ?? [];
  const limitation = reasons.length ? normalized(reasonText(reasons)).replace(/[.。]$/, "") : undefined;
  return check.observations.filter(({ id, detail, label }) => {
    const text = partOf(detail).text.trim();
    // The example generator copies the generic rule condition into this row, even when
    // the recorded reason is much more specific. Keep the scope and all actual observations.
    if (gap && limitation && id === `${check.id}:example-verdict`) return false;
    if (limitation && normalized(text).replace(/[.。]$/, "") === limitation) return false;
    return !finding?.observations.includes(label) || !shown?.includes(text);
  });
}

function completeSentence(text: string | undefined, language: string) {
  const value = text?.trim();
  if (!value || /[.!?。！？]$/.test(value)) return value;
  return value + (language === "ja" ? "。" : ".");
}

export function ResultPeek({ access, result, entry, check, settingsHref, openHref, onReload }: {
  access: WorkspaceAccess;
  result: CheckResult;
  entry?: TestCatalogEntry;
  check?: Check;
  settingsHref?: string;
  openHref?: string;
  onReload?: () => void;
}) {
  const { t, i18n } = useTranslation("security-operations");
  const { t: connector } = useTranslation("evidence-connectors");
  const scopes = entry?.scopes ?? [];
  const primary = scopes.find((scope) => scope.result === result && scope.checkId)
    ?? scopes.find((scope) => scope.result === result);
  const failed = result === "failed";
  const gap = result === "insufficient_evidence";
  const checkId = check?.id ?? primary?.checkId;
  const mayRead = readsChecks(access);
  const latest = useQuery({
    ...checkDetailQuery(access, checkId ?? ""),
    enabled: !check && mayRead && (failed || gap || result === "passed") && Boolean(checkId),
    staleTime: STALE_TIME.standard,
    meta: { shellBackground: true },
  });
  const run: PeekCheck | undefined = check ?? (mayRead && latest.isSuccess && latest.data.id === checkId && latest.data.status === result
    ? latest.data : undefined);
  const provider = entry?.provider ?? check?.source?.provider;
  const display = provider && providerDisplay[provider];
  const setup = provider && canOpenProviderSetup(access, provider) ? display?.setup.href : null;
  const mayRun = !!provider && !!setup && access.workspaceId !== "demo" && entry?.state !== "disabled"
    && entry?.connectorHealth !== "revoked" && entry?.connectorHealth !== "not_configured"
    && check?.source?.health !== "revoked" && check?.source?.health !== "not_configured";
  const toast = useActionToast();
  const start = useMutation({
    mutationFn: async () => {
      if (mayRun) await runFromPeek(access, provider);
    },
    onSuccess: () => {
      toast.done(connector("providers.common.runStarted"));
      onReload?.();
    },
    onError: () => toast.failed(connector("providers.common.theRunCouldNotStartTryAgain")),
  });

  const reasons = run?.source?.coverageReasons.length ? run.source.coverageReasons : primary?.coverageReasons ?? [];
  const missingPermission = reasons.includes("missing_permission");
  const missingSetting = reasons.some((reason) => reason === "setting_not_set" || reason === "overlapping_settings");
  const ruleId = entry?.ruleId ?? check?.source?.ruleId;
  const fixSettings = missingSetting && changesSettings(access) && ruleId
    ? settingsHref ?? testRecordHref(ruleId, "settings") : undefined;
  const fix = gap && (fixSettings || (missingPermission && setup));
  const limited = reasons.some((reason) =>
    reason !== "setting_not_set" && reason !== "overlapping_settings" && reason !== "no_people_roster");
  const limitation = limited && display ? (
    <>
      {missingPermission ? t("tests.peekPermission", { provider: display.label }) : completeSentence(reasonText(reasons), i18n.language)}
      {setup && !fix && <>{" "}<TextLink href={setup}>{t("tests.peekFix")}</TextLink></>}
    </>
  ) : undefined;
  const finding = run?.finding;
  const counts = finding && {
    count: finding.failing,
    amount: formatCount(finding.failing),
    total: finding.total == null ? "" : formatCount(finding.total),
  };
  let sentence: string | undefined;
  if (finding && counts && (failed || gap)) {
    if (finding.total == null) sentence = t(gap ? "tests.peekUnread" : "tests.peekAffected", counts);
    else if (gap) sentence = t("tests.peekGapCount", counts);
    else if (finding.unit === "administrator") sentence = t("tests.peekAdminMfa", counts);
    else if (finding.unit === "consoleUser") sentence = t("tests.peekUserMfa", counts);
    else sentence = t("tests.peekFailedCount", counts);
  } else if (result === "passed" && finding?.total && finding.failing === 0) {
    sentence = t("tests.peekPassedCount", { total: formatCount(finding.total) });
  } else if (run && (failed || (gap && !reasons.length))) {
    const text = recordedFinding(run, entry)?.text;
    if (text) sentence = firstSentence(text);
  }
  if (gap && !sentence && !limited) {
    sentence = run?.selfReported?.coverageReason || (primary ? scopeReason(primary, ruleId ?? undefined)
      : reasonText(reasons, run?.source?.unsetSettings, run?.source?.overlappingSettings));
  }
  const href = mayRead && checkId ? openHref ?? evidenceHref(checkId) : undefined;
  const propose = failed && mayRead && checkId && access.workspaceId !== "demo" && reachesSection(access, "proposeException");
  const items = (failed || gap) && finding ? finding.itemLabels.slice(0, PEEK_FINDING_ITEMS) : [];
  // Change approval needs a repository and a collection window chosen on the GitHub page.
  const needsWindow = provider === "github" && (!ruleId || ruleId === "github.change-approval");
  return (
    <ResultCard
      result={result}
      ran={result === "not_run" ? undefined : check?.checkedAt ?? primary?.checkedAt}
      sentence={completeSentence(sentence, i18n.language)}
      items={items}
      remaining={finding ? finding.failing - items.length : 0}
      href={href}
      limitation={limitation}
      actions={(
        <>
          {fix && <Button variant="primary" href={fix} label={t(fixSettings ? "tests.peekFixSetting" : "tests.peekFixAccess")} />}
          {href && <Button variant={fix ? "secondary" : "primary"} href={href} label={t("tests.openCheck")} />}
          {propose && <Button variant="secondary" href={proposalHref(checkId)} label={t("tests.proposeException")} />}
          {mayRun && result !== "not_applicable" && (
            <Button
              variant={result === "not_run" ? "primary" : "secondary"}
              label={connector(result === "not_run" ? "providers.common.runNow" : "providers.common.runAgain")}
              isLoading={start.isPending}
              {...(needsWindow ? { href: setup } : { onClick: () => start.mutate() })}
            />
          )}
        </>
      )}
    />
  );
}
