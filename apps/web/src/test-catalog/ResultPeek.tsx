import { Button } from "@astryxdesign/core/Button";
import { useMutation, useQuery } from "@tanstack/react-query";
import { useEffect, useLayoutEffect, useRef, type ReactNode } from "react";
import { useTranslation } from "react-i18next";
import type { Check, WorkspaceAccess } from "../api";
import { proposalHref } from "../check-exceptions/route";
import { canOpenProviderSetup, providerDisplay } from "../connectors/providerDisplay";
import { checkDetailQuery, isImportedCheck, openingFinding } from "../evidence/checkFinding";
import { readsChecks } from "../evidence/FailingFinding";
import { githubConnectionKeys } from "../github-connection/queries";
import { evidenceHref } from "../overview-workflow/workflowState";
import { ApiError } from "../shared/apiError";
import { REVALIDATE_INTERVAL_MS, STALE_TIME } from "../shared/queryTiming";
import { useActionToast } from "../ui/feedback";
import { formatCount } from "../ui/format";
import { TextLink } from "../ui/layout/TextLink";
import type { CheckResult } from "../ui/status/CheckResultBadge";
import { ResultCard } from "../ui/overlay/ResultCard";
import { reachesSection } from "../workspace-session/capabilities";
import { PEEK_FINDING_ITEMS } from "./constants";
import { coveredText, enteredSettingsText, firstSentence, isUnreadTarget, lapsedText, reasonText, rosterAction, scopeReason, testEntryResult } from "./display";
import { answeredGaps } from "./gapSteps";
import { testRecordHref } from "./route";
import { isGitHubRunning, mayRunFromPeek, runFromPeek } from "./runFromPeek";
import { changesSettings } from "./TestSettings";
import type { TestCatalogEntry } from "./transport";

function normalized(text: string) {
  return text.trim().replace(/\s+/g, " ").toLowerCase();
}

/** A summary may include a preamble before quoting the entire rule, and an imported one describes its test. Neither is a finding. */
function recordedFinding(run: Check, entry?: TestCatalogEntry) {
  if (isImportedCheck(run)) return undefined;
  const finding = openingFinding(run);
  if (!finding) return undefined;
  const text = normalized(finding.text);
  const ruleText = [run.rule, entry?.current.checks, entry?.current.passesWhen, entry?.resourceScope];
  if (ruleText.some((value) => value?.trim() && text.includes(normalized(value)))) return undefined;
  return finding;
}

/** The first sentence of a run's own finding, which the result card shows when the run counted nothing. */
export function summarySentence(run: Check, entry?: TestCatalogEntry) {
  const text = recordedFinding(run, entry)?.text;
  return text ? firstSentence(text) : undefined;
}

/** Whether the result card says what a failed run found. A finding that quotes the rule, or an imported check, leaves it out. */
export function saysFinding(run: Check, entry?: TestCatalogEntry): boolean {
  return Boolean(run.finding || summarySentence(run, entry));
}

function completeSentence(text: string | undefined, language: string) {
  const value = text?.trim();
  if (!value || /[.!?。！？]$/.test(value)) return value;
  return value + (language === "ja" ? "。" : ".");
}

export function ResultPeek({ access, result, entry, check, target, lastComplete, settingsHref, openHref, hasPrimaryAction, ticketAction, onReload }: {
  access: WorkspaceAccess;
  result: CheckResult;
  entry?: TestCatalogEntry;
  check?: Check;
  /** Names the result's target, where nothing else on the panel does. */
  target?: ReactNode;
  lastComplete?: string;
  settingsHref?: string;
  openHref?: string;
  hasPrimaryAction?: boolean;
  /** Opens a ticket about the failure, after the other actions on it. */
  ticketAction?: ReactNode;
  onReload?: () => void;
}) {
  const { t, i18n } = useTranslation("security-operations");
  const { t: connector } = useTranslation("evidence-connectors");
  const scopes = entry?.scopes ?? [];
  // A test that ran, but whose last result is only kept: its source is gone, or was connected again or not read since.
  const lapsed = !check && result === "not_run" && entry !== undefined
    && (entry.hasPastRuns || (scopes.length > 0 && entry.state !== "never_run")) && testEntryResult(entry) === null;
  // The card speaks of a result that still counts, as the steps under it do, and first of a failure no exception covers.
  const deciding = lapsed ? scopes : scopes.filter((scope) => !scope.lapsed && scope.result === result);
  const primary = deciding.find((scope) => scope.checkId && !scope.exceptionUntil)
    ?? deciding.find((scope) => scope.checkId) ?? deciding.find((scope) => scope.result === result);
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
  const run = check ?? (mayRead && latest.isSuccess && latest.data.id === checkId && latest.data.status === result
    ? latest.data : undefined);
  const provider = entry?.provider ?? check?.source?.provider;
  const display = provider && providerDisplay[provider];
  const setup = provider && canOpenProviderSetup(access, provider) ? display?.setup.href : null;
  const mayRun = mayRunFromPeek(access, entry, check);
  const toast = useActionToast();
  const start = useMutation({
    mutationFn: async () => {
      if (mayRun && provider) await runFromPeek(access, provider);
    },
    onSuccess: () => {
      toast.done(connector("providers.common.runStarted"));
      onReload?.();
    },
    onError: (error) => {
      const busy = error instanceof ApiError && error.status === 409 && error.code?.endsWith("run_in_progress");
      toast.failed(connector(busy ? "providers.common.aRunIsAlreadyInProgress" : "providers.common.theRunCouldNotStartTryAgain"));
    },
  });

  // GitHub's pull requests are read after the run has answered: follow it, and show its result when it ends. A question
  // that fails is asked again.
  const follow = useQuery({
    queryKey: githubConnectionKeys.running(access, start.submittedAt),
    queryFn: ({ signal }) => isGitHubRunning(signal),
    enabled: provider === "github" && start.isSuccess,
    refetchInterval: ({ state }) => (state.data === false ? false : REVALIDATE_INTERVAL_MS),
    meta: { shellBackground: true },
  });
  const isFollowing = provider === "github" && start.isSuccess && follow.data !== false;
  const reload = useRef(onReload);
  useLayoutEffect(() => {
    reload.current = onReload;
  });
  const hasEnded = follow.data === false;
  useEffect(() => {
    if (hasEnded) reload.current?.();
  }, [hasEnded]);

  const reasons = run?.source?.coverageReasons.length ? run.source.coverageReasons
    // No run has asked the source about it, so nothing was unavailable.
    : primary && !isUnreadTarget(primary) ? primary.coverageReasons : [];
  const missingPermission = reasons.includes("missing_permission");
  const missingSetting = reasons.some((reason) => reason === "setting_not_set" || reason === "overlapping_settings");
  const ruleId = entry?.ruleId ?? check?.source?.ruleId;
  const fixSettings = missingSetting && changesSettings(access) && ruleId
    ? settingsHref ?? testRecordHref(ruleId, "settings") : undefined;
  const fix = gap && (fixSettings || (missingPermission && setup));
  const roster = gap && reasons.includes("no_people_roster") ? rosterAction(access) : undefined;
  const sourceGaps = reasons.filter((reason) =>
    reason !== "setting_not_set" && reason !== "overlapping_settings" && reason !== "no_people_roster");
  const limited = sourceGaps.length > 0;
  // The connection works when the source answered, so its link promises no fix there.
  const setupLabel = sourceGaps.every((reason) => answeredGaps.has(reason)) ? "tests.openConnector" : "tests.peekFix";
  const limitation = limited && display ? (
    <>
      {missingPermission ? t("tests.peekPermission", { provider: display.label }) : completeSentence(reasonText(reasons, undefined, undefined, ruleId ?? check?.source?.provider), i18n.language)}
      {setup && !fix && <>{" "}<TextLink href={setup}>{t(setupLabel)}</TextLink></>}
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
    sentence = summarySentence(run, entry);
  }
  if (gap && !sentence && !limited) {
    sentence = run?.selfReported?.coverageReason || (primary ? scopeReason(primary, ruleId ?? undefined)
      : reasonText(reasons, run?.source?.unsetSettings, run?.source?.overlappingSettings, ruleId ?? check?.source?.provider));
  }
  // Past runs that count nowhere have no scope to say why, so the card only names that none is current.
  if (lapsed && display && !entry.hasPastRuns) {
    sentence = entry.state === "disabled" ? t("tests.resultNoLongerCounts", { provider: display.label }) : lapsedText(entry.provider);
  }
  const entered = result === "passed"
    ? enteredSettingsText(run?.source?.enteredSettings ?? primary?.enteredSettings) : undefined;
  // Several targets each say it on their own row.
  const covered = failed && !check && primary && scopes.length === 1 ? coveredText(primary) : undefined;
  const href = mayRead && checkId ? openHref ?? evidenceHref(checkId) : undefined;
  const propose = failed && !(!check && primary?.exceptionUntil) && mayRead && checkId && access.workspaceId !== "demo" && reachesSection(access, "proposeException");
  const items = (failed || gap) && finding ? finding.itemLabels.slice(0, PEEK_FINDING_ITEMS) : [];
  const runLabel = connector(result === "not_run" ? "providers.common.runNow" : "providers.common.runAgain");
  return (
    <ResultCard
      result={result}
      word={lapsed ? t("tests.noCurrentResult") : undefined}
      target={target}
      ran={result === "not_run" ? undefined : check?.checkedAt ?? (primary && !isUnreadTarget(primary) ? primary.checkedAt : undefined)}
      lastComplete={lastComplete}
      sentence={completeSentence(sentence, i18n.language)}
      items={items}
      remaining={finding ? finding.failing - items.length : 0}
      href={href}
      limitation={limitation ?? completeSentence(entered ?? covered, i18n.language)}
      actions={(
        <>
          {fix && <Button variant="primary" href={fix} label={t(fixSettings ? "tests.peekFixSetting" : "tests.peekFixAccess")} />}
          {roster && <Button variant={fix || hasPrimaryAction ? "secondary" : "primary"} {...roster} />}
          {href && !openHref && <Button variant={fix || roster || hasPrimaryAction || (lapsed && mayRun) ? "secondary" : "primary"} href={href} label={t("tests.openCheck")} />}
          {propose && <Button variant="secondary" href={proposalHref(checkId)} label={t("tests.proposeException")} />}
          {mayRun && result !== "not_applicable" && (
            <Button
              variant={result === "not_run" ? "primary" : "secondary"}
              label={runLabel}
              isLoading={start.isPending || isFollowing}
              onClick={() => start.mutate()}
            />
          )}
          {ticketAction}
        </>
      )}
    />
  );
}
