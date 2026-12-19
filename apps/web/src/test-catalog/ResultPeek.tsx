import { Button } from "@astryxdesign/core/Button";
import { useMutation, useQuery } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import type { Check, WorkspaceAccess } from "../api";
import { proposalHref } from "../check-exceptions/route";
import { canOpenProviderSetup, providerDisplay } from "../connectors/providerDisplay";
import { checkDetailQuery, failingFinding, partOf } from "../evidence/checkFinding";
import { readsChecks } from "../evidence/FailingFinding";
import { evidenceHref } from "../overview-workflow/workflowState";
import { isRecord } from "../shared/decoders";
import { STALE_TIME } from "../shared/queryTiming";
import { useActionToast } from "../ui/feedback";
import { formatCount } from "../ui/format";
import { TextLink } from "../ui/layout/TextLink";
import { ResultCard } from "../ui/overlay/ResultCard";
import { reachesSection } from "../workspace-session/capabilities";
import { PEEK_FINDING_ITEMS } from "./constants";
import { firstSentence, reasonText, scopeReason, testEntryResult } from "./display";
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

/** Keep extra evidence in the peek, leaving repeated observations in the full record. */
export function additionalObservations(check: Check, entry?: TestCatalogEntry) {
  const finding = check.status === "failed" && !("finding" in check && check.finding)
    ? recordedFinding(check, entry) : undefined;
  const shown = finding && firstSentence(finding.text);
  return check.observations.filter(({ detail, label }) =>
    !finding?.observations.includes(label) || !shown?.includes(partOf(detail).text.trim()));
}

/** Only use the scoped check's counts. The observation list may have been shortened. */
function structuredFinding(run?: Check) {
  if (!run || !("finding" in run) || !isRecord(run.finding)) return;
  const { failing, total, itemLabels, unit } = run.finding;
  if (typeof failing !== "number" || !Number.isSafeInteger(failing) || failing < 0
    || (total != null && (typeof total !== "number" || !Number.isSafeInteger(total) || total < failing))
    || !Array.isArray(itemLabels) || itemLabels.length > failing
    || !itemLabels.every((item): item is string => typeof item === "string")) return;
  return { failing, total, itemLabels, unit };
}

export function ResultPeek({ access, entry, check, settingsHref, openHref, onReload }: {
  access: WorkspaceAccess;
  entry?: TestCatalogEntry;
  check?: Check;
  settingsHref?: string;
  openHref?: string;
  onReload?: () => void;
}) {
  const { t } = useTranslation("security-operations");
  const { t: connector } = useTranslation("evidence-connectors");
  const result = check?.status ?? (entry && testEntryResult(entry, access.role === "reviewer")) ?? "not_run";
  const scopes = entry?.scopes ?? [];
  const primary = check ? scopes.find((scope) => scope.checkId === check.id)
    : scopes.find((scope) => scope.result === result && scope.checkId)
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
  const run = check ?? (mayRead && latest.isSuccess && latest.data.id === checkId && latest.data.status === result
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
      {missingPermission ? t("tests.peekPermission", { provider: display.label }) : reasonText(reasons)}
      {setup && !fix && <>{" · "}<TextLink href={setup}>{t("tests.peekFix")}</TextLink></>}
    </>
  ) : undefined;
  const finding = structuredFinding(run);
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
  } else if (run && (failed || gap)) {
    const text = recordedFinding(run, entry)?.text;
    if (text) sentence = firstSentence(text);
  }
  if (gap && !sentence && !limited) {
    sentence = primary ? scopeReason(primary, ruleId ?? undefined)
      : reasonText(reasons, run?.source?.unsetSettings, run?.source?.overlappingSettings);
  }
  const href = check ? openHref : mayRead && checkId ? evidenceHref(checkId) : undefined;
  const propose = failed && mayRead && checkId && access.workspaceId !== "demo" && reachesSection(access, "proposeException");
  const items = (failed || gap) && finding ? finding.itemLabels.slice(0, PEEK_FINDING_ITEMS) : [];
  // Change approval needs a repository and a collection window chosen on the GitHub page.
  const needsWindow = provider === "github" && (!ruleId || ruleId === "github.change-approval");
  return (
    <ResultCard
      result={result}
      ran={result === "not_run" ? undefined : check?.checkedAt ?? primary?.checkedAt}
      sentence={sentence}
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
