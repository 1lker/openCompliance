import type { ReactNode } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { asSentence } from "../connectors/connectorText";
import { providerDisplay } from "../connectors/providerDisplay";
import { FailingFinding, leadFinding, useReadableCheck } from "../evidence/FailingFinding";
import { DateText } from "../ui/DateText";
import { formatCount, formatDate } from "../ui/format";
import { TestTicketLine, useHasTicket } from "../test-tickets/TestTicket";
import { InlineFacts, MachineText, TightStack } from "../ui/layout";
import { OutcomeDetails, OutcomePanel } from "../ui/layout/OutcomePanel";
import { DecisionGroup } from "../ui/layout/DecisionRows";
import { ProofRow } from "../ui/layout/ProofRows";
import { SegmentedBar } from "../ui/SegmentedBar";
import { WrittenText } from "../ui/WrittenText";
import { CHECK_RESULT_FORMS, CheckResultBadge, type CheckResult } from "../ui/status/CheckResultBadge";
import { RESULT_TONES } from "../ui/status/resultTones";
import { LifecycleText } from "../ui/status/LifecycleText";
import {
  coveredText,
  disabledReason,
  enteredSettingsText,
  heldBackByUnsharedAccounts,
  isUnshared,
  lapsedText,
  readDate,
  resultReason,
  scopeReason,
  testEntryLapsed,
  testEntryNotNeeded,
  testEntryResult,
  unsharedLabel,
  unsharedReason,
} from "./display";
import { decidingScope, failedScope, LatestFinding } from "./LatestFinding";
import { GapGuidance, gapActions } from "./PeekGuidance";
import type { TestCatalogEntry, TestScopeState } from "./transport";

/** The most steps the opening sentence names; more stand as lines under it. */
const STEPS_IN_SENTENCE = 2;

/** What a test reads several of, for the sentence that counts them. */
const TARGETS: Partial<Record<TestCatalogEntry["provider"], "Repositories" | "Accounts">> = {
  github: "Repositories", gitlab: "Repositories", bitbucket: "Repositories", azure_devops: "Repositories", aws: "Accounts",
};

/** The results a bar shows, what needs someone first. */
const BAR = [
  ["failed", "error"], ["insufficient_evidence", "info"], ["not_run", "neutral"], ["passed", "success"],
  ["not_applicable", "neutral"],
] as const satisfies readonly (readonly [CheckResult, string])[];

type Opening = {
  lead: string;
  rest?: string;
  /** The sentence holds what the deciding check found. */
  isLeadSaid?: boolean;
  /** The sentence names every step that settles the gap. */
  isStepsSaid?: boolean;
  /** The sentence holds the only target's reason. */
  isReasonSaid?: boolean;
};

/** The test's opening, and that nothing it says is counted when no active framework needs the test. */
function useOpening(props: Parameters<typeof useRunOpening>[0]): Opening {
  const { t } = useTranslation("security-operations");
  const opening = useRunOpening(props);
  if (props.entry.notApplicable) return { lead: t("applicability.lead"), rest: t("applicability.uncounted") };
  if (!testEntryNotNeeded(props.entry, props.reviewer)) return opening;
  return { ...opening, rest: [opening.rest, t("tests.say.notNeeded")].filter(Boolean).join(" ") };
}

/**
 * What the test's last run says, or why there is none, then what follows from it. The result's own line has its day,
 * so the sentence names one only while the source is not connected and that line is left out.
 */
function useRunOpening({ access, entry, reviewer, hasRuns }: {
  access: WorkspaceAccess; entry: TestCatalogEntry; reviewer: boolean; hasRuns: boolean;
}): Opening {
  const { t } = useTranslation("security-operations");
  const say = (key: string, values: Record<string, unknown> = {}) => t(`tests.say.${key}`, values);
  const counted = entry.scopes.filter((scope) => !scope.lapsed);
  const result = testEntryResult(entry);
  const count = (wanted: CheckResult) => counted.filter((scope) => scope.result === wanted).length;
  const isFinding = result === "failed" && count("failed") === 1;
  const check = useReadableCheck(access, isFinding ? failedScope(entry)?.checkId ?? undefined : undefined);

  const inTargets = (key: string, wanted: CheckResult) => say(`${key}In${TARGETS[entry.provider] ?? "Targets"}`,
    { value: formatCount(count(wanted)), total: formatCount(entry.scopes.length) });
  // A target whose result no longer counts stays in the total, so a pass never speaks for it.
  const several = entry.scopes.length > 1;
  // An auditor reads only what is shared with them, so a count of theirs is never the whole test.
  const shared = reviewer ? say("sharedOnly") : undefined;
  const joined = (...parts: (string | undefined)[]) => parts.filter(Boolean).join(" ") || undefined;

  // Nobody has to run a test that is not counted.
  const needsRun = testEntryNotNeeded(entry, reviewer) ? undefined : say("needsRun");

  if (entry.state === "disabled" && !(reviewer && entry.scopes.length === 0)) {
    // One target's result is the test's own only when the test read no other.
    const last = entry.scopes.length === 1 ? entry.scopes[0] : undefined;
    if (reviewer && result === "failed" && count("failed") > 0) {
      return { lead: asSentence(disabledReason(entry)), rest: joined(several ? inTargets("failed", "failed") : say("failed"), shared) };
    }
    const lead = asSentence(disabledReason(entry));
    if (reviewer) return { lead };
    const reason = result === "failed" ? resultReason(entry) : undefined;
    const exception = reason && asSentence(reason);
    // The results are not listed while the source is not connected, so what still counts is said here.
    if (several) {
      return {
        lead,
        rest: result === "failed" ? joined(inTargets("failed", "failed"), exception)
          : result === "insufficient_evidence" ? inTargets("undecided", "insufficient_evidence") : say("noCurrent"),
      };
    }
    return {
      lead,
      rest: last && readDate(last) ? joined(
        say("lastResult", { date: formatDate(last.checkedAt), result: CHECK_RESULT_FORMS[last.result].label }),
        result === null ? say("noLongerCounts") : exception,
      ) : undefined,
    };
  }
  if (entry.scopes.length === 0 || entry.state === "never_run") {
    // Older runs can stand in the list below although none of them counts.
    if (hasRuns) return { lead: say("noCurrent"), rest: reviewer ? undefined : needsRun };
    if (reviewer) return { lead: say("noneShared") };
    const { cadence } = entry;
    return {
      lead: say("neverRun"),
      rest: cadence.kind === "on_request" ? say("runsOnRequest")
        : cadence.intervalHours === 1 ? say("runsHourly") : say("runsEvery", { value: formatCount(cadence.intervalHours) }),
    };
  }
  if (testEntryLapsed(entry)) return { lead: lapsedText(entry.provider), rest: needsRun };
  if (result === "failed") {
    const finding = check.data && leadFinding(check.data);
    if (several) return { lead: inTargets("failed", "failed"), rest: joined(finding && asSentence(finding), shared), isLeadSaid: Boolean(finding) };
    return finding
      ? { lead: asSentence(finding), rest: shared, isLeadSaid: true }
      : { lead: say("failed"), rest: shared };
  }
  if (result === "insufficient_evidence") {
    if (heldBackByUnsharedAccounts(entry)) return { lead: unsharedReason(entry) };
    const steps = reviewer ? [] : [...gapActions(entry, several)];
    const isStepsSaid = steps.length > 0 && steps.length <= STEPS_IN_SENTENCE;
    const reason = resultReason(entry);
    return {
      lead: several ? inTargets("undecided", "insufficient_evidence") : reason ? asSentence(reason) : say("undecided"),
      rest: isStepsSaid ? steps.map((key) => t(key, { provider: providerDisplay[entry.provider].label })).join(" ") : shared,
      isStepsSaid,
      isReasonSaid: !several && Boolean(reason),
    };
  }
  if (result === "not_applicable") {
    return { lead: several ? inTargets("notApplicable", "not_applicable") : say("notApplicable"), rest: shared };
  }
  const entered = resultReason(entry);
  return {
    lead: several ? inTargets("passed", "passed") : say("passed"),
    rest: joined(entered && asSentence(entered), shared),
    isReasonSaid: !several && Boolean(entered),
  };
}

/** Why a target's result is short of decided, the unchecked value its pass rests on, or the exception that covers it. */
function rowReason(entry: TestCatalogEntry, scope: TestScopeState) {
  const reason = scopeReason(scope, entry.ruleId) ?? (scope.lapsed ? undefined : enteredSettingsText(scope.enteredSettings));
  return [reason, coveredText(scope)].filter(Boolean).join(". ") || undefined;
}

/** One target's result with its day, and its reason when the opening sentence does not hold it. */
function OnlyResult({ entry, isReasonSaid }: { entry: TestCatalogEntry; isReasonSaid?: boolean }) {
  const scope = entry.scopes[0]!;
  const date = readDate(scope);
  const reason = isReasonSaid || isUnshared(scope) ? undefined : rowReason(entry, scope);
  const { t } = useTranslation("security-operations");
  return (
    <TightStack>
      <InlineFacts
        separator="space"
        items={[
          scope.lapsed ? t("tests.noCurrentResult") : <CheckResultBadge key="result" result={scope.result} />,
          ...(heldBackByUnsharedAccounts(entry) ? [] : [<MachineText key="target" as="span" type="supporting">{scope.targetName}</MachineText>]),
          ...(date ? [<DateText key="date" value={date} withTime />] : []),
        ]}
      />
      {reason && <WrittenText color="secondary">{asSentence(reason)}</WrittenText>}
      {!scope.versionKnown && <LifecycleText kind="test_rule" state="unknown_version" />}
    </TightStack>
  );
}

/**
 * What the last run said about each target of a test that reads several, the ones that need someone first. The check the
 * panel's buttons act on says what it found on its own row.
 */
export function TestTargets({ access, entry, isUnderOutcome }: {
  access: WorkspaceAccess;
  entry: TestCatalogEntry;
  /** The list stands under `TestOutcome`, whose opening sentence can hold the finding. */
  isUnderOutcome: boolean;
}) {
  const { t } = useTranslation("security-operations");
  if (entry.state === "never_run" || entry.scopes.length < 2) return null;
  const deciding = decidingScope(entry);
  // The opening sentence holds the finding when exactly one target failed, unless it says that the test
  // does not apply or that its source is not connected; the target's row then adds only what is left out.
  const isLeadSaid = isUnderOutcome && !entry.notApplicable && entry.state !== "disabled"
    && entry.scopes.filter((scope) => scope.result === "failed" && !scope.lapsed).length === 1;
  const order = (scope: TestScopeState) => (scope.lapsed ? BAR.length : BAR.findIndex(([result]) => result === scope.result));
  return (
    <DecisionGroup title={t("tests.testResults")} count={entry.scopes.length}>
      {[...entry.scopes].sort((a, b) => order(a) - order(b)).map((scope) => {
        const reason = rowReason(entry, scope);
        return (
          <ProofRow
            key={scope.targetId}
            tone={scope.lapsed ? "idle" : RESULT_TONES[scope.result]}
            title={isUnshared(scope) ? unsharedLabel(scope) : scope.targetName}
            detail={reason && <InlineFacts items={[reason]} />}
            body={(scope === deciding && scope.checkId) || !scope.versionKnown ? (
              <TightStack>
                {scope === deciding && scope.checkId && <FailingFinding access={access} checkId={scope.checkId} isLeadSaid={isLeadSaid} />}
                {!scope.versionKnown && <LifecycleText kind="test_rule" state="unknown_version" />}
              </TightStack>
            ) : undefined}
            state={scope.lapsed ? t("tests.noCurrentResult") : CHECK_RESULT_FORMS[scope.result].label}
            date={readDate(scope)}
            withTime
          />
        );
      })}
    </DecisionGroup>
  );
}

/**
 * The first thing on a test's page: what its last run found, in one sentence, the share of its targets when it reads
 * several (`TestTargets` lists them under it), then what can be done about it.
 */
export function TestOutcome({ access, entry, reviewer, hasResult, hasRuns, primary, settingsHref, fix, mark }: {
  access: WorkspaceAccess;
  entry: TestCatalogEntry;
  reviewer: boolean;
  /** The results are shown; while the source is not connected, only an auditor keeps them in view here. */
  hasResult: boolean;
  /** Runs are listed on the page, also when none of them counts. */
  hasRuns: boolean;
  primary: boolean;
  settingsHref?: string;
  fix?: { href: string; label: string };
  /** The way to say that the test does not apply. */
  mark?: ReactNode;
}) {
  const { t } = useTranslation("security-operations");
  const { lead, rest, isLeadSaid, isStepsSaid, isReasonSaid } = useOpening({ access, entry, reviewer, hasRuns });
  const hasTicket = useHasTicket(access, entry.ruleId);
  const counted = entry.scopes.filter((scope) => !scope.lapsed);
  // One row can stand for several accounts an auditor is not shown, so their share can't be drawn.
  const segments = [
    ...BAR.map(([result, variant]) => ({
      label: CHECK_RESULT_FORMS[result].label, variant, count: counted.filter((scope) => scope.result === result).length,
    })),
    { label: t("tests.noCurrentResult"), variant: "neutral" as const, count: entry.scopes.length - counted.length },
  ].filter(({ count }) => count > 0);
  const total = segments.reduce((sum, { count }) => sum + count, 0);
  const showsResult = hasResult && entry.state !== "never_run" && entry.scopes.length > 0;
  const isGap = !reviewer && !entry.notApplicable && testEntryResult(entry) === "insufficient_evidence" && !heldBackByUnsharedAccounts(entry);
  return (
    <OutcomePanel isSlim lead={lead} rest={rest}>
      {showsResult && total > 1 && !entry.scopes.some(isUnshared) && <SegmentedBar isLead tone="solid" total={total} segments={segments} />}
      {showsResult && (
        <OutcomeDetails>
          <LatestFinding
            access={access}
            entry={entry}
            reviewer={reviewer}
            state={entry.scopes.length === 1 ? <OnlyResult entry={entry} isReasonSaid={isReasonSaid} /> : <></>}
            isLeadSaid={isLeadSaid}
            hidesFinding={entry.scopes.length > 1}
            guidance={isGap && <GapGuidance entry={entry} stepsSaid={isStepsSaid} />}
            primary={primary}
            settingsHref={settingsHref}
            fix={entry.notApplicable ? undefined : fix}
            mark={mark}
          />
        </OutcomeDetails>
      )}
      {hasResult && !showsResult && hasTicket && (
        <OutcomeDetails><TestTicketLine access={access} ruleId={entry.ruleId} failing={false} /></OutcomeDetails>
      )}
    </OutcomePanel>
  );
}
