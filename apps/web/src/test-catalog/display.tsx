import { formatInlineCount, translate } from "../i18n/securityOperations";
import type { WorkspaceAccess } from "../api";
import { isRoleRestricted } from "../workspace-session/selectors";
import { i18n } from "../i18n";
import { useTranslation } from "react-i18next";
import { Text } from "@astryxdesign/core/Text";
import { frameworkGroup } from "../framework-packs/frameworkFamilies";
import { RUN_REASONS } from "../collection-coverage/coverageText";
import { providerDisplay } from "../connectors/providerDisplay";
import { peopleHref } from "../people-register/route";
import { workspaceHref } from "../routes/paths";
import { formatDate } from "../ui/format";
import { InlineRow, MachineText, TightStack } from "../ui/layout";
import { CHECK_RESULT_FORMS, CheckResultBadge, type CheckResult } from "../ui/status/CheckResultBadge";
import { LIFECYCLES, LifecycleText } from "../ui/status/LifecycleText";
import { notInUseReason } from "./gapSteps";
import type { TestStatusFilter } from "./route";
import type { CoverageReason, TestCadence, TestCatalogEntry, TestCatalogOutcomes, TestRequirement, TestRuleVersion, TestRun, TestScopeState } from "./transport";

const REASON_LABELS: Record<CoverageReason, string> = {
  missing_permission: "tests.missingPermission",
  pagination_gap: "tests.paginationGap",
  rate_limit: "tests.rateLimit",
  source_unavailable: "tests.sourceUnavailable",
  credential_refused: "tests.credentialRefused",
  out_of_licence: "tests.licence",
  unconfirmed_roster: "tests.unconfirmedRoster",
  setting_not_set: "tests.missingSetting",
  overlapping_settings: "tests.overlappingSettings",
  no_people_roster: "tests.noPeopleRoster",
  not_stated: "tests.notStated",
  not_in_use: "tests.notInUse",
  too_early: "tests.tooEarly",
  contradictory: "tests.contradictory",
};

function settingNotSetText(unsetSettings?: readonly string[]): string {
  if (!unsetSettings?.length) return translate(REASON_LABELS.setting_not_set);
  return translate("tests.notSet", {
    count: unsetSettings.length,
    settings: new Intl.ListFormat(i18n.language).format(unsetSettings),
  });
}

function overlappingSettingsText(overlappingSettings?: readonly string[]): string {
  if (!overlappingSettings?.length) return translate(REASON_LABELS.overlapping_settings);
  return translate("tests.overlap", {
    count: overlappingSettings.length,
    settings: new Intl.ListFormat(i18n.language).format(overlappingSettings),
  });
}

/** What a pass rests on that its source does not report: a value entered in the workspace, which nothing checks. */
export function enteredSettingsText(enteredSettings?: readonly string[]): string | undefined {
  if (!enteredSettings?.length) return undefined;
  return translate("tests.enteredSettings", { settings: new Intl.ListFormat(i18n.language).format(enteredSettings) });
}

/**
 * The words of the link to a test's source: "Connect" while the source is not connected, so the link names the step the
 * Connection fact and the empty Runs tab ask for, and the source's own "Open" label once it is.
 */
export function setupActionLabel(entry: Pick<TestCatalogEntry, "provider" | "connectorHealth">): string {
  const provider = providerDisplay[entry.provider];
  // People joins is not connected as such: an HR roster and imports set it up, so its screen keeps its own label.
  if (entry.provider === "people_joins") return provider.setup.label;
  return entry.connectorHealth === "not_configured" ? translate("tests.connect", { provider: provider.label }) : provider.setup.label;
}

/** Resolve on render so cached catalogue entries follow the interface language. */
export function whyItMatters(current: TestRuleVersion) {
  const sentence = current.whyItMatters?.trim();
  if (!sentence) return undefined;
  const key = current.version.replaceAll(".", "-");
  return translate(`tests.rationale.${key}`, { defaultValue: sentence });
}

export function testHref(ruleId?: string) {
  return workspaceHref("tests", ruleId ? { rule: ruleId } : undefined);
}

/** `github.change-approval@1` reads as `Version 1`; any other form is shown whole. */
export function versionLabel(version: string) {
  const at = version.lastIndexOf("@");
  return at > 0 && at < version.length - 1 ? translate("tests.version", { version: version.slice(at + 1) }) : version;
}

export function cadenceText(cadence: TestCadence, reviewer = false) {
  if (cadence.kind === "on_request") return reviewer ? translate("tests.onRequest") : translate("tests.byOperator");
  return translate("tests.cadence", { count: cadence.intervalHours, number: formatInlineCount(cadence.intervalHours) });
}

export function reasonText(
  reasons: CoverageReason[],
  unsetSettings?: readonly string[],
  overlappingSettings?: readonly string[],
  ruleOrProvider?: string | null,
) {
  return reasons
    .map((reason) => {
      if (reason === "setting_not_set") return settingNotSetText(unsetSettings);
      if (reason === "overlapping_settings") return overlappingSettingsText(overlappingSettings);
      return translate((reason === "not_in_use" && notInUseReason(ruleOrProvider)) || REASON_LABELS[reason]);
    })
    // Each reason is a sentence of its own ("A permission is missing"), so they join as sentences.
    .join(". ");
}

/** Why a run read only part of its scope, in the GitHub schedule's words when it recorded a reason. */
export function partialReadReason(
  runReason: string | null,
  coverageReasons: CoverageReason[],
  unsetSettings?: readonly string[],
  overlappingSettings?: readonly string[],
  ruleId?: string,
) {
  const scheduled = runReason ? RUN_REASONS.get(runReason) : undefined;
  if (scheduled) return scheduled;
  return coverageReasons.length > 0 ? reasonText(coverageReasons, unsetSettings, overlappingSettings, ruleId) : undefined;
}

const FEATURE_OFF_REASONS: Record<string, string> = {
  "github.dependabot-critical-within-sla": "tests.dependabotOff",
  "github.dependabot-high-within-sla": "tests.dependabotOff",
  "github.dependabot-medium-low-within-sla": "tests.dependabotOff",
  "github.code-scanning-enabled": "tests.codeScanningOff",
  "github.code-scanning-critical-high-within-sla": "tests.codeScanningOff",
  "github.secret-alerts-resolved": "tests.secretScanningOff",
};

/** Why a GitHub rule with complete coverage still recorded insufficient evidence: its feature is off. */
export function featureOffReason(ruleId: string): string | undefined {
  const key = FEATURE_OFF_REASONS[ruleId];
  return key ? translate(key) : undefined;
}

/** Why one recorded run could not decide, or the unchecked value its pass rests on, shared between the test peek and the test record runs table. */
export function runReason(run: TestRun, ruleId?: string): string | undefined {
  if (run.result === "passed") return enteredSettingsText(run.enteredSettings);
  if (run.result !== "insufficient_evidence") return undefined;
  if (run.coverageReasons.length > 0) {
    return reasonText(run.coverageReasons, run.unsetSettings, run.overlappingSettings, ruleId);
  }
  return run.coverage === "complete" && ruleId ? featureOffReason(ruleId) : undefined;
}

/**
 * Whether no run has read the target since it was added, selected or put back in scope. The API gives it no check and
 * no run reason: a run that found the source unavailable has one of them.
 */
export function isUnreadTarget(scope: TestScopeState) {
  return scope.checkId === null && scope.runReason === null && scope.coverage === "unknown"
    && scope.coverageReasons.length === 1 && scope.coverageReasons[0] === "source_unavailable";
}

/** That an approved exception in force accepts all the target's failed result found, and until when. */
export function coveredText(scope: TestScopeState): string | undefined {
  return scope.exceptionUntil ? translate("tests.coveredUntil", { date: formatDate(scope.exceptionUntil) }) : undefined;
}

/** Why a scope's latest run could not decide, in the same words as the GitHub schedule. */
export function scopeReason(scope: TestScopeState, ruleId?: string) {
  if (isUnreadTarget(scope)) return translate("tests.notReadYet");
  const reason = partialReadReason(scope.runReason, scope.coverageReasons, scope.unsetSettings, scope.overlappingSettings, ruleId);
  if (reason) return reason;
  if (scope.coverage === "complete") {
    return scope.result === "insufficient_evidence" && ruleId ? featureOffReason(ruleId) : undefined;
  }
  return translate("tests.incompleteCoverage");
}

/** The target ID the API gives the one row that stands for AWS accounts an auditor is not shown. */
const UNSHARED_ACCOUNTS = "not-shared";
/** The same for repositories, subscriptions and projects that no run has read. */
const UNSHARED_RESOURCES = "not-shared-resources";

/** Whether the row stands for accounts, repositories, subscriptions or projects an auditor is not shown, without naming them. */
export const isUnshared = (scope: TestScopeState) => scope.targetId === UNSHARED_ACCOUNTS || scope.targetId === UNSHARED_RESOURCES;

/** What such a row stands for. */
export function unsharedLabel(scope: TestScopeState): string {
  return translate(scope.targetId === UNSHARED_RESOURCES ? "tests.unsharedResources" : "tests.unsharedAwsAccounts");
}

/** When a run read the target, or null where its date is not a run's (not read yet, or not shared with an auditor). */
export function readDate(scope: TestScopeState): string | null {
  return isUnreadTarget(scope) || isUnshared(scope) ? null : scope.checkedAt;
}

/** Whether only accounts or repositories an auditor is not shown hold the test back: no cause or step can be told then. */
export function heldBackByUnsharedAccounts(entry: TestCatalogEntry) {
  const gaps = entry.scopes.filter((scope) => !scope.lapsed && scope.result === "insufficient_evidence");
  return gaps.length > 0 && gaps.every(isUnshared);
}

/** That unshared accounts or repositories hold the test back, by what the auditor's row stands for. */
export function unsharedReason(entry: TestCatalogEntry): string {
  return translate(entry.scopes.some((scope) => scope.targetId === UNSHARED_RESOURCES)
    ? "tests.say.unsharedResources" : "tests.say.unshared");
}

/** The account, repository or project a result is about. */
export function ScopeTarget({ scope }: { scope: TestScopeState }) {
  return isUnshared(scope)
    ? <Text type="supporting">{unsharedLabel(scope)}</Text>
    : <MachineText type="supporting">{scope.targetName}</MachineText>;
}

/** Whether a test's result names its target: always among several, and for GitHub also a single repository. */
export function namesTarget(entry: TestCatalogEntry): boolean {
  return entry.scopes.length > 1 || entry.provider === "github";
}

/**
 * The outcome of one scope's latest run, with the reason when it could not see enough. A rule
 * this release does not describe is said once by its caller, so its version is not repeated.
 */
export function ScopeResult({ scope, showTarget, ruleKnown = true, ruleId, resultInHeading = false }: {
  scope: TestScopeState;
  showTarget: boolean;
  resultInHeading?: boolean;
  ruleKnown?: boolean;
  ruleId?: string;
}) {
  // Beside a heading that names the only result, the result card says that an exception covers it.
  const covered = resultInHeading ? undefined : coveredText(scope);
  const reason = scopeReason(scope, ruleId) ?? (scope.lapsed ? undefined : enteredSettingsText(scope.enteredSettings));
  // No heading says that a result no longer counts, so its row does.
  const headingSays = resultInHeading && !scope.lapsed;
  if (headingSays && !showTarget && !reason && (!ruleKnown || scope.versionKnown)) return null;
  return (
    <TightStack>
      {(!headingSays || showTarget) && (
        <InlineRow>
          {!headingSays && (scope.lapsed
            ? <Text color="secondary">{translate("tests.noCurrentResult")}</Text>
            : <CheckResultBadge result={scope.result} />)}
          {showTarget && <ScopeTarget scope={scope} />}
        </InlineRow>
      )}
      {reason && <Text color="secondary">{reason}</Text>}
      {covered && <Text color="secondary">{covered}</Text>}
      {ruleKnown && !scope.versionKnown && <LifecycleText kind="test_rule" state="unknown_version" />}
    </TightStack>
  );
}

/**
 * Requirement codes grouped under the framework that defines them. A framework shipped in parts (SOC 2) is one
 * group: `framework` stays the first part's slug for its mark, `groupKey` is the family's id.
 */
export function requirementsByFramework(requirements: TestRequirement[]) {
  const groups = new Map<string, { framework: string; groupKey: string; name: string; codes: TestRequirement[] }>();
  for (const requirement of requirements) {
    const framework = frameworkGroup(requirement.framework, requirement.frameworkName);
    const key = `${framework.key}/${requirement.edition}`;
    const group = groups.get(key)
      ?? { framework: requirement.framework, groupKey: framework.key, name: framework.name, codes: [] };
    group.codes.push(requirement);
    groups.set(key, group);
  }
  return [...groups.entries()].map(([key, group]) => ({ key, ...group }));
}

/** Why a disabled test does not run: its provider's custom reason, or `<label> is not connected`. */
export function disabledReason(entry: TestCatalogEntry): string {
  const provider = providerDisplay[entry.provider];
  return provider.disabledTestReason ?? translate("tests.disconnected", { provider: provider.label });
}

/**
 * Why a test's latest result could not decide, in the words its peek uses: the reason of the first scope that
 * recorded insufficient evidence. For a pass, the unchecked value it rests on. For a failure, the exception when every
 * failed scope is covered by one, until the first of them expires. Nothing otherwise.
 */
export function resultReason(entry: TestCatalogEntry): string | undefined {
  const result = testEntryResult(entry);
  if (result === "passed") {
    return enteredSettingsText([...new Set(entry.scopes.filter((scope) => !scope.lapsed).flatMap((scope) => scope.enteredSettings ?? []))]);
  }
  if (result === "failed") {
    const failed = entry.scopes.filter((scope) => scope.result === "failed" && !scope.lapsed);
    if (!failed.every((scope) => scope.exceptionUntil)) return undefined;
    const [first] = failed.sort((a, b) => Date.parse(a.exceptionUntil!) - Date.parse(b.exceptionUntil!));
    return first && coveredText(first);
  }
  if (result !== "insufficient_evidence") return undefined;
  for (const scope of entry.scopes) {
    if (scope.lapsed || scope.result !== "insufficient_evidence") continue;
    const reason = scopeReason(scope, entry.ruleId);
    if (reason) return reason;
  }
  return undefined;
}

/**
 * Where a test that found no people list gets one: the source of people, which can be an identity provider as well as
 * an HR system. Someone who opens the connectors and not the people connects an HR system instead.
 */
export function rosterAction(access: WorkspaceAccess | undefined) {
  if (!access) return undefined;
  if (!isRoleRestricted(access, "people")) return { href: peopleHref({ tab: "source" }), label: translate("tests.choosePeopleSource") };
  return isRoleRestricted(access, "connectors")
    ? undefined
    : { href: workspaceHref("connectors", { category: "people" }), label: translate("tests.connectHr") };
}

/** Disabled and never run are not outcomes: neither is shown as a pass. */
export function EntryState({
  entry,
  singleResultInHeading = false,
  reviewer = false,
}: {
  entry: TestCatalogEntry;
  /** A single scope can put its badge beside the property title. Multiple scopes always keep their own badges. */
  singleResultInHeading?: boolean;
  reviewer?: boolean;
}) {
  const { t } = useTranslation("security-operations");
  if (entry.state === "disabled") {
    if (reviewer) {
      if (entry.scopes.length === 0) {
        return <Text color="secondary">{t("tests.sharedEvidence")}</Text>;
      }
    } else {
      return (
        <TightStack>
          <LifecycleText kind="test" state="disabled" />
          <Text color="secondary">{disabledReason(entry)}</Text>
        </TightStack>
      );
    }
  }
  if (entry.hasPastRuns) return <Text color="secondary">{translate("tests.noCurrentResult")}</Text>;
  if (entry.state === "never_run" || entry.scopes.length === 0) return <CheckResultBadge result="not_run" />;
  return (
    <TightStack>
      {entry.scopes.map((scope) => (
        <ScopeResult
          key={scope.targetId}
          scope={scope}
          resultInHeading={singleResultInHeading && entry.scopes.length === 1}
          showTarget={namesTarget(entry)}
          ruleId={entry.ruleId}
        />
      ))}
      {/* The peek's result card says this in its own words. */}
      {!singleResultInHeading && testEntryLapsed(entry) && (
        <Text>{lapsedText(entry.provider)}</Text>
      )}
    </TightStack>
  );
}

/** The latest run in any scope that read its full scope. */
export function lastCompleteRun(scopes: TestScopeState[]) {
  return scopes
    .map((scope) => scope.lastCompleteRunAt)
    .filter((value): value is string => typeof value === "string")
    .sort()
    .at(-1);
}

/** The first sentence of a rule's description, for the one-line record header (DESIGN.md 4.7). */
export function firstSentence(text: string): string {
  const trimmed = text.trim();
  if (!trimmed) return "";
  const boundary = /\.\s+(?=[A-Z])/.exec(trimmed);
  return boundary ? trimmed.slice(0, boundary.index + 1) : trimmed;
}

/** Any sentences after `firstSentence(text)` so Details never repeats the record header's summary. */
export function restOfChecks(text: string): string {
  const trimmed = text.trim();
  const lead = firstSentence(trimmed);
  if (!lead || lead === trimmed) return "";
  return trimmed.slice(lead.length).trim();
}

/** What counting a test by its result reads: an entry of the catalog, or of its short form for a count. */
type CountedEntry = TestCatalogEntry | TestCatalogOutcomes["entries"][number];

/** Worst-first outcome priority for classifying a test with multiple scopes. */
const RESULT_PRIORITY: readonly CheckResult[] = ["failed", "insufficient_evidence", "passed", "not_applicable", "not_run"];

/**
 * The latest result a test counts under: the worst of its scopes' latest results, or not run while its connected source
 * has recorded none. A test whose source is no longer connected keeps a recorded failure or insufficient evidence, so
 * neither hides behind Disabled, but nothing else it recorded counts: no current run proves a pass. A lapsed result
 * counts nowhere, as on the server, and neither do past runs of a source that reads something else now. Null when the
 * test counts under no result.
 */
export function testEntryResult(entry: CountedEntry): CheckResult | null {
  const disabled = entry.state === "disabled";
  if (entry.hasPastRuns) return null;
  if (entry.scopes.length === 0) return disabled ? null : "not_run";
  if (entry.state === "never_run") return "not_run";
  const counted = entry.scopes.filter((scope) => !scope.lapsed);
  if (counted.length === 0) return null;
  const worst = RESULT_PRIORITY.find((candidate) => counted.some((scope) => scope.result === candidate)) ?? "not_run";
  if (disabled && worst !== "failed" && worst !== "insufficient_evidence") return null;
  return worst;
}

/**
 * The test as its page and its panel show it. Without its source it counts only a failure or a gap, so any other result
 * it recorded reads as lapsed.
 */
export function withoutUncountedResults(entry: TestCatalogEntry): TestCatalogEntry {
  if (entry.state !== "disabled") return entry;
  return {
    ...entry,
    scopes: entry.scopes.map((scope) => scope.result === "failed" || scope.result === "insufficient_evidence"
      ? scope : { ...scope, lapsed: true }),
  };
}

/** The connectors whose tests read repositories, which a member can take out of scope. */
const REPOSITORY_PROVIDERS: ReadonlySet<TestCatalogEntry["provider"]> = new Set(["github", "gitlab", "bitbucket", "azure_devops"]);

/** Why a connected test's last result no longer counts. */
export function lapsedText(provider: TestCatalogEntry["provider"]): string {
  const key = REPOSITORY_PROVIDERS.has(provider) ? "tests.repositoryResultLapsed" : "tests.sourceResultLapsed";
  return translate(key, { provider: providerDisplay[provider].label });
}

/** Whether a connected test has only results that no longer count, so it needs a new run. */
export function testEntryLapsed(entry: TestCatalogEntry): boolean {
  return !testEntryDisabled(entry) && testEntryResult(entry) === null;
}

/** Whether a test's source is not connected. */
export function testEntryDisabled(entry: TestCatalogEntry): boolean {
  return entry.state === "disabled";
}

/**
 * Whether a test cannot run and has nothing to show: its source is not connected and it counts under no result, so no
 * recorded failure or insufficient evidence hides behind it. The tests list leaves these out until the operator asks
 * for every test. A reviewer cannot connect a source, so every test shared with them is listed.
 */
export function testEntryWaitsForSource(entry: TestCatalogEntry, reviewer = false): boolean {
  return !reviewer && testEntryDisabled(entry) && testEntryResult(entry) === null;
}

/**
 * Whether the workspace does not count a connected test: it follows only the tests its active frameworks need and
 * none needs this one (Settings › Workspace). Its runs are kept, but no result of it counts. A reviewer sees results.
 */
export function testEntryNotNeeded(entry: CountedEntry, reviewer = false): boolean {
  return !reviewer && entry.needed === false && entry.state !== "disabled";
}

/**
 * Whether a test is among the chosen Status values: by its result, or by Disabled while its source is not connected.
 * A test that does not count matches no result.
 */
export function matchesTestStatus(entry: TestCatalogEntry, statuses: readonly TestStatusFilter[], reviewer = false): boolean {
  if (statuses.length === 0) return true;
  if (entry.notApplicable) return statuses.includes("not_applicable");
  if (testEntryNotNeeded(entry, reviewer)) return false;
  if (statuses.includes("disabled") && testEntryDisabled(entry)) return true;
  const result = testEntryResult(entry);
  return result !== null && statuses.includes(result);
}

/** The results counted above the tests list, worst first. */
export const COUNTED_RESULTS = ["failed", "insufficient_evidence", "passed", "not_run"] as const;
export type CountedResult = (typeof COUNTED_RESULTS)[number];

/** How many of the tests count under each counted result; a test counts under one result at most. */
export function countResults(entries: readonly CountedEntry[], reviewer = false): Record<CountedResult, number> {
  const counts: Record<CountedResult, number> = { failed: 0, insufficient_evidence: 0, passed: 0, not_run: 0 };
  for (const entry of entries) {
    if (testEntryNotNeeded(entry, reviewer)) continue;
    const result = testEntryResult(entry);
    if (result !== null && result !== "not_applicable") counts[result] += 1;
  }
  return counts;
}

/** `isUnreadTarget` for a scope of the catalog or of its short form. */
const isUnreadScope = (scope: CountedEntry["scopes"][number]) => "checkId" in scope ? isUnreadTarget(scope) : scope.unread === true;

/** When the oldest of the runs behind the counted results was checked: no counted result is older. */
export function oldestCountedRun(entries: readonly CountedEntry[], reviewer = false): string | undefined {
  return entries
    .filter((entry) => !testEntryNotNeeded(entry, reviewer) && COUNTED_RESULTS.some((result) =>
      result !== "not_run" && result === testEntryResult(entry)))
    .flatMap((entry) => entry.scopes.filter((scope) => !scope.lapsed && !isUnreadScope(scope)).map((scope) => scope.checkedAt))
    .sort((a, b) => Date.parse(a) - Date.parse(b))[0];
}

export const TEST_STATUS_OPTIONS: readonly { value: TestStatusFilter; label: string }[] = [
  { value: "failed", get label() { return CHECK_RESULT_FORMS.failed.label; } },
  { value: "insufficient_evidence", get label() { return CHECK_RESULT_FORMS.insufficient_evidence.label; } },
  { value: "passed", get label() { return CHECK_RESULT_FORMS.passed.label; } },
  { value: "not_applicable", get label() { return CHECK_RESULT_FORMS.not_applicable.label; } },
  { value: "not_run", get label() { return CHECK_RESULT_FORMS.not_run.label; } },
  { value: "disabled", get label() { return LIFECYCLES.test.disabled.label; } },
];

/** Concise one-line status for narrow register rows (DESIGN.md 4.3, three-layer row). */
export function NarrowEntryState({ entry, reviewer = false }: { entry: TestCatalogEntry; reviewer?: boolean }) {
  const { t } = useTranslation("security-operations");
  if (entry.notApplicable) return <CheckResultBadge result="not_applicable" />;
  if (testEntryNotNeeded(entry, reviewer)) return <Text color="secondary">{t("tests.notCounted")}</Text>;
  const result = testEntryResult(entry);
  if (result) return <CheckResultBadge result={result} />;
  if (testEntryLapsed(entry)) return <Text color="secondary">{t("tests.noCurrentResult")}</Text>;
  return reviewer && entry.scopes.length === 0
    ? <Text color="secondary">{t("tests.sharedEvidence")}</Text>
    : <LifecycleText kind="test" state="disabled" />;
}
