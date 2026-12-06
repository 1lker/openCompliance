import { HStack } from "@astryxdesign/core/HStack";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { RUN_REASONS } from "../collection-coverage/coverageText";
import { CHECK_RESULT_FORMS, CheckResultBadge, type CheckResult } from "../ui/status/CheckResultBadge";
import { LIFECYCLES, LifecycleText } from "../ui/status/LifecycleText";
import { providerDisplay } from "../connectors/providerDisplay";
import type { CoverageReason, TestCadence, TestCatalogEntry, TestRequirement, TestScopeState } from "./transport";
import { workspaceHref } from "../routes/paths";
import type { TestStatusFilter } from "./route";

const REASON_LABELS: Record<CoverageReason, string> = {
  missing_permission: "A permission is missing",
  pagination_gap: "Not every page could be read",
  rate_limit: "The provider limited requests",
  source_unavailable: "The source was unavailable",
  out_of_licence: "Outside the provider licence",
  unconfirmed_roster: "A roster difference is not yet decided",
};

export function testHref(ruleId?: string) {
  return workspaceHref("tests", ruleId ? { rule: ruleId } : undefined);
}

/** `github.change-approval@1` reads as `Version 1`; any other form is shown whole. */
export function versionLabel(version: string) {
  const at = version.lastIndexOf("@");
  return at > 0 && at < version.length - 1 ? `Version ${version.slice(at + 1)}` : version;
}

export function cadenceText(cadence: TestCadence) {
  if (cadence.kind === "on_request") return "When an operator runs it";
  return cadence.intervalHours === 1 ? "Every hour" : `Every ${cadence.intervalHours} hours`;
}

export function reasonText(reasons: CoverageReason[]) {
  return reasons.map((reason) => REASON_LABELS[reason]).join(", ");
}

/** Why a run read only part of its scope, in the GitHub schedule's words when it recorded a reason. */
export function partialReadReason(runReason: string | null, coverageReasons: CoverageReason[]) {
  const scheduled = runReason ? RUN_REASONS.get(runReason) : undefined;
  if (scheduled) return scheduled;
  return coverageReasons.length > 0 ? reasonText(coverageReasons) : undefined;
}

/** Why a scope's latest run could not decide, in the same words as the GitHub schedule. */
function scopeReason(scope: TestScopeState) {
  const reason = partialReadReason(scope.runReason, scope.coverageReasons);
  if (reason) return reason;
  return scope.coverage === "complete" ? undefined : "Coverage incomplete";
}

/**
 * The outcome of one scope's latest run, with the reason when it could not see enough. A rule
 * this release does not describe is said once by its caller, so its version is not repeated.
 */
export function ScopeResult({ scope, showTarget, ruleKnown = true }: {
  scope: TestScopeState;
  showTarget: boolean;
  ruleKnown?: boolean;
}) {
  const reason = scopeReason(scope);
  return (
    <VStack gap={1}>
      <HStack gap={2} vAlign="center" wrap="wrap">
        <CheckResultBadge result={scope.result} />
        {showTarget && <Text type="supporting" className="test-catalog-mono">{scope.targetName}</Text>}
      </HStack>
      {reason && <Text type="supporting" color="secondary">{reason}</Text>}
      {ruleKnown && !scope.versionKnown && <LifecycleText kind="test_rule" state="unknown_version" />}
    </VStack>
  );
}

/** Requirement codes grouped under the framework that defines them. */
export function requirementsByFramework(requirements: TestRequirement[]) {
  const groups = new Map<string, { framework: string; name: string; codes: TestRequirement[] }>();
  for (const requirement of requirements) {
    const key = `${requirement.framework}/${requirement.edition}`;
    const group = groups.get(key) ?? { framework: requirement.framework, name: requirement.frameworkName, codes: [] };
    group.codes.push(requirement);
    groups.set(key, group);
  }
  return [...groups.entries()].map(([key, group]) => ({ key, ...group }));
}

/** Disabled and never run are not outcomes: neither is shown as a pass. */
export function EntryState({ entry }: { entry: TestCatalogEntry }) {
  if (entry.state === "disabled") {
    return (
      <VStack gap={1}>
        <LifecycleText kind="test" state="disabled" />
        <Text type="supporting" color="secondary">{providerDisplay[entry.provider].label} is not connected</Text>
      </VStack>
    );
  }
  if (entry.state === "never_run" || entry.scopes.length === 0) return <CheckResultBadge result="not_run" />;
  return (
    <VStack gap={2}>
      {entry.scopes.map((scope) => (
        <ScopeResult key={scope.targetId} scope={scope} showTarget={entry.scopes.length > 1 || entry.provider === "github"} />
      ))}
    </VStack>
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

/** Worst-first outcome priority for classifying a test with multiple scopes. */
const RESULT_PRIORITY: readonly CheckResult[] = ["failed", "insufficient_evidence", "passed", "not_applicable", "not_run"];

/** The single status facet value a catalog entry belongs to. */
export function testEntryStatus(entry: TestCatalogEntry): TestStatusFilter {
  if (entry.state === "disabled") return "disabled";
  if (entry.state === "never_run" || entry.scopes.length === 0) return "not_run";
  for (const candidate of RESULT_PRIORITY) {
    if (entry.scopes.some((scope) => scope.result === candidate)) return candidate;
  }
  return "not_run";
}

export const TEST_STATUS_OPTIONS: readonly { value: TestStatusFilter; label: string }[] = [
  { value: "failed", label: CHECK_RESULT_FORMS.failed.label },
  { value: "insufficient_evidence", label: CHECK_RESULT_FORMS.insufficient_evidence.label },
  { value: "passed", label: CHECK_RESULT_FORMS.passed.label },
  { value: "not_applicable", label: CHECK_RESULT_FORMS.not_applicable.label },
  { value: "not_run", label: CHECK_RESULT_FORMS.not_run.label },
  { value: "disabled", label: LIFECYCLES.test.disabled.label },
];

/** Concise one-line status for narrow register rows (DESIGN.md 4.3, three-layer row). */
export function NarrowEntryState({ entry }: { entry: TestCatalogEntry }) {
  const status = testEntryStatus(entry);
  if (status === "disabled") return <LifecycleText kind="test" state="disabled" />;
  return <CheckResultBadge result={status} />;
}
