import { HStack } from "@astryxdesign/core/HStack";
import { Icon } from "@astryxdesign/core/Icon";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import type { OcIconName } from "../ui/icons";
import "../ui/icons";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import type { CoverageReason, TestCadence, TestCatalogEntry, TestScopeState } from "./transport";

export const PROVIDER_LABELS: Record<TestCatalogEntry["provider"], string> = {
  github: "GitHub",
  google_workspace: "Google Workspace",
};

const REASON_LABELS: Record<CoverageReason, string> = {
  missing_permission: "A permission is missing",
  pagination_gap: "Not every page could be read",
  rate_limit: "The provider limited requests",
  source_unavailable: "The source was unavailable",
  out_of_licence: "Outside the provider licence",
};

export function testHref(ruleId?: string) {
  return ruleId ? `/?${new URLSearchParams({ view: "tests", rule: ruleId })}` : "/?view=tests";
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

function StatusText({ icon, label }: { icon: OcIconName; label: string }) {
  return (
    <HStack gap={1.5} vAlign="center" className="oc-status-text">
      <Icon icon={icon} size="sm" color="secondary" />
      <Text type="body">{label}</Text>
    </HStack>
  );
}

/** The outcome of one scope's latest run, with the reason when it could not see enough. */
export function ScopeResult({ scope, showTarget }: { scope: TestScopeState; showTarget: boolean }) {
  return (
    <VStack gap={1}>
      <HStack gap={2} vAlign="center" wrap="wrap">
        <CheckResultBadge result={scope.result} />
        {showTarget && <Text type="supporting" className="test-catalog-mono">{scope.targetName}</Text>}
      </HStack>
      {scope.result === "insufficient_evidence" && scope.coverageReasons.length > 0 && (
        <Text type="supporting" color="secondary">{reasonText(scope.coverageReasons)}</Text>
      )}
      {!scope.versionKnown && <StatusText icon="oc:needsAttention" label="Unknown rule version" />}
    </VStack>
  );
}

/** Disabled and never run are not outcomes: neither is shown as a pass. */
export function EntryState({ entry }: { entry: TestCatalogEntry }) {
  if (entry.state === "disabled") {
    return (
      <VStack gap={1}>
        <StatusText icon="oc:notConnected" label="Disabled" />
        <Text type="supporting" color="secondary">{PROVIDER_LABELS[entry.provider]} is not connected</Text>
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
