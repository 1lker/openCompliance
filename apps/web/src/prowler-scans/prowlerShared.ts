import { translate } from "../i18n/securityOperations";
import { isNonNegativeSafeInteger, isRecord } from "../shared/decoders";
import type { components } from "../generated/schema";

export type ProwlerAccountSource = components["schemas"]["ProwlerAccountSource"];
export type ProwlerAssessmentState = components["schemas"]["ProwlerAssessmentState"];
export type ProwlerEffectiveVerdict = components["schemas"]["ProwlerEffectiveVerdict"];
export type ProwlerScopeAssessmentView = components["schemas"]["ProwlerScopeAssessmentView"];
export type ProwlerScopeItemKind = components["schemas"]["ProwlerScopeItemKind"];
export type ProwlerScopeVerdict = components["schemas"]["ProwlerScopeVerdict"];

const VALID_SCOPE_ITEM_KINDS = new Set<string>(["check", "region", "service", "check_region"]);
const VALID_ASSESSMENT_STATES = new Set<string>(["assessed", "not_assessed"]);
const VALID_SCOPE_VERDICTS = new Set<string>(["passed", "failed", "insufficient_evidence"]);
const VALID_EFFECTIVE_VERDICTS = new Set<string>(["passed", "failed", "excepted", "insufficient_evidence"]);

const SAFE_UNQUOTED_SHELL_ARG = /^[A-Za-z0-9._/+][A-Za-z0-9._/+-]*$/;

/** Unified human-readable label for where a workspace's expected AWS account comes from. */
export function accountSourceLabel(source: ProwlerAccountSource): string {
  switch (source) {
    case "aws_connector":
      return translate("prowler.awsConnector");
    case "prowler_settings":
      return translate("prowler.settings");
    case "unconfigured":
      return translate("prowler.notSet");
  }
}

/**
 * Strictly decodes one `ProwlerScopeAssessmentView` entry from an API response,
 * rejecting malformed shapes and any `not_assessed` item that carries a verdict.
 */
export function decodeScopeAssessment(
  raw: unknown,
  context = "scopeAssessment",
): ProwlerScopeAssessmentView {
  if (
    !isRecord(raw)
    || typeof raw.itemKind !== "string"
    || !VALID_SCOPE_ITEM_KINDS.has(raw.itemKind)
    || typeof raw.itemKey !== "string"
    || raw.itemKey.length === 0
    || (raw.catalogRuleId !== null && typeof raw.catalogRuleId !== "string")
    || typeof raw.assessmentState !== "string"
    || !VALID_ASSESSMENT_STATES.has(raw.assessmentState)
    || (raw.verdict !== null && (typeof raw.verdict !== "string" || !VALID_SCOPE_VERDICTS.has(raw.verdict)))
    || (raw.effectiveVerdict !== null && (typeof raw.effectiveVerdict !== "string" || !VALID_EFFECTIVE_VERDICTS.has(raw.effectiveVerdict)))
    || (raw.assessmentState === "not_assessed" && (raw.verdict !== null || raw.effectiveVerdict !== null))
    || !isNonNegativeSafeInteger(raw.findingCount)
    || !isNonNegativeSafeInteger(raw.passedCount)
    || !isNonNegativeSafeInteger(raw.failedCount)
    || !isNonNegativeSafeInteger(raw.mutedCount)
    || !isNonNegativeSafeInteger(raw.exceptedCount)
    || !isNonNegativeSafeInteger(raw.insufficientEvidenceCount)
  ) {
    throw new Error(`Invalid Prowler scope assessment payload: ${context}`);
  }

  return {
    itemKind: raw.itemKind as ProwlerScopeItemKind,
    itemKey: raw.itemKey,
    catalogRuleId: raw.catalogRuleId,
    assessmentState: raw.assessmentState as ProwlerAssessmentState,
    verdict: raw.verdict as ProwlerScopeVerdict | null,
    effectiveVerdict: raw.effectiveVerdict as ProwlerEffectiveVerdict | null,
    findingCount: raw.findingCount,
    passedCount: raw.passedCount,
    failedCount: raw.failedCount,
    mutedCount: raw.mutedCount,
    exceptedCount: raw.exceptedCount,
    insufficientEvidenceCount: raw.insufficientEvidenceCount,
  };
}

/** POSIX-safe single-quoting for one shell argument (leaves simple safe tokens unquoted). */
export function shellQuote(arg: string): string {
  if (arg.length === 0) return "''";
  if (SAFE_UNQUOTED_SHELL_ARG.test(arg)) return arg;
  return `'${arg.replace(/'/g, "'\\''")}'`;
}

/** Formats the offline `verify-prowler-evidence` CLI command with POSIX-quoted file arguments. */
export function formatVerifyProwlerEvidenceCommand(
  receiptFileName: string,
  scanFileName: string,
): string {
  return `open-compliance-api verify-prowler-evidence ${shellQuote(receiptFileName)} ${shellQuote(scanFileName)}`;
}

/** Command to compact whitespace in a large Prowler JSON-OCSF export with `jq`. */
export const PROWLER_COMPACT_COMMAND =
  "jq -c . prowler-output.ocsf.json > prowler-compact.ocsf.json";

function servicePrefixOfCheck(checkId: string): string | null {
  const trimmed = checkId.trim();
  if (trimmed.length === 0) return null;
  const separator = trimmed.indexOf("_");
  const prefix = separator === -1 ? trimmed : trimmed.slice(0, separator);
  return prefix.length > 0 ? prefix : null;
}

/**
 * Formats a ready-to-copy Prowler AWS JSON-OCSF export command matching any configured expected scope.
 *
 * Prowler `5.51.0..=5.54.0` places `--checks` and `--services` in one mutually exclusive CLI group.
 * When both expected checks and expected services are configured, emit one `--services` command
 * covering the expected services plus each expected check's service prefix so the export covers
 * every expected check and service without combining mutually exclusive flags.
 */
export function formatProwlerExportCommand(scope?: {
  expectedChecks?: readonly string[];
  expectedServices?: readonly string[];
  expectedRegions?: readonly string[];
} | null): string {
  const parts = ["prowler aws -M json-ocsf"];
  const checks = Array.from(new Set((scope?.expectedChecks ?? []).map((item) => item.trim()).filter(Boolean)));
  const services = Array.from(new Set((scope?.expectedServices ?? []).map((item) => item.trim()).filter(Boolean)));
  const regions = Array.from(new Set((scope?.expectedRegions ?? []).map((item) => item.trim()).filter(Boolean)));

  if (checks.length > 0 && services.length > 0) {
    const combinedServices = new Set(services);
    for (const checkId of checks) {
      const service = servicePrefixOfCheck(checkId);
      if (service) combinedServices.add(service);
    }
    parts.push(`--services ${Array.from(combinedServices, shellQuote).join(" ")}`);
  } else if (checks.length > 0) {
    parts.push(`--checks ${checks.map(shellQuote).join(" ")}`);
  } else if (services.length > 0) {
    parts.push(`--services ${services.map(shellQuote).join(" ")}`);
  }

  if (regions.length > 0) {
    parts.push(`--region ${regions.map(shellQuote).join(" ")}`);
  }
  return parts.join(" ");
}
