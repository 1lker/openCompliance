import { useTranslation } from "react-i18next";
import { providerDisplay } from "../connectors/providerDisplay";
import { TightStack } from "../ui/layout";
import { PeekBand } from "../ui/overlay/ResultCard";
import { WrittenText } from "../ui/WrittenText";
import { CHANGE_APPROVAL_TEST } from "./constants";
import { heldBackByUnsharedAccounts, isUnreadTarget, isUnshared } from "./display";
import { gapStep } from "./gapSteps";
import type { TestCatalogEntry } from "./transport";

function scheduledStep(reason: string | null) {
  switch (reason) {
    case "source_rate_limited": return gapStep("rate_limit");
    case "source_page_limit":
    case "source_window_limit":
    case "run_budget_reached": return gapStep("pagination_gap");
    case "source_timeout":
    case "source_unavailable": return gapStep("source_unavailable");
    case "source_authentication_failed": return "tests.gapReconnect";
    case "source_scope_changed":
    case "source_scope_unavailable": return "tests.gapScope";
    default: return undefined;
  }
}

/** The catalog's remediation describes a failure. An incomplete read needs its own next step. */
export function PeekGuidance({ entry, result }: {
  entry: TestCatalogEntry;
  result: string | null;
}) {
  const { t } = useTranslation("security-operations");
  const title = t("tests.peekHowToFix");
  if (result === "failed") {
    // Some catalog entries append a separate instruction specifically for insufficient evidence.
    const fix = entry.howToFix.split(/\s+(?:When|If) evidence is insufficient\b/iu, 1)[0]?.trim();
    return fix ? <PeekBand title={title}>{fix}</PeekBand> : null;
  }
  if (result !== "insufficient_evidence" || heldBackByUnsharedAccounts(entry)) return null;

  return (
    <PeekBand title={title}>
      <GapGuidance entry={entry} showScope />
    </PeekBand>
  );
}

/**
 * The steps that settle a test's gaps, as text keys: only steps for a gap the collector named. Where nothing beside
 * them says which target was not read (`standsAlone`), the step for it says so itself.
 */
export function gapActions(entry: TestCatalogEntry, standsAlone = false): ReadonlySet<string> {
  const actions = new Set<string>();
  const [nextRun, nextScheduledRun] = standsAlone
    ? ["tests.gapUnreadRun", "tests.gapUnreadScheduledRun"] : ["tests.gapNextRun", "tests.gapNextScheduledRun"];
  for (const scope of entry.scopes) {
    if (scope.lapsed || scope.result !== "insufficient_evidence") continue;
    const scheduled = scheduledStep(scope.runReason);
    if (scheduled) actions.add(scheduled);
    if (isUnreadTarget(scope)) {
      actions.add(entry.ruleId === CHANGE_APPROVAL_TEST ? nextScheduledRun : nextRun);
      continue;
    }
    for (const reason of scope.coverageReasons) actions.add(gapStep(reason, entry.ruleId));
  }
  return actions;
}

export function GapGuidance({ entry, showScope = false, stepsSaid = false }: {
  entry: TestCatalogEntry;
  showScope?: boolean;
  /** The page's opening sentence already names the steps. */
  stepsSaid?: boolean;
}) {
  const { t } = useTranslation("security-operations");
  // The page counts several targets above the steps, and a panel names the one it speaks of.
  const actions = gapActions(entry, !showScope && entry.scopes.length > 1);
  const provider = providerDisplay[entry.provider].label;
  const permissions = actions.has(gapStep("missing_permission")) ? entry.permissions : [];
  // Nothing was assessed in part where no run has read the target yet, and a lapsed result has no step here.
  const isPartlyRead = entry.scopes.some((item) => (
    item.result === "insufficient_evidence" && !item.lapsed && !isUnreadTarget(item) && !isUnshared(item)
  ));
  const scope = isPartlyRead ? entry.resourceScope.trim() || entry.current.checks.trim() : "";
  return (
    <TightStack>
      {showScope && scope && <WrittenText>{t("tests.gapRead", { provider, scope })}</WrittenText>}
      {!stepsSaid && [...actions].map((key) => <WrittenText key={key}>{t(key, { provider })}</WrittenText>)}
      {permissions.length > 0 && (
        <WrittenText>{t("tests.permissionsTitle")} · {permissions.join(", ")}</WrittenText>
      )}
      {!actions.size && (
        <>
          {entry.current.insufficientWhen.trim() && <WrittenText>{entry.current.insufficientWhen}</WrittenText>}
          <WrittenText>{t("tests.gapReview", { provider })}</WrittenText>
        </>
      )}
    </TightStack>
  );
}
