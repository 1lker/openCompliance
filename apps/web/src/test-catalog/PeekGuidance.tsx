import { useTranslation } from "react-i18next";
import { providerDisplay } from "../connectors/providerDisplay";
import { TightStack } from "../ui/layout";
import { PeekBand } from "../ui/overlay/ResultCard";
import { WrittenText } from "../ui/WrittenText";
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

/** How a failure of the test is fixed. Some entries append a separate instruction for insufficient evidence, left out here. */
export function failureFix(howToFix: string | null | undefined): string | undefined {
  return howToFix?.split(/\s+(?:When|If) evidence is insufficient\b/iu, 1)[0]?.trim() || undefined;
}

/** The catalog's remediation describes a failure. An incomplete read needs its own next step. */
export function PeekGuidance({ entry, result, mayRun }: {
  entry: TestCatalogEntry;
  result: string | null;
  /** The result card above offers "Run again". */
  mayRun: boolean;
}) {
  const { t } = useTranslation("security-operations");
  const title = t("tests.peekHowToFix");
  if (result === "failed") {
    const fix = failureFix(entry.howToFix);
    return fix ? <PeekBand title={title}>{fix}</PeekBand> : null;
  }
  if (result !== "insufficient_evidence" || heldBackByUnsharedAccounts(entry)) return null;

  return (
    <PeekBand title={title}>
      <GapGuidance entry={entry} showScope mayRun={mayRun} />
    </PeekBand>
  );
}

/**
 * The steps that settle a test's gaps, as text keys: only steps for a gap the collector named. Where nothing beside
 * them says which target was not read (`standsAlone`), the step for it says so itself; below a button that runs the
 * test (`mayRun`), it names the button.
 */
export function gapActions(entry: TestCatalogEntry, standsAlone = false, mayRun = false): ReadonlySet<string> {
  const actions = new Set<string>();
  const unread = standsAlone ? "tests.gapUnreadRun" : "tests.gapNextRun";
  const nextRun = mayRun ? "tests.gapPeekRun" : unread;
  for (const scope of entry.scopes) {
    if (scope.lapsed || scope.result !== "insufficient_evidence") continue;
    const scheduled = scheduledStep(scope.runReason);
    if (scheduled) actions.add(scheduled);
    if (isUnreadTarget(scope)) {
      actions.add(nextRun);
      continue;
    }
    for (const reason of scope.coverageReasons) actions.add(gapStep(reason, entry.ruleId));
  }
  return actions;
}

export function GapGuidance({ entry, showScope = false, stepsSaid = false, mayRun = false }: {
  entry: TestCatalogEntry;
  showScope?: boolean;
  /** The page's opening sentence already names the steps. */
  stepsSaid?: boolean;
  mayRun?: boolean;
}) {
  const { t } = useTranslation("security-operations");
  const { t: connector } = useTranslation("evidence-connectors");
  // The page counts several targets above the steps, and a panel names the one it speaks of.
  const actions = gapActions(entry, !showScope && entry.scopes.length > 1, mayRun);
  const action = connector("providers.common.runAgain");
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
      {!stepsSaid && [...actions].map((key) => <WrittenText key={key}>{t(key, { provider, action })}</WrittenText>)}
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
