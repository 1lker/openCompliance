import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { connectorFixHref, SourceAction } from "../connectors/ResultSource";
import { proposalHref } from "../check-exceptions/route";
import { FailingFinding, readsChecks } from "../evidence/FailingFinding";
import { evidenceHref } from "../overview-workflow/workflowState";
import { Actions, TightStack } from "../ui/layout";
import { ActionLink } from "../ui/layout/ActionLink";
import { reachesSection } from "../workspace-session/capabilities";
import type { TestCatalogEntry } from "./transport";

/**
 * Under a test's failed or undecided latest result, what its latest check found and where to act on it: the check
 * itself, and for a failure a new exception proposal. Only a member who may read checks gets these, from the scope that did worst.
 */
export function LatestFinding({ access, entry, inRecord = false }: { access: WorkspaceAccess; entry: TestCatalogEntry; inRecord?: boolean }) {
  const { t } = useTranslation("security-operations");
  const scope = entry.scopes.find((item) => item.result === "failed" && item.checkId)
    ?? entry.scopes.find((item) => item.result === "insufficient_evidence" && item.checkId);
  const failed = scope?.result === "failed";
  if (!readsChecks(access) || !scope?.checkId) return null;
  const mayPropose = failed && access.workspaceId !== "demo" && reachesSection(access, "proposeException");
  return (
    <TightStack>
      {!inRecord && scope.coverage !== "complete" && (
        <SourceAction provider={entry.provider} reasons={scope.coverageReasons} href={connectorFixHref(access, entry.provider)} />
      )}
      {failed && <FailingFinding access={access} checkId={scope.checkId} />}
      <Actions isFlush>
        <ActionLink href={evidenceHref(scope.checkId)} label={t("tests.openCheck")} />
        {mayPropose && <ActionLink href={proposalHref(scope.checkId)} label={t("tests.proposeException")} />}
      </Actions>
    </TightStack>
  );
}
