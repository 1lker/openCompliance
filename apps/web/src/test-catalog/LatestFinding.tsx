import { Button } from "@astryxdesign/core/Button";
import { Icon } from "@astryxdesign/core/Icon";
import type { ReactNode } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { proposalHref } from "../check-exceptions/route";
import { FailingFinding, readsChecks } from "../evidence/FailingFinding";
import { evidenceHref } from "../overview-workflow/workflowState";
import { ContentStack, TightStack } from "../ui/layout";
import { ResultActions } from "../ui/overlay/ResultCard";
import { reachesSection } from "../workspace-session/capabilities";
import { EntryState } from "./display";
import type { TestCatalogEntry } from "./transport";

type Destination = { href: string; label: string };

function FindingLink({ href, label, primary = false }: Destination & { primary?: boolean }) {
  return (
    <Button
      variant={primary ? "primary" : "secondary"}
      href={href}
      label={label}
      endContent={<Icon icon="oc:goTo" />}
    />
  );
}

/**
 * Keep the result and its explanation together, then group the available actions.
 * Only a member who can read checks sees the finding and its links.
 */
export function LatestFinding({
  access, entry, reviewer, singleResultInHeading, guidance, settingsHref, fix, primary = false,
}: {
  access: WorkspaceAccess;
  entry: TestCatalogEntry;
  reviewer: boolean;
  singleResultInHeading?: boolean;
  guidance?: ReactNode;
  settingsHref?: string;
  fix?: Destination;
  primary?: boolean;
}) {
  const { t } = useTranslation("security-operations");
  const scope = entry.scopes.find((item) => item.result === "failed" && item.checkId)
    ?? entry.scopes.find((item) => item.result === "insufficient_evidence" && item.checkId);
  const checkId = readsChecks(access) ? scope?.checkId : undefined;
  const mayPropose = scope?.result === "failed" && access.workspaceId !== "demo" && reachesSection(access, "proposeException");
  const settingsLink = settingsHref && entry.scopes.some((scope) =>
    scope.coverageReasons.includes("setting_not_set") || scope.coverageReasons.includes("overlapping_settings"))
    ? settingsHref
    : undefined;
  // A gap the connection causes (a refused permission, an unreachable source) is fixed on the connector's screen.
  // A missing people roster is fixed by connecting an HR system, not here.
  const fixLink = fix && entry.scopes.some((scope) =>
    scope.result !== "passed" && scope.coverageReasons.some((reason) =>
      reason !== "setting_not_set" && reason !== "overlapping_settings" && reason !== "no_people_roster"))
    ? fix
    : undefined;
  // Setup actions have their own permissions and do not require access to the check.
  const recovery = entry.state === "never_run" ? undefined
    : settingsLink ? { href: settingsLink, label: t("tests.openSettings") } : fixLink;

  return (
    <ContentStack>
      <TightStack>
        <EntryState entry={entry} reviewer={reviewer} singleResultInHeading={singleResultInHeading} />
        {guidance}
        {checkId && <FailingFinding access={access} checkId={checkId} />}
      </TightStack>
      <ResultActions>
        {checkId && <FindingLink primary={primary} href={evidenceHref(checkId)} label={t("tests.openCheck")} />}
        {recovery && <FindingLink {...recovery} primary={primary && !checkId} />}
        {checkId && mayPropose && <FindingLink href={proposalHref(checkId)} label={t("tests.proposeException")} />}
      </ResultActions>
    </ContentStack>
  );
}
