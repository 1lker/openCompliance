import { Button } from "@astryxdesign/core/Button";
import { Icon } from "@astryxdesign/core/Icon";
import type { ReactNode } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { proposalHref } from "../check-exceptions/route";
import { FailingFinding, readsChecks } from "../evidence/FailingFinding";
import { evidenceHref } from "../overview-workflow/workflowState";
import { OpenTicketAction, TestTicketLine } from "../test-tickets/TestTicket";
import { ContentStack, TightStack } from "../ui/layout";
import { ResultActions } from "../ui/overlay/ResultCard";
import { reachesSection } from "../workspace-session/capabilities";
import { EntryState, rosterAction } from "./display";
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

/** The target whose check explains the test's result: a failure no exception covers first, and one that still counts before one that lapsed. */
export function decidingScope(entry: TestCatalogEntry) {
  const worst = (scopes: TestCatalogEntry["scopes"]) => scopes.find((item) => item.result === "failed" && item.checkId && !item.exceptionUntil)
    ?? scopes.find((item) => item.result === "failed" && item.checkId)
    ?? scopes.find((item) => item.result === "insufficient_evidence" && item.checkId);
  return worst(entry.scopes.filter((item) => !item.lapsed)) ?? worst(entry.scopes);
}

/** The target whose failure still counts and can be read, for a sentence that names what it found. */
export function failedScope(entry: TestCatalogEntry) {
  const scope = decidingScope(entry);
  return scope?.result === "failed" && !scope.lapsed ? scope : undefined;
}

/**
 * Keep the result and its explanation together, then group the available actions.
 * Only a member who can read checks sees the finding and its links.
 */
export function LatestFinding({
  access, entry, reviewer, singleResultInHeading, state, isLeadSaid, hidesFinding, guidance, settingsHref, fix, mark, primary = false,
}: {
  access: WorkspaceAccess;
  entry: TestCatalogEntry;
  reviewer: boolean;
  singleResultInHeading?: boolean;
  /** Takes the place of the results by target. */
  state?: ReactNode;
  /** The page's opening sentence already says what the check found. */
  isLeadSaid?: boolean;
  /** The list of targets holds the finding. */
  hidesFinding?: boolean;
  guidance?: ReactNode;
  settingsHref?: string;
  fix?: Destination;
  mark?: ReactNode;
  primary?: boolean;
}) {
  const { t } = useTranslation("security-operations");
  // A result that no longer counts can still be read, but nothing can be proposed or sent about it.
  const counted = entry.scopes.filter((item) => !item.lapsed);
  const scope = decidingScope(entry);
  const checkId = readsChecks(access) ? scope?.checkId : undefined;
  // The check page opens no proposal while an exception covers the failure.
  const mayPropose = scope?.result === "failed" && !scope.lapsed && !scope.exceptionUntil && access.workspaceId !== "demo" && reachesSection(access, "proposeException");
  const roster = entry.state !== "never_run" && counted.some((item) =>
    item.result !== "passed" && item.coverageReasons.includes("no_people_roster"))
    ? rosterAction(access) : undefined;
  const settingsLink = settingsHref && counted.some((scope) =>
    scope.coverageReasons.includes("setting_not_set") || scope.coverageReasons.includes("overlapping_settings"))
    ? settingsHref
    : undefined;
  // A gap the connection causes (a refused permission, an unreachable source) is fixed on the connector's screen.
  // A missing people roster is fixed by connecting an HR system, not here.
  const fixLink = fix && counted.some((scope) =>
    scope.result !== "passed" && scope.coverageReasons.some((reason) =>
      reason !== "setting_not_set" && reason !== "overlapping_settings" && reason !== "no_people_roster"))
    ? fix
    : undefined;
  // Setup actions have their own permissions and do not require access to the check.
  const recovery = entry.state === "never_run" ? undefined
    : settingsLink ? { href: settingsLink, label: t("tests.openSettings") } : fixLink;

  const failing = counted.some((item) => item.result === "failed");
  const rosterFirst = roster && (!checkId || scope?.result !== "failed");
  return (
    <ContentStack>
      <TightStack>
        {state ?? <EntryState entry={entry} reviewer={reviewer} singleResultInHeading={singleResultInHeading} />}
        {guidance}
        {checkId && !hidesFinding && <FailingFinding access={access} checkId={checkId} isLeadSaid={isLeadSaid} />}
      </TightStack>
      <TestTicketLine access={access} ruleId={entry.ruleId} failing={failing} />
      <ResultActions>
        {rosterFirst && roster && <FindingLink {...roster} primary={primary} />}
        {checkId && <FindingLink primary={primary && !rosterFirst} href={evidenceHref(checkId)} label={t("tests.openCheck")} />}
        {!rosterFirst && roster && <FindingLink {...roster} />}
        {recovery && <FindingLink {...recovery} primary={primary && !checkId && !roster} />}
        {mark}
        {checkId && mayPropose && <FindingLink href={proposalHref(checkId)} label={t("tests.proposeException")} />}
        <OpenTicketAction access={access} ruleId={entry.ruleId} failing={failing} />
      </ResultActions>
    </ContentStack>
  );
}
