import { Button } from "@astryxdesign/core/Button";
import { Text } from "@astryxdesign/core/Text";
import { useTranslation } from "react-i18next";
import { i18n } from "../i18n";
import type { Check, WorkspaceAccess } from "../api";
import { asSentence } from "../connectors/connectorText";
import { providerDisplay } from "../connectors/providerDisplay";
import { viewForPath } from "../routes/paths";
import { reasonText, rosterAction } from "../test-catalog/display";
import { formatCount, formatDate } from "../ui/format";
import { ContentStack, TightStack } from "../ui/layout";
import { OutcomeDetails, OutcomePanel } from "../ui/layout/OutcomePanel";
import { ResultActions } from "../ui/overlay/ResultCard";
import { WrittenText } from "../ui/WrittenText";
import { lacksViewCapability } from "../workspace-session/capabilities";
import { OutOfScopeResult } from "./CheckSourceFacts";
import { failingFinding, restatesTest } from "./checkFinding";
import { findingSentence, leadFinding } from "./FailingFinding";

const RESULT_ON = {
  failed: "failedOn", insufficient_evidence: "undecidedOn", passed: "passedOn", not_applicable: "notApplicableOn",
} as const satisfies Record<Check["status"], string>;

/**
 * The first thing on a check's page: what it found or why it could not decide, in one sentence, then what it looked at
 * and where a gap is fixed. A finding too long for the sentence stands whole under it.
 */
export function CheckOutcome({ check, access }: { check: Check; access?: WorkspaceAccess }) {
  const { t } = useTranslation("evidence-connectors");
  const date = formatDate(check.checkedAt);
  const reasons = check.status === "insufficient_evidence" ? check.source?.coverageReasons ?? [] : [];
  const gap = reasons.length > 0
    ? reasonText(reasons, check.source?.unsetSettings, check.source?.overlappingSettings) : undefined;
  const found = leadFinding(check);
  const reason = found ?? gap;
  const counted = findingSentence(check);
  const more = counted && counted.remaining > 0
    ? asSentence(t("evidence.finding.more", { amount: formatCount(counted.remaining) })) : undefined;
  const wholeFinding = found ? undefined : counted && [asSentence(counted.sentence), more].filter(Boolean).join(" ");

  const finding = check.status === "failed" ? failingFinding(check) : undefined;
  // The parts that did not pass, unless the sentence names each of them.
  const unnamed = finding?.observations.some((label) => !found?.includes(label)) ? finding.observations : [];
  // The rule stands whole in its own section, and a failed check's summary that only restates its test would read as a pass.
  const description = check.description?.replace(check.rule ?? "", "").trim();
  const hidesDescription = !description || reason === description || (check.status === "failed" && restatesTest(check) && !check.finding);

  const setup = check.source ? providerDisplay[check.source.provider].setup : null;
  const view = setup?.href ? viewForPath(setup.href) : undefined;
  const roster = reasons.includes("no_people_roster") ? rosterAction(access) : undefined;
  const fix = setup?.href && view && access?.role === "operator" && !lacksViewCapability(access, view)
    && reasons.some((item) => item !== "setting_not_set" && item !== "overlapping_settings" && item !== "no_people_roster")
    ? { href: setup.href, label: setup.label } : undefined;

  return (
    <OutcomePanel
      isSlim
      lead={reason ? asSentence(reason) : t(`evidence.say.${RESULT_ON[check.status]}`, { date })}
      rest={reason && [
        ...(found && more ? [more] : []),
        t(`evidence.say.${check.status === "failed" ? "failedDate" : "undecidedDate"}`, { date }),
      ].join(" ")}
    >
      {(wholeFinding || (found && gap) || unnamed.length > 0 || !hidesDescription || check.outOfScope || roster || fix) && (
        <OutcomeDetails>
          <ContentStack>
            <TightStack>
              {check.outOfScope && <Text as="p"><OutOfScopeResult since={check.outOfScope.since} /></Text>}
              {wholeFinding && <Text as="p">{wholeFinding}</Text>}
              {found && gap && <Text as="p">{asSentence(gap)}</Text>}
              {unnamed.length > 0 && <Text as="p">{t("evidence.observationsDidNotPass", {
                count: unnamed.length,
                observations: new Intl.ListFormat(i18n.language, { type: "conjunction" }).format(unnamed),
              })}</Text>}
              {!hidesDescription && <WrittenText as="p" color={check.status === "failed" && !found && !wholeFinding ? undefined : "secondary"}>{description!}</WrittenText>}
            </TightStack>
            {(roster || fix) && (
              <ResultActions>
                {roster && <Button variant="primary" {...roster} />}
                {fix && <Button variant={roster ? "secondary" : "primary"} {...fix} />}
              </ResultActions>
            )}
          </ContentStack>
        </OutcomeDetails>
      )}
    </OutcomePanel>
  );
}
