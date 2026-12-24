import { Button } from "@astryxdesign/core/Button";
import { Text } from "@astryxdesign/core/Text";
import type { ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { i18n } from "../i18n";
import type { Check, WorkspaceAccess } from "../api";
import { asSentence } from "../connectors/connectorText";
import { providerDisplay } from "../connectors/providerDisplay";
import { viewForPath } from "../routes/paths";
import { failureFix } from "../test-catalog/PeekGuidance";
import { reasonText, rosterAction } from "../test-catalog/display";
import { needsNoRepair } from "../test-catalog/gapSteps";
import { formatCount, formatDate } from "../ui/format";
import { ContentStack, TightStack } from "../ui/layout";
import { OutcomeDetails, OutcomePanel } from "../ui/layout/OutcomePanel";
import { ResultActions } from "../ui/overlay/ResultCard";
import { WrittenText } from "../ui/WrittenText";
import { lacksViewCapability } from "../workspace-session/capabilities";
import { OutOfScopeResult } from "./CheckSourceFacts";
import { isImportedCheck, openingFinding, summaryBesideRule } from "./checkFinding";
import { findingSentence, leadFinding } from "./FailingFinding";

const RESULT_ON = {
  failed: "failedOn", insufficient_evidence: "undecidedOn", passed: "passedOn", not_applicable: "notApplicableOn",
} as const satisfies Record<Check["status"], string>;

/**
 * The first thing on a check's page: what it found or why it could not decide, in one sentence, then what it looked at
 * and where a gap is fixed. A finding too long for the sentence stands whole under it.
 */
export function CheckOutcome({ check, access, opensWithSummary = false, mark }: {
  check: Check;
  access?: WorkspaceAccess;
  /** An undecided check opens with its own summary, where that says what could not be read, not with the general reason. */
  opensWithSummary?: boolean;
  /** The way to say that the check's test does not apply. */
  mark?: ReactNode;
}) {
  const { t } = useTranslation("evidence-connectors");
  const howToFix = failureFix(check.howToFix);
  const date = formatDate(check.checkedAt);
  const reasons = check.status === "insufficient_evidence" ? check.source?.coverageReasons ?? [] : [];
  const gap = reasons.length > 0
    ? reasonText(reasons, check.source?.unsetSettings, check.source?.overlappingSettings, check.id)
    // A script gives its reason in its own words.
    : check.status === "insufficient_evidence" ? check.selfReported?.coverageReason?.trim() || undefined : undefined;
  const found = leadFinding(check);
  const counted = findingSentence(check);
  const more = counted && counted.remaining > 0
    ? asSentence(t("evidence.finding.more", { amount: formatCount(counted.remaining) })) : undefined;
  const wholeFinding = found ? undefined : counted && [asSentence(counted.sentence), more].filter(Boolean).join(" ");

  const finding = check.status === "failed" ? openingFinding(check) : undefined;
  const observed = !check.finding && (finding?.from === "observation" || (finding?.from === "count" && !found)) ? finding.text : undefined;
  // The parts that did not pass, unless the sentence names each of them.
  const unnamed = !observed && finding?.observations.some((label) => !found?.includes(label)) ? finding.observations : [];
  const { text: summary, hadRule } = summaryBesideRule(check);
  const undecided = opensWithSummary && !found && check.status === "insufficient_evidence" ? openingFinding(check) : undefined;
  const said = undecided?.from === "summary" ? summary : undefined;
  // "The source was unavailable" would contradict a summary of what was read in part.
  const isGapSaid = check.source?.coverage === "partial" && reasons.every((item) => item === "source_unavailable");
  const reason = found ?? (said || gap);
  const gapBelow = found || (said && !isGapSaid) ? gap : undefined;
  const hidesSummary = !summary || summary === reason || summary === check.title;
  // Unless the check passed, a summary that is not the finding says what should be true, so a label tells the two apart.
  const isFinding = !check.finding && finding?.from === "summary" && summary === finding.text;
  const besideRule = hadRule && !isImportedCheck(check);
  const isLabelled = check.status !== "passed" && !besideRule && !isFinding;
  const showsSummary = !hidesSummary && !isLabelled;
  const hasFindings = Boolean(check.outOfScope || wholeFinding || observed || gapBelow || unnamed.length > 0 || showsSummary);

  const setup = check.source ? providerDisplay[check.source.provider].setup : null;
  const view = setup?.href ? viewForPath(setup.href) : undefined;
  const roster = reasons.includes("no_people_roster") ? rosterAction(access) : undefined;
  const fix = setup?.href && view && !needsNoRepair(reasons, check.id) && access?.role === "operator" && !lacksViewCapability(access, view)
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
      {(hasFindings || !hidesSummary || howToFix || roster || fix || mark) && (
        <OutcomeDetails>
          <ContentStack>
            {hasFindings && (
              <TightStack>
                {check.outOfScope && <Text as="p"><OutOfScopeResult check={check} since={check.outOfScope.since} /></Text>}
                {wholeFinding && <Text as="p">{wholeFinding}</Text>}
                {observed && <WrittenText as="p">{observed}</WrittenText>}
                {gapBelow && <Text as="p">{asSentence(gapBelow)}</Text>}
                {unnamed.length > 0 && <Text as="p">{t("evidence.observationsDidNotPass", {
                  count: unnamed.length,
                  observations: new Intl.ListFormat(i18n.language, { type: "conjunction" }).format(unnamed),
                })}</Text>}
                {showsSummary && (
                  <WrittenText as="p" color={isFinding ? undefined : "secondary"}>{summary}</WrittenText>
                )}
              </TightStack>
            )}
            {!hidesSummary && isLabelled && (
              <TightStack>
                <Text type="supporting" color="secondary">{t("evidence.peekDescription")}</Text>
                <WrittenText as="p" color="secondary">{summary}</WrittenText>
              </TightStack>
            )}
            {howToFix && (
              <TightStack>
                <Text type="supporting" color="secondary">{t("security-operations:tests.peekHowToFix")}</Text>
                <WrittenText as="p">{howToFix}</WrittenText>
              </TightStack>
            )}
            {(roster || fix || mark) && (
              <ResultActions>
                {roster && <Button variant="primary" {...roster} />}
                {fix && <Button variant={roster ? "secondary" : "primary"} {...fix} />}
                {mark}
              </ResultActions>
            )}
          </ContentStack>
        </OutcomeDetails>
      )}
    </OutcomePanel>
  );
}
