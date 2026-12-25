import { Text } from "@astryxdesign/core/Text";
import type { TFunction } from "i18next";
import { useTranslation } from "react-i18next";
import { asSentence } from "../connectors/connectorText";
import { formatCount, formatDate } from "../ui/format";
import { TightStack } from "../ui/layout";
import { OutcomePanel } from "../ui/layout/OutcomePanel";
import { ProofList, ProofRow } from "../ui/layout/ProofRows";
import { SegmentedBar, type BarSegment } from "../ui/SegmentedBar";
import { CHECK_RESULT_FORMS } from "../ui/status/CheckResultBadge";
import { conditionText } from "./conditions";
import { hidesOldPass } from "./CustomRules";
import { isConnectedTest, type CustomCatalogEntry, type CustomRuleResult, type CustomTestEvaluation } from "./transport";

type Say = TFunction<"policies-risks-checks">;

/** What the latest run of a test on connected data found in its source. */
function testResult(t: Say, result: CustomRuleResult, evaluation: CustomTestEvaluation): string {
  const { applies, failed, undecided, passed } = evaluation;
  const of = (count: number) => ({ count: applies, value: formatCount(count), total: formatCount(applies) });
  if (result.result === "failed" && failed > 0) {
    return [
      t("customTests.say.failed", of(failed)),
      undecided > 0 && t("customTests.say.alsoUndecided", { count: undecided, value: formatCount(undecided) }),
    ].filter(Boolean).join(" ");
  }
  if (applies === 0) return t("customTests.noneApply");
  if (undecided > 0) return t("customTests.say.undecided", of(undecided));
  // The notice over the resources says why data that was judged decides nothing.
  if (result.result !== "passed") return t("customTests.say.notDecided");
  return t("customTests.say.passed", { count: passed, value: formatCount(passed) });
}

/** What the subjects' latest results say, the worst first. */
function countedResult(t: Say, { results }: CustomCatalogEntry): string | undefined {
  const { subjects, failed, insufficientEvidence, passed } = results;
  const of = (count: number) => ({ count: subjects, value: formatCount(count), total: formatCount(subjects) });
  if (subjects === 0) return undefined;
  if (failed > 0) return t("rules.say.failed", of(failed));
  if (insufficientEvidence > 0) return t("rules.say.insufficient", of(insufficientEvidence));
  return passed > 0 ? t("rules.say.passed", of(passed)) : t("rules.say.noneApplied");
}

function opening(t: Say, entry: CustomCatalogEntry, latest: CustomRuleResult | undefined): { lead: string; rest?: string } {
  const { rule, state } = entry;
  const isTest = isConnectedTest(rule);
  // On an older page of the results only the counts are known, and a test has one result for its whole source.
  const found = isTest
    ? latest?.evaluation ? testResult(t, latest, latest.evaluation)
      : entry.results.subjects > 0 ? t("customTests.say.earlierPage") : undefined
    : countedResult(t, entry);
  if (rule.retirement) {
    return { lead: t("rules.say.retired", { date: formatDate(rule.retirement.retiredAt) }), rest: found };
  }
  if (state === "source_disconnected") {
    return {
      lead: asSentence(t("customTests.sourceDisconnected")),
      rest: hidesOldPass(entry) ? t("customTests.say.noLongerCounts") : found,
    };
  }
  if (!found) return { lead: t(isTest ? "customTests.say.waits" : "rules.say.waits") };
  if (state === "not_reported") return { lead: t(isTest ? "customTests.say.late" : "rules.say.late"), rest: found };
  return { lead: found };
}

/** The first thing on a custom rule's page: what its latest results found, and the share of each result. */
export function CustomRuleOutcome({ entry, latest }: {
  entry: CustomCatalogEntry;
  /** The newest result, while the first page of results is open. */
  latest?: CustomRuleResult;
}) {
  const { t } = useTranslation("policies-risks-checks");
  const evaluation = latest?.evaluation;
  const { results } = entry;
  const parts: BarSegment[] = evaluation ? [
    { label: CHECK_RESULT_FORMS.failed.label, count: evaluation.failed, variant: "error" },
    { label: t("customTests.say.undecidedPart"), count: evaluation.undecided, variant: "info" },
    { label: CHECK_RESULT_FORMS.passed.label, count: evaluation.passed, variant: "success" },
  ] : isConnectedTest(entry.rule) ? [] : [
    { label: CHECK_RESULT_FORMS.failed.label, count: results.failed, variant: "error" },
    { label: CHECK_RESULT_FORMS.insufficient_evidence.label, count: results.insufficientEvidence, variant: "info" },
    { label: CHECK_RESULT_FORMS.passed.label, count: results.passed, variant: "success" },
    { label: CHECK_RESULT_FORMS.not_applicable.label, count: results.notApplicable, variant: "neutral" },
  ];
  const segments = parts.filter(({ count }) => count > 0);
  // Resources that met the conditions in data that decides nothing are no share of a result, and an old pass is none either.
  const isDecided = !hidesOldPass(entry) && (!evaluation || (evaluation.complete && !evaluation.outdated) || evaluation.failed > 0);
  return (
    <OutcomePanel isSlim {...opening(t, entry, latest)}>
      {isDecided && segments.length > 0 && (
        <SegmentedBar isLead tone="solid" total={segments.reduce((sum, { count }) => sum + count, 0)} segments={segments} />
      )}
    </OutcomePanel>
  );
}

/** The resources the latest result names, what failed first, each with the conditions it does not meet. */
export function ResourcesToReview({ evaluation }: { evaluation: CustomTestEvaluation }) {
  const { t, i18n } = useTranslation("policies-risks-checks");
  const conditions = new Intl.ListFormat(i18n.language, { type: "conjunction" });
  const more = evaluation.failed + evaluation.undecided - evaluation.resources.length;
  return (
    <TightStack>
      <ProofList label={t("customTests.resources")}>
        {evaluation.resources.map(({ assetId, name, verdict, conditions: open }) => (
          <ProofRow
            key={assetId}
            tone={verdict === "failed" ? "danger" : "gap"}
            title={name}
            detail={t(verdict === "failed" ? "customTests.notMet" : "customTests.notReported",
              { conditions: conditions.format(open.map(conditionText)) })}
            state={verdict === "failed" ? CHECK_RESULT_FORMS.failed.label : t("customTests.say.undecidedPart")}
          />
        ))}
      </ProofList>
      {more > 0 && (
        <Text type="supporting" color="secondary">{t("customTests.more", { count: more, value: formatCount(more) })}</Text>
      )}
    </TightStack>
  );
}
