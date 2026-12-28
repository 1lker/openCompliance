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
import { changedColumnText, type CustomTestConditions } from "./conditions";
import { comparisonFault, nothingJudgedText, openText } from "./EvaluationSummary";
import { isConnectedTest, type CustomCatalogEntry, type CustomRuleResult, type CustomTestEvaluation } from "./transport";

type Say = TFunction<"policies-risks-checks">;

const isInsufficient = (result: CustomRuleResult | undefined) => result?.result === "insufficient_evidence";

/**
 * Whether a pass still stands: not while the source is disconnected or waits for its next read, the results are late,
 * or the latest one decided nothing. Failures and missing evidence are said and drawn all the same.
 */
function passStands({ state }: CustomCatalogEntry, latest: CustomRuleResult | undefined): boolean {
  return (state === "reported" || state === "retired") && !isInsufficient(latest);
}

/** What the latest run of a test on connected data found in its source: what failed first, then what it could not read. */
function verdictText(t: Say, result: CustomRuleResult, evaluation: CustomTestEvaluation, isPassShown: boolean): string {
  const { applies, failed, undecided, passed, complete, outdated } = evaluation;
  const of = (count: number) => ({ count: applies, value: formatCount(count), total: formatCount(applies) });
  const found = [
    failed > 0 && t("customTests.say.failed", of(failed)),
    undecided > 0 && (failed > 0
      ? t("customTests.say.alsoUndecided", { count: undecided, value: formatCount(undecided) })
      : t("customTests.say.undecided", of(undecided))),
    !complete ? t("customTests.say.unread") : outdated ? t("customTests.say.outdated") : comparisonFault(evaluation, result.conditions),
  ].filter(Boolean);
  if (found.length > 0) return found.join(" ");
  if (applies === 0) return nothingJudgedText(evaluation, result.conditions);
  if (result.result !== "passed") return t("customTests.say.notDecided");
  return isPassShown ? t("customTests.say.passed", { count: passed, value: formatCount(passed) }) : t("customTests.say.noLongerCounts");
}

/** What the subjects' latest results say, the worst first. */
function countedResult(t: Say, { results }: CustomCatalogEntry, isPassShown: boolean): string | undefined {
  const { subjects, failed, insufficientEvidence, passed } = results;
  const of = (count: number) => ({ count: subjects, value: formatCount(count), total: formatCount(subjects) });
  if (subjects === 0) return undefined;
  if (failed > 0) return t("rules.say.failed", of(failed));
  if (insufficientEvidence > 0) return t("rules.say.insufficient", of(insufficientEvidence));
  if (!isPassShown) return t("rules.say.noLongerCount");
  return passed > 0 ? t("rules.say.passed", of(passed)) : t("rules.say.noneApplied");
}

function opening(t: Say, entry: CustomCatalogEntry, latest: CustomRuleResult | undefined, isReviewer: boolean): { lead: string; rest?: string } {
  const { rule, state } = entry;
  const isTest = isConnectedTest(rule);
  // A reviewer reads the results shared with them, so an old one may stand behind newer runs: its day is said instead.
  const isOlder = isReviewer && entry.latestReportedAt !== null;
  const isShared = isOlder && state === "not_reported";
  const isPassShown = isShared || passStands(entry, latest);
  // On an older page of the results only the counts are known, and a test has one result for its whole source.
  const found = isTest
    ? latest?.evaluation ? [verdictText(t, latest, latest.evaluation, isPassShown), ...(latest.evaluation.changedColumns ?? []).map(changedColumnText)].join(" ")
      : entry.results.subjects > 0 ? t("customTests.say.earlierPage") : undefined
    : countedResult(t, entry, isPassShown);
  if (rule.retirement) {
    return { lead: t("rules.say.retired", { date: formatDate(rule.retirement.retiredAt) }), rest: found };
  }
  if (state === "source_disconnected") return { lead: asSentence(t("customTests.sourceDisconnected")), rest: found };
  if (state === "source_waiting" && !isOlder) {
    return { lead: `${asSentence(t("customTests.sourceWaits"))} ${t("customTests.sourceWaitsHint")}`, rest: found };
  }
  if (!found) return { lead: t(isTest ? "customTests.say.waits" : "rules.say.waits") };
  if (isShared || state === "source_waiting") return { lead: t("rules.say.shared", { date: formatDate(entry.latestReportedAt!) }), rest: found };
  if (state === "not_reported") return { lead: t(isTest ? "customTests.say.late" : "rules.say.late"), rest: found };
  return { lead: found };
}

/** The first thing on a custom rule's page: what its latest results found, and the share of each result. */
export function CustomRuleOutcome({ entry, latest, isReviewer }: {
  entry: CustomCatalogEntry;
  /** The newest result, while the first page of results is open. */
  latest?: CustomRuleResult;
  /** Reads only the results shared with them. */
  isReviewer: boolean;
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
  // Without the share that passed, the rest of the bar stays an empty track.
  const isPassDrawn = passStands(entry, latest);
  const segments = parts.filter(({ count, variant }) => count > 0 && (isPassDrawn || variant === "error" || variant === "info"));
  return (
    <OutcomePanel isSlim {...opening(t, entry, latest, isReviewer)}>
      {segments.length > 0 && (
        <SegmentedBar isLead tone="solid" total={parts.reduce((sum, { count }) => sum + count, 0)} segments={segments} />
      )}
    </OutcomePanel>
  );
}

/** The resources the latest result names, what failed first, each with the conditions it does not meet. */
export function ResourcesToReview({ evaluation, conditions }: { evaluation: CustomTestEvaluation; conditions: CustomTestConditions | null }) {
  const { t } = useTranslation("policies-risks-checks");
  const more = evaluation.failed + evaluation.undecided - evaluation.resources.length;
  return (
    <TightStack>
      <ProofList label={t("customTests.resources")}>
        {evaluation.resources.map((resource) => (
          <ProofRow
            key={resource.assetId}
            tone={resource.verdict === "failed" ? "danger" : "gap"}
            title={resource.name}
            detail={t(resource.verdict === "failed" ? "customTests.notMet" : "customTests.notReported",
              { conditions: openText(resource, conditions) })}
            state={resource.verdict === "failed" ? CHECK_RESULT_FORMS.failed.label : t("customTests.say.undecidedPart")}
          />
        ))}
      </ProofList>
      {more > 0 && (
        <Text type="supporting" color="secondary">{t("customTests.more", { count: more, value: formatCount(more) })}</Text>
      )}
    </TightStack>
  );
}
