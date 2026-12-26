import { useTranslation } from "react-i18next";
import { Text } from "@astryxdesign/core/Text";
import { i18n } from "../i18n";
import { formatInlineCount, translate } from "../i18n/policiesRisksChecks";
import { InlineFacts, InlineRow, ItemLines, Notice, TightStack } from "../ui/layout";
import { DateText } from "../ui/DateText";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { comparisonText, conditionText, matchKeyLabel, sourceLabel, type CustomTestConditions } from "./conditions";
import type { CustomTestEvaluation, CustomTestPreview, CustomTestResource } from "./transport";

/** Why a test had nothing to judge: its list or connected source holds nothing, or the filters left none. */
export function nothingJudgedText({ listed }: CustomTestEvaluation, conditions: CustomTestConditions | null | undefined): string {
  if (listed > 0) return translate("customTests.noneApply");
  return translate(conditions?.source === "custom_list" ? "customTests.emptyList" : "customTests.emptySource");
}

/** How many resources passed, failed and could not be decided; or why there were none. */
export function EvaluationTally({ evaluation, conditions }: {
  evaluation: CustomTestEvaluation;
  conditions: CustomTestConditions | null | undefined;
}) {
  const { t } = useTranslation("policies-risks-checks");
  return (
    <Text type="supporting" color="secondary" hasTabularNumbers>
      {evaluation.applies === 0 ? nothingJudgedText(evaluation, conditions) : t("customTests.tally", {
        passed: formatInlineCount(evaluation.passed),
        failed: formatInlineCount(evaluation.failed),
        undecided: formatInlineCount(evaluation.undecided),
      })}
    </Text>
  );
}

/** How many records match nothing, because what they are matched by is missing or stands on several of them. */
export function UnmatchedFacts({ evaluation: { compared }, conditions, readAt }: {
  evaluation: CustomTestEvaluation;
  conditions: CustomTestConditions;
  /** Puts the day the compared source was read first, where nothing else on the screen says it. */
  readAt?: boolean;
}) {
  const { t } = useTranslation("policies-risks-checks");
  if (!compared || !conditions.comparedWith) return null;
  const key = matchKeyLabel(conditions.comparedWith.matchBy);
  const fact = (name: "unmatchable" | "shared", count = 0) =>
    count > 0 && t(`customTests.compare.${name}`, { count, value: formatInlineCount(count), key });
  return (
    <InlineFacts items={[
      readAt && compared.collectedAt && <DateText key="read" value={compared.collectedAt} withTime />,
      fact("unmatchable", compared.unmatchable),
      fact("shared", compared.shared),
    ]} />
  );
}

/** Why the source a test compares with decides nothing; undefined when it does decide, or there is none. */
export function comparisonFault({ compared }: CustomTestEvaluation, conditions: CustomTestConditions | null | undefined): string | undefined {
  if (!compared || !conditions?.comparedWith) return undefined;
  const fault = !compared.collectedAt ? "missing" : compared.sameSystem ? "sameSystem" : !compared.complete ? "incomplete"
    : compared.outdated ? "outdated" : compared.listed === 0 ? "empty" : undefined;
  return fault && translate(`customTests.compare.${fault}`, { source: sourceLabel(conditions.comparedWith) });
}

/** What a resource does not meet or leaves open, in one list. */
export function openText(resource: CustomTestResource, conditions: CustomTestConditions | null | undefined): string {
  const comparison = resource.comparison ? conditions?.comparedWith : undefined;
  return new Intl.ListFormat(i18n.language, { type: "conjunction" })
    .format([...resource.conditions.map(conditionText), ...(comparison ? [comparisonText(comparison)] : [])]);
}

/** Why a result counts for nothing although its resources were judged: the data was incomplete or too old. */
export function EvaluationCaution({ evaluation, conditions }: {
  evaluation: CustomTestEvaluation;
  /** Names the source the test compares with, where nothing else on the screen says what is wrong with it. */
  conditions?: CustomTestConditions;
}) {
  const { t } = useTranslation("policies-risks-checks");
  if (evaluation.complete && !evaluation.outdated) {
    const fault = comparisonFault(evaluation, conditions);
    return fault ? <Notice status="warning" title={fault} /> : null;
  }
  return <Notice status="warning" title={evaluation.complete ? t("customTests.outdated") : t("customTests.incomplete")} />;
}

/** The resources a result names, each with the conditions it does not meet or whose fact the source did not report. */
function EvaluatedResources({ resources, total, conditions }: {
  resources: readonly CustomTestResource[];
  total: number;
  conditions: CustomTestConditions;
}) {
  const { t } = useTranslation("policies-risks-checks");
  return (
    <TightStack>
      {resources.map((resource) => (
        <ItemLines key={resource.assetId} lead={<Text as="div" wordBreak="break-word"><bdi>{resource.name}</bdi></Text>}
          supporting={resource.verdict === "passed" ? t("customTests.passes")
            : t(resource.verdict === "failed" ? "customTests.notMet" : "customTests.notReported",
              { conditions: openText(resource, conditions) })} />
      ))}
      {total > resources.length && (
        <Text type="supporting" color="secondary">
          {t("customTests.more", { count: total - resources.length, value: formatInlineCount(total - resources.length) })}
        </Text>
      )}
    </TightStack>
  );
}

/** A previewed result: the outcome, the counts, and the first resources with the failed ones leading. */
export function EvaluationSummary({ result, evaluation, conditions }: CustomTestPreview & { conditions: CustomTestConditions }) {
  return (
    <>
      <InlineRow>
        <CheckResultBadge result={result} />
        <EvaluationTally evaluation={evaluation} conditions={conditions} />
      </InlineRow>
      {(evaluation.compared?.unmatchable || evaluation.compared?.shared) ? (
        <UnmatchedFacts evaluation={evaluation} conditions={conditions} />
      ) : null}
      <EvaluationCaution evaluation={evaluation} conditions={conditions} />
      {evaluation.resources.length > 0 && <EvaluatedResources resources={evaluation.resources} total={evaluation.applies} conditions={conditions} />}
    </>
  );
}
