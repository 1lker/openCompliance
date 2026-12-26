import { useTranslation } from "react-i18next";
import { Text } from "@astryxdesign/core/Text";
import { i18n } from "../i18n";
import { formatInlineCount, translate } from "../i18n/policiesRisksChecks";
import { InlineRow, ItemLines, Notice, TightStack } from "../ui/layout";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { comparisonText, conditionText, sourceLabel, type CustomTestConditions } from "./conditions";
import type { CustomTestEvaluation, CustomTestPreview, CustomTestResource } from "./transport";

/** How many resources passed, failed and could not be decided; or that the filters left none. */
export function EvaluationTally({ evaluation }: { evaluation: CustomTestEvaluation }) {
  const { t } = useTranslation("policies-risks-checks");
  return (
    <Text type="supporting" color="secondary" hasTabularNumbers>
      {evaluation.applies === 0 ? t("customTests.noneApply") : t("customTests.tally", {
        passed: formatInlineCount(evaluation.passed),
        failed: formatInlineCount(evaluation.failed),
        undecided: formatInlineCount(evaluation.undecided),
      })}
    </Text>
  );
}

/** Why the source a test compares with decides nothing; undefined when it does decide, or there is none. */
export function comparisonFault({ compared }: CustomTestEvaluation, conditions: CustomTestConditions | null | undefined): string | undefined {
  if (!compared || !conditions?.comparedWith) return undefined;
  const fault = !compared.collectedAt ? "missing" : !compared.complete ? "incomplete"
    : compared.outdated ? "outdated" : compared.listed === 0 ? "empty" : undefined;
  return fault && translate(`customTests.compare.${fault}`, { source: sourceLabel(conditions.comparedWith.source) });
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
        <ItemLines key={resource.assetId} lead={<bdi>{resource.name}</bdi>}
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
        <EvaluationTally evaluation={evaluation} />
      </InlineRow>
      <EvaluationCaution evaluation={evaluation} conditions={conditions} />
      {evaluation.resources.length > 0 && <EvaluatedResources resources={evaluation.resources} total={evaluation.applies} conditions={conditions} />}
    </>
  );
}
