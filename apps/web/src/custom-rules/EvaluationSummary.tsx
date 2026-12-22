import { useTranslation } from "react-i18next";
import { Text } from "@astryxdesign/core/Text";
import { formatInlineCount } from "../i18n/policiesRisksChecks";
import { InlineRow, ItemLines, Notice, TightStack } from "../ui/layout";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { conditionText } from "./conditions";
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

/** Why a result counts for nothing although its resources were judged: the data was incomplete or too old. */
export function EvaluationCaution({ evaluation }: { evaluation: CustomTestEvaluation }) {
  const { t } = useTranslation("policies-risks-checks");
  if (evaluation.complete && !evaluation.outdated) return null;
  return <Notice status="warning" title={evaluation.complete ? t("customTests.outdated") : t("customTests.incomplete")} />;
}

/** The resources a result names, each with the conditions it does not meet or whose fact the source did not report. */
export function EvaluatedResources({ resources, total }: { resources: readonly CustomTestResource[]; total: number }) {
  const { t, i18n } = useTranslation("policies-risks-checks");
  const conditions = new Intl.ListFormat(i18n.language, { type: "conjunction" });
  return (
    <TightStack>
      {resources.map((resource) => (
        <ItemLines key={resource.assetId} lead={<bdi>{resource.name}</bdi>}
          supporting={resource.verdict === "passed" ? t("customTests.passes")
            : t(resource.verdict === "failed" ? "customTests.notMet" : "customTests.notReported",
              { conditions: conditions.format(resource.conditions.map(conditionText)) })} />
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
export function EvaluationSummary({ result, evaluation }: CustomTestPreview) {
  return (
    <>
      <InlineRow>
        <CheckResultBadge result={result} />
        <EvaluationTally evaluation={evaluation} />
      </InlineRow>
      <EvaluationCaution evaluation={evaluation} />
      {evaluation.resources.length > 0 && <EvaluatedResources resources={evaluation.resources} total={evaluation.applies} />}
    </>
  );
}
