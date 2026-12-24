import { Trans, useTranslation } from "react-i18next";
import { connectorCount } from "../connectors/connectorText";
import { Text } from "@astryxdesign/core/Text";
import { DateText } from "../ui/DateText";
import { TightStack } from "../ui/layout";
import { CoverageText } from "../ui/status/CoverageText";
import { type CoverageLag, formatBehind, RUN_REASONS } from "./coverageText";

/**
 * Source coverage of scheduled collection: whether complete collection reaches
 * within one interval of now, as the server computed it, with how far behind it is
 * and why the last run stopped short.
 */
export function CollectionCoverageText({ coverage, hasReason = true }: {
  coverage: CoverageLag;
  /** Left out where the runs beside it say why the last one stopped short. */
  hasReason?: boolean;
}) {
  const { t } = useTranslation("evidence-connectors");
  const reason = coverage.lastIncompleteReason
    ? RUN_REASONS.get(coverage.lastIncompleteReason) ?? t("connectors.incompleteRun")
    : undefined;
  const behind = coverage.state === "behind";
  const covered = (
    <Trans ns="evidence-connectors"
      i18nKey={coverage.coveredThrough ? "connectors.coveredThrough" : "connectors.notCollectedSince"}
      components={{ date: <DateText value={coverage.coveredThrough || coverage.behindSince} withTime /> }}
    />
  );
  return (
    <TightStack>
      <Text as="div" data-coverage-state={coverage.state}>
        {behind ? (
          <CoverageText coverage="behind" detail={<>{covered} · {formatBehind(coverage.behindSince, coverage.asOf)}</>} />
        ) : coverage.state === "current" ? (
          <CoverageText coverage="current" detail={covered} />
        ) : (
          <CoverageText coverage="not_started" />
        )}
      </Text>
      {hasReason && reason && coverage.incompleteRuns > 0 && (
        <Text type="supporting" color="secondary">
          {t("connectors.incompleteRuns", {
            count: coverage.incompleteRuns,
            number: connectorCount(coverage.incompleteRuns),
            reason,
          })}
        </Text>
      )}
    </TightStack>
  );
}
