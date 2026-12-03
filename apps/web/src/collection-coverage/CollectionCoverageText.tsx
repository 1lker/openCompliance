import { HStack } from "@astryxdesign/core/HStack";
import { Icon } from "@astryxdesign/core/Icon";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { DateText } from "../ui/DateText";
import "../ui/icons";
import "../ui/ui.css";
import { type CoverageLag, formatBehind, RUN_REASONS } from "./coverageText";

/**
 * Source coverage of scheduled collection: whether complete collection reaches
 * within one interval of now, as the server computed it, with how far behind it is
 * and why the last run stopped short.
 */
export function CollectionCoverageText({ coverage }: { coverage: CoverageLag }) {
  const reason = coverage.lastIncompleteReason
    ? RUN_REASONS.get(coverage.lastIncompleteReason) ?? "The last run did not complete."
    : undefined;
  const behind = coverage.state === "behind";
  const covered = coverage.coveredThrough ? (
    <>
      covered through <DateText value={coverage.coveredThrough} withTime />
    </>
  ) : (
    <>
      nothing collected since <DateText value={coverage.behindSince} withTime />
    </>
  );
  return (
    <VStack gap={1}>
      <HStack gap={1.5} vAlign="center" className="oc-status-text" data-coverage-state={coverage.state}>
        <Icon
          icon={
            behind ? "oc:coverageBehind" : coverage.state === "current" ? "oc:coverageCurrent" : "oc:coverageNotStarted"
          }
          size="sm"
          color={behind ? "warning" : "secondary"}
        />
        <Text type="body">
          {behind ? (
            <>
              Behind · {covered} · {formatBehind(coverage.behindSince, coverage.asOf)}
            </>
          ) : coverage.state === "current" ? (
            <>Current · {covered}</>
          ) : (
            <>Not collected yet</>
          )}
        </Text>
      </HStack>
      {reason && coverage.incompleteRuns > 0 && (
        <Text type="supporting" color="secondary">
          {coverage.incompleteRuns === 1
            ? "Last run incomplete: "
            : `Last ${coverage.incompleteRuns} runs incomplete: `}
          {reason}
        </Text>
      )}
    </VStack>
  );
}
