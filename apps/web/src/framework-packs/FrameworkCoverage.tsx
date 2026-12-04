import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { CoverageText } from "../ui/status/CoverageText";
import type { PackSummary } from "./transport";

/**
 * How many of an active framework's requirements have a control, each count with its total. A framework
 * that is not active has no coverage to show. Each line is one fact in the stack, so another can follow it.
 */
export function FrameworkCoverage({ pack }: { pack: Pick<PackSummary, "active" | "requirementCount" | "mappedRequirementCount"> }) {
  if (!pack.active) return <Text type="supporting" color="secondary">Not tracked</Text>;
  const without = pack.requirementCount - pack.mappedRequirementCount;
  return (
    <VStack gap={1} className="framework-coverage">
      <Text className="framework-count">{pack.mappedRequirementCount} of {pack.requirementCount} have a control</Text>
      {without > 0 && <CoverageText coverage="no_control" detail={<span className="framework-count">{without} of {pack.requirementCount}</span>} />}
    </VStack>
  );
}
