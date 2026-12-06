import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { CoverageText } from "../ui/status/CoverageText";
import { Fact } from "../ui/Fact";
import type { PackSummary } from "./transport";

/**
 * How many of an active framework's requirements have a control, each count with its total, and how many
 * have none. A framework that is not active has no requirements listed, so it has no coverage to show.
 */
export function FrameworkCoverage({ pack }: { pack: Pick<PackSummary, "active" | "requirementCount" | "mappedRequirementCount"> }) {
  if (!pack.active) return null;
  const without = pack.requirementCount - pack.mappedRequirementCount;
  return (
    <VStack gap={1}>
      <Text className="framework-count">{pack.mappedRequirementCount} of {pack.requirementCount} have a control</Text>
      {without > 0 && <CoverageText coverage="no_control" detail={<span className="framework-count">{without} of {pack.requirementCount}</span>} />}
    </VStack>
  );
}

/** The same two facts as separate facts of a line (`Text className="oc-facts-line"`), for a row too narrow for a column. */
export function FrameworkCoverageFacts({ pack }: { pack: Pick<PackSummary, "active" | "requirementCount" | "mappedRequirementCount"> }) {
  if (!pack.active) return null;
  const without = pack.requirementCount - pack.mappedRequirementCount;
  return (
    <>
      <Fact><Text className="framework-count">{pack.mappedRequirementCount} of {pack.requirementCount} have a control</Text></Fact>
      {without > 0 && <Fact><CoverageText coverage="no_control" detail={<span className="framework-count">{without} of {pack.requirementCount}</span>} /></Fact>}
    </>
  );
}
