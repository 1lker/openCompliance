import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { CoverageText } from "../ui/status/CoverageText";
import { Fact } from "../ui/Fact";
import type { PackSummary } from "./transport";

/**
 * How many of a framework's requirements have a control, each count with its total, and how many have none.
 * An inactive framework never leaves the table's Coverage cell blank: preserved mappings stay shown quietly,
 * and an unmapped inactive framework reads "Not tracked".
 */
export function FrameworkCoverage({ pack }: { pack: Pick<PackSummary, "active" | "requirementCount" | "mappedRequirementCount"> }) {
  if (!pack.active) {
    if (pack.mappedRequirementCount > 0 && pack.requirementCount > 0) {
      return (
        <Text color="secondary" className="framework-count">
          {pack.mappedRequirementCount} of {pack.requirementCount} have a control
        </Text>
      );
    }
    return <Text color="secondary">Not tracked</Text>;
  }
  if (pack.requirementCount === 0) {
    return <Text color="secondary">No requirements</Text>;
  }
  const without = pack.requirementCount - pack.mappedRequirementCount;
  return (
    <VStack gap={1}>
      <Text className="framework-count">{pack.mappedRequirementCount} of {pack.requirementCount} have a control</Text>
      {without > 0 && <CoverageText coverage="no_control" detail={<span className="framework-count">{without} of {pack.requirementCount}</span>} />}
    </VStack>
  );
}

/** The same facts as separate facts of a line (`Text className="oc-facts-line"`), for a row too narrow for a column. */
export function FrameworkCoverageFacts({ pack }: { pack: Pick<PackSummary, "active" | "requirementCount" | "mappedRequirementCount"> }) {
  if (!pack.active) {
    if (pack.mappedRequirementCount > 0 && pack.requirementCount > 0) {
      return (
        <Fact>
          <Text color="secondary" className="framework-count">
            {pack.mappedRequirementCount} of {pack.requirementCount} have a control
          </Text>
        </Fact>
      );
    }
    return null;
  }
  if (pack.requirementCount === 0) {
    return <Fact><Text color="secondary">No requirements</Text></Fact>;
  }
  const without = pack.requirementCount - pack.mappedRequirementCount;
  return (
    <>
      <Fact><Text className="framework-count">{pack.mappedRequirementCount} of {pack.requirementCount} have a control</Text></Fact>
      {without > 0 && <Fact><CoverageText coverage="no_control" detail={<span className="framework-count">{without} of {pack.requirementCount}</span>} /></Fact>}
    </>
  );
}
