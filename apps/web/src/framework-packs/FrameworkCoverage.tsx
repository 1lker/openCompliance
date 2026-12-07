import { Text } from "@astryxdesign/core/Text";
import type { ReactNode } from "react";
import { InlineFact, TightStack } from "../ui/layout";
import { CoverageText } from "../ui/status/CoverageText";
import type { PackSummary } from "./transport";

type PackCoverage = Pick<PackSummary, "active" | "requirementCount" | "mappedRequirementCount">;

/**
 * How many of a framework's requirements have a control, each count with its total, and how many have none.
 * An inactive framework never leaves the table's Coverage cell blank: preserved mappings stay shown quietly,
 * and an unmapped inactive framework reads "Not tracked".
 */
export function FrameworkCoverage({ pack }: { pack: PackCoverage }) {
  if (!pack.active) {
    if (pack.mappedRequirementCount > 0 && pack.requirementCount > 0) {
      return (
        <Text color="secondary" hasTabularNumbers>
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
    <TightStack>
      <Text hasTabularNumbers>{pack.mappedRequirementCount} of {pack.requirementCount} have a control</Text>
      {without > 0 && (
        <CoverageText
          coverage="no_control"
          detail={<Text as="span" hasTabularNumbers>{without} of {pack.requirementCount}</Text>}
        />
      )}
    </TightStack>
  );
}

/** The same facts as an array for `InlineFacts items={...}`, for a row too narrow for a column. */
export function frameworkCoverageFactItems(pack: PackCoverage): ReactNode[] {
  if (!pack.active) {
    if (pack.mappedRequirementCount > 0 && pack.requirementCount > 0) {
      return [
        <Text key="mapped" color="secondary" hasTabularNumbers>
          {pack.mappedRequirementCount} of {pack.requirementCount} have a control
        </Text>,
      ];
    }
    return [];
  }
  if (pack.requirementCount === 0) {
    return [<Text key="empty" color="secondary">No requirements</Text>];
  }
  const without = pack.requirementCount - pack.mappedRequirementCount;
  return [
    <Text key="mapped" hasTabularNumbers>{pack.mappedRequirementCount} of {pack.requirementCount} have a control</Text>,
    ...(without > 0
      ? [
        <CoverageText
          key="without"
          coverage="no_control"
          detail={<Text as="span" hasTabularNumbers>{without} of {pack.requirementCount}</Text>}
        />,
      ]
      : []),
  ];
}

/** The same facts as separate `InlineFact` items, for a row too narrow for a column. */
export function FrameworkCoverageFacts({ pack }: { pack: PackCoverage }) {
  const items = frameworkCoverageFactItems(pack);
  if (items.length === 0) return null;
  return <>{items.map((item, index) => <InlineFact key={index}>{item}</InlineFact>)}</>;
}
