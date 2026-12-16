import { useTranslation } from "react-i18next";
import { formatInlineCount, translate } from "../i18n/controlsFrameworks";
import { Text } from "@astryxdesign/core/Text";
import type { ReactNode } from "react";
import { InlineFact, TightStack } from "../ui/layout";
import { CoverageText } from "../ui/status/CoverageText";
import type { PackSummary } from "./transport";

type PackCoverage = Pick<PackSummary, "active" | "requirementCount" | "mappedRequirementCount">;

/**
 * How many of a framework's requirements have a control, each count with its total, and how many have none.
 * An inactive framework never leaves the table's Coverage cell blank: preserved mappings stay shown quietly,
 * and an unmapped inactive framework renders a quiet em dash.
 */
export function FrameworkCoverage({ pack }: { pack: PackCoverage }) {
  const { t } = useTranslation("controls-frameworks");
  if (!pack.active) {
    if (pack.mappedRequirementCount > 0 && pack.requirementCount > 0) {
      return (
        <Text color="secondary" hasTabularNumbers>
          {t("requirementsWithControls", { value: formatInlineCount(pack.mappedRequirementCount), second: formatInlineCount(pack.requirementCount) })}
        </Text>
      );
    }
    return <Text color="secondary">—</Text>;
  }
  if (pack.requirementCount === 0) {
    return <Text color="secondary">{t("noRequirements")}</Text>;
  }
  const without = pack.requirementCount - pack.mappedRequirementCount;
  return (
    <TightStack>
      <Text hasTabularNumbers>{t("requirementsWithControls", { value: formatInlineCount(pack.mappedRequirementCount), second: formatInlineCount(pack.requirementCount) })}</Text>
      {without > 0 && (
        <CoverageText
          coverage="no_control"
          detail={<Text as="span" hasTabularNumbers>{t("partOfTotal", { value: formatInlineCount(without), second: formatInlineCount(pack.requirementCount) })}</Text>}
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
          {translate("requirementsWithControls", { value: formatInlineCount(pack.mappedRequirementCount), second: formatInlineCount(pack.requirementCount) })}
        </Text>,
      ];
    }
    return [];
  }
  if (pack.requirementCount === 0) {
    return [<Text key="empty" color="secondary">{translate("noRequirements")}</Text>];
  }
  const without = pack.requirementCount - pack.mappedRequirementCount;
  return [
    <Text key="mapped" hasTabularNumbers>{translate("requirementsWithControls", { value: formatInlineCount(pack.mappedRequirementCount), second: formatInlineCount(pack.requirementCount) })}</Text>,
    ...(without > 0
      ? [
        <CoverageText
          key="without"
          coverage="no_control"
          detail={<Text as="span" hasTabularNumbers>{translate("partOfTotal", { value: formatInlineCount(without), second: formatInlineCount(pack.requirementCount) })}</Text>}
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
