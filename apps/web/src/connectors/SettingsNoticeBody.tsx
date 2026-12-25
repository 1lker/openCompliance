import { Text } from "@astryxdesign/core/Text";
import type { ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { testRecordHref } from "../test-catalog/route";
import { useIsNarrow } from "../ui/breakpoints";
import { InlineRow, TightStack } from "../ui/layout";
import { TextLink } from "../ui/layout/TextLink";

export type AffectedTest = {
  ruleId: string;
  title: string;
  missing: readonly string[];
  /** Values that two settings share although they must differ. */
  overlapping?: readonly string[];
};

/** Gives each affected test its own settings link and says what is wrong there. `children` add what the title cannot say. */
export function SettingsNoticeBody({ children, tests }: {
  children?: ReactNode;
  tests: readonly AffectedTest[];
}) {
  const { t } = useTranslation("evidence-connectors");
  const narrow = useIsNarrow();
  return (
    <TightStack as="span">
      {children && <Text as="span" color="secondary">{children}</Text>}
      {tests.map(({ ruleId, title, missing, overlapping = [] }) => (
        <InlineRow as="span" key={ruleId} vAlign="start" wrap="nowrap" fill={narrow ? "start" : undefined}>
          <Text as="span">
            <TextLink type="inherit" href={testRecordHref(ruleId, "settings")}>{title}</TextLink>
          </Text>
          <Text as="span" color="secondary" hasTabularNumbers>
            {[
              missing.length > 0 && t("connectors.settingsCount", { count: missing.length }),
              overlapping.length > 0 && t("connectors.inBothLists", { names: overlapping.join(", ") }),
            ].filter(Boolean).join(" · ")}
          </Text>
        </InlineRow>
      ))}
    </TightStack>
  );
}
