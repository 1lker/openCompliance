import { Text } from "@astryxdesign/core/Text";
import type { ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { testRecordHref } from "../test-catalog/route";
import { useIsNarrow } from "../ui/breakpoints";
import { InlineRow, TightStack } from "../ui/layout";
import { TextLink } from "../ui/layout/TextLink";

/** Keep the consequence and its actions, then give each affected test its own settings link. */
export function SettingsNoticeBody({ children, tests }: {
  children: ReactNode;
  tests: readonly { ruleId: string; title: string; missing: readonly string[] }[];
}) {
  const { t } = useTranslation("evidence-connectors");
  const narrow = useIsNarrow();
  return (
    <TightStack as="span">
      <Text as="span" color="secondary">{children}</Text>
      {tests.map(({ ruleId, title, missing }) => missing.length > 0 && (
        <InlineRow as="span" key={ruleId} vAlign="start" wrap="nowrap" fill={narrow ? "start" : undefined}>
          <Text as="span">
            <TextLink type="inherit" href={testRecordHref(ruleId, "settings")}>{title}</TextLink>
          </Text>
          <Text as="span" color="secondary" hasTabularNumbers>
            {t("connectors.settingsCount", { count: missing.length })}
          </Text>
        </InlineRow>
      ))}
    </TightStack>
  );
}
