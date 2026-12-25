import { Text } from "@astryxdesign/core/Text";
import { useTranslation } from "react-i18next";
import { i18n } from "../../i18n";
import type { DoraGap } from "./transport";

/** The facts the register still lacks, by the names their fields have in the forms. */
export function MissingFacts({ gaps, of }: {
  gaps: readonly DoraGap[];
  /** What lacks them, where the row's title does not say: a contract's reference. */
  of?: string;
}) {
  const { t } = useTranslation("dora-register");
  const facts = new Intl.ListFormat(i18n.language, { type: "conjunction" }).format(gaps.map((gap) => t(`fact.${gap}`)));
  return (
    <Text as="p" type="supporting" color="secondary" wordBreak="break-word">
      {of ? t("missingOf", { of, facts }) : t("missing", { facts })}
    </Text>
  );
}
