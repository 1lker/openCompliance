import { Text } from "@astryxdesign/core/Text";
import { useTranslation } from "react-i18next";
import { i18n } from "../../i18n";
import type { DoraGap } from "./transport";

/** The facts the register still lacks, by the names their fields have in the forms. */
export function useGapNames() {
  const { t } = useTranslation("dora-register");
  return (gaps: readonly DoraGap[]) =>
    new Intl.ListFormat(i18n.language, { type: "conjunction" }).format(gaps.map((gap) => t(`fact.${gap}`)));
}

/** The missing facts of one record, under the line that counts them. */
export function MissingFacts({ gaps }: { gaps: readonly DoraGap[] }) {
  const { t } = useTranslation("dora-register");
  const names = useGapNames();
  return <Text as="p" type="supporting" color="secondary" wordBreak="break-word">{t("missing", { facts: names(gaps) })}</Text>;
}
