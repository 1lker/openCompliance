import { Text } from "@astryxdesign/core/Text";
import { useTranslation } from "react-i18next";
import { Identifier } from "../ui/Identifier";
import { InlineRow, TightStack } from "../ui/layout";

export function SigningFingerprints({ ed, ml, active = false }: {
  ed: string;
  ml: string | null;
  active?: boolean;
}) {
  const { t } = useTranslation("audit-review");
  return (
    <TightStack>
      <InlineRow>
        <Text type="supporting">{t("edAlgorithm")}</Text>
        <Identifier value={ed} label={t("edFingerprint")} />
      </InlineRow>
      {ml ? (
        <InlineRow>
          <Text type="supporting">{t("mlAlgorithm")}</Text>
          <Identifier value={ml} label={t("mlFingerprint")} />
        </InlineRow>
      ) : active && <Text color="secondary">{t("mlOnNextExport")}</Text>}
    </TightStack>
  );
}
