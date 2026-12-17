import { Text } from "@astryxdesign/core/Text";
import { useTranslation } from "react-i18next";
import { Fingerprint } from "../ui/Fingerprint";
import { Identifier } from "../ui/Identifier";
import { InlineRow, TightStack } from "../ui/layout";

/**
 * The fingerprints of a workspace's two signing keys, whole, because people compare them by eye.
 * `isCompact` shortens them for a history row, where the copy control still copies the full value.
 */
export function SigningFingerprints({ ed, ml, active = false, isCompact = false }: {
  ed: string;
  ml: string | null;
  active?: boolean;
  isCompact?: boolean;
}) {
  const { t } = useTranslation("audit-review");
  const Row = isCompact ? InlineRow : TightStack;
  const Value = isCompact ? Identifier : Fingerprint;
  return (
    <TightStack>
      <Row>
        <Text type="supporting">{t("edAlgorithm")}</Text>
        <Value value={ed} label={t("edFingerprint")} />
      </Row>
      {ml ? (
        <Row>
          <Text type="supporting">{t("mlAlgorithm")}</Text>
          <Value value={ml} label={t("mlFingerprint")} />
        </Row>
      ) : active && <Text color="secondary">{t("mlOnNextExport")}</Text>}
    </TightStack>
  );
}
