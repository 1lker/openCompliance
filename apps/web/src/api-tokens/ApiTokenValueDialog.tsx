import { Trans, useTranslation } from "react-i18next";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { Code } from "@astryxdesign/core/Code";
import { Text } from "@astryxdesign/core/Text";
import { useEffect, useRef, useState } from "react";
import { DateText } from "../ui/DateText";
import { SecretCard } from "../ui/layout";
import { OneTimeValueField } from "../ui/OneTimeValueField";
import { InfoDialog } from "../ui/overlay/Dialogs";
import type { ApiTokenRow } from "./transport";

/**
 * DESIGN.md pattern 12: a new API token's value, shown once. The value stays in this dialog's props: it never
 * enters the address, a toast, the register or the browser's storage, and closing the dialog drops it.
 */
export default function ApiTokenValueDialog({ token, value, onClose }: {
  token: ApiTokenRow;
  value: string;
  onClose: () => void;
}) {
  const { t } = useTranslation("activity-tokens");
  const [stored, setStored] = useState(false);
  const copyButton = useRef<HTMLButtonElement>(null);
  // Runs after the dialog's own opening focus, which this component's passive effect follows.
  useEffect(() => { copyButton.current?.focus(); }, []);

  return (
    <InfoDialog
      title={t("title")}
      subtitle={<bdi>{token.name}</bdi>}
      purpose="required"
      hasHeaderClose={false}
      onClose={() => undefined}
      footer={<Button label={t("done")} variant={stored ? "primary" : "secondary"} isDisabled={!stored} onClick={onClose} />}
      confirmation={<CheckboxInput label={t("stored")} value={stored} onChange={setStored} />}
    >
      <Banner
        status="warning"
        title={t("warning")}
        description={t("warningHint")}
      />
      <SecretCard>
        <OneTimeValueField
          value={value}
          label={t("label")}
          copyLabel={t("copy")}
          copiedAnnouncement={t("copied")}
          copyFailedMessage={t("copyFailed")}
          copyButtonRef={copyButton}
        />
      </SecretCard>
      <Text as="p" color="secondary">
        <Trans ns="activity-tokens" i18nKey="usage" components={{
          header: <Code size="inherit">{t("authorizationHeader")}</Code>,
          date: <DateText value={token.expiresAt} />,
        }} />
      </Text>
    </InfoDialog>
  );
}
