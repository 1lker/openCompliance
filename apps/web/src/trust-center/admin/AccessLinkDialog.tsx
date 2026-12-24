import { Trans, useTranslation } from "react-i18next";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { Link } from "@astryxdesign/core/Link";
import { Text } from "@astryxdesign/core/Text";
import { useEffect, useRef, useState } from "react";
import { DateText } from "../../ui/DateText";
import { SecretCard } from "../../ui/layout";
import { OneTimeValueField } from "../../ui/OneTimeValueField";
import { InfoDialog } from "../../ui/overlay/Dialogs";
import { requesterLabel, type TrustCenterAccessRequest } from "../types";

/** Shows an access link once, after an approval or a new link (DESIGN.md pattern 12). */
export default function AccessLinkDialog({
  request,
  link,
  trustCenterTitle,
  onClose,
}: {
  request: TrustCenterAccessRequest;
  link: string;
  trustCenterTitle: string;
  onClose: () => void;
}) {
  const { t } = useTranslation("trust-center");
  const [stored, setStored] = useState(false);
  const copyButton = useRef<HTMLButtonElement>(null);
  useEffect(() => { copyButton.current?.focus(); }, []);
  const subject = t("link.subject", { title: trustCenterTitle });
  const body = t("link.body", { name: requesterLabel(request), link });
  const mailto = `mailto:${encodeURIComponent(request.requesterEmail ?? "")}?subject=${encodeURIComponent(subject)}&body=${encodeURIComponent(body)}`;

  return (
    <InfoDialog
      title={t("link.title", { name: requesterLabel(request) })}
      subtitle={request.requesterEmail ?? undefined}
      purpose="required"
      hasHeaderClose={false}
      onClose={() => undefined}
      footer={<Button label={t("done")} variant={stored ? "primary" : "secondary"} isDisabled={!stored} onClick={onClose} />}
      confirmation={<CheckboxInput label={t("link.confirm")} value={stored} onChange={setStored} />}
    >
      <Banner
        status="warning"
        title={t("link.once")}
        description={t("link.replace")}
      />
      <SecretCard>
        <OneTimeValueField
          value={link}
          label={t("link.label")}
          copyLabel={t("link.copy")}
          copiedAnnouncement={t("link.copied")}
          copyFailedMessage={t("link.failed")}
          copyButtonRef={copyButton}
        />
      </SecretCard>
      {request.expiresAt && (
        <Text as="p" color="secondary">
          <Trans
            t={t}
            i18nKey="link.instructions"
            values={{ name: requesterLabel(request) }}
            components={{ date: <DateText value={request.expiresAt} withTime /> }}
          />{" "}
          <Link href={mailto}>{t("link.write")}</Link>
        </Text>
      )}
    </InfoDialog>
  );
}
