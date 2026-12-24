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
import { requesterLabel, type AccessLinkEmail, type TrustCenterAccessRequest } from "../types";

/** What the dialog says about the email that carried the link, or that did not go out. */
const EMAIL_TITLE = {
  sent: "link.sent",
  failed: "link.failedEmail",
  not_set_up: "link.noEmail",
  paused: "link.pausedEmail",
} as const satisfies Record<AccessLinkEmail, string>;

/**
 * Shows an access link once, after an approval or a new link (DESIGN.md pattern 12). An emailed link needs no
 * confirmation that it was copied: the requester already has it.
 */
export default function AccessLinkDialog({
  request,
  link,
  email,
  trustCenterTitle,
  onClose,
}: {
  request: TrustCenterAccessRequest;
  link: string;
  email: AccessLinkEmail;
  trustCenterTitle: string;
  onClose: () => void;
}) {
  const { t } = useTranslation("trust-center");
  const [stored, setStored] = useState(false);
  const copyButton = useRef<HTMLButtonElement>(null);
  const sent = email === "sent";
  useEffect(() => { copyButton.current?.focus(); }, []);
  const subject = t("link.subject", { title: trustCenterTitle });
  const body = t("link.body", { name: requesterLabel(request), link });
  const mailto = `mailto:${encodeURIComponent(request.requesterEmail ?? "")}?subject=${encodeURIComponent(subject)}&body=${encodeURIComponent(body)}`;

  return (
    <InfoDialog
      title={t("link.title", { name: requesterLabel(request) })}
      subtitle={request.requesterEmail ?? undefined}
      purpose={sent ? "info" : "required"}
      hasHeaderClose={sent}
      onClose={sent ? onClose : () => undefined}
      footer={<Button label={t("done")} variant={sent || stored ? "primary" : "secondary"} isDisabled={!sent && !stored} onClick={onClose} />}
      confirmation={sent ? undefined : <CheckboxInput label={t("link.confirm")} value={stored} onChange={setStored} />}
    >
      <Banner
        status={sent ? "info" : "warning"}
        title={t(EMAIL_TITLE[email])}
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
            i18nKey={sent ? "link.works" : "link.instructions"}
            values={{ name: requesterLabel(request) }}
            components={{ date: <DateText value={request.expiresAt} withTime /> }}
          />
          {!sent && <>{" "}<Link href={mailto}>{t("link.write")}</Link></>}
        </Text>
      )}
    </InfoDialog>
  );
}
