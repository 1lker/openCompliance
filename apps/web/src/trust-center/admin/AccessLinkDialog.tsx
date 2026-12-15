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
import type { TrustCenterAccessRequest } from "../types";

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
  const [stored, setStored] = useState(false);
  const copyButton = useRef<HTMLButtonElement>(null);
  useEffect(() => { copyButton.current?.focus(); }, []);
  const subject = `${trustCenterTitle}: documents you asked for`;
  const body = `Hello ${request.requesterName},\n\nYou can open the documents you asked for here:\n${link}\n`;
  const mailto = `mailto:${encodeURIComponent(request.requesterEmail)}?subject=${encodeURIComponent(subject)}&body=${encodeURIComponent(body)}`;

  return (
    <InfoDialog
      title={`Access link for ${request.requesterName}`}
      subtitle={request.requesterEmail}
      purpose="required"
      hasHeaderClose={false}
      onClose={() => undefined}
      footer={<Button label="Done" variant={stored ? "primary" : "secondary"} isDisabled={!stored} onClick={onClose} />}
    >
      <Banner
        status="warning"
        title="This link is shown only once"
        description="It cannot be shown again. A new link replaces it."
      />
      <SecretCard>
        <OneTimeValueField
          value={link}
          label="Access link"
          copyLabel="Copy link"
          copiedAnnouncement="Link copied"
          copyFailedMessage="Could not copy the link. Select it and copy it manually."
          copyButtonRef={copyButton}
        />
      </SecretCard>
      {request.expiresAt && (
        <Text as="p" color="secondary">
          It works until <DateText value={request.expiresAt} withTime />. Send it to {request.requesterName} through a private
          channel. <Link href={mailto}>Write the email</Link>
        </Text>
      )}
      <CheckboxInput label="I copied or sent this link" value={stored} onChange={setStored} />
    </InfoDialog>
  );
}
