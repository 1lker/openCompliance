import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { Text } from "@astryxdesign/core/Text";
import { useEffect, useRef, useState } from "react";
import { hasDisplayName, memberLabel } from "../people/personRecord";
import { DateText } from "../ui/DateText";
import { SecretCard } from "../ui/layout";
import { OneTimeValueField } from "../ui/OneTimeValueField";
import { InfoDialog } from "../ui/overlay/Dialogs";
import { signInLink } from "../workspace-session/signInLink";
import type { MemberRow, OneTimeCode } from "./transport";

const COPY_FAILED_MESSAGE = "Could not copy the link. Select it and copy it manually.";

/**
 * Shows a member's one-time sign-in link once. For a member who has never signed in it is their
 * invitation, which lasts a week; otherwise it is a short sign-in link.
 */
export default function OneTimeCodeDialog({ member, code, onClose }: {
  member: MemberRow; code: OneTimeCode; onClose: () => void;
}) {
  const [stored, setStored] = useState(false);
  const copyButton = useRef<HTMLButtonElement>(null);
  // Runs after the dialog's own opening focus, which this component's passive effect follows.
  useEffect(() => { copyButton.current?.focus(); }, []);
  const invitation = member.lastSignedInAt === null;
  const recipient = hasDisplayName(member) ? memberLabel(member) : "this member";

  return (
    <InfoDialog
      title={`${invitation ? "Invitation link" : "Sign-in link"} for ${memberLabel(member)}`}
      subtitle={hasDisplayName(member) ? undefined : member.memberId}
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
          value={signInLink(code.code)}
          label={invitation ? "Invitation link" : "Sign-in link"}
          copyLabel="Copy link"
          copiedAnnouncement="Link copied"
          copyFailedMessage={COPY_FAILED_MESSAGE}
          copyButtonRef={copyButton}
        />
      </SecretCard>
      <Text as="p" color="secondary">
        Expires <DateText value={code.expiresAt} withTime />. Send it to {recipient} through a private channel; it works once.
      </Text>
      <CheckboxInput label="I copied this link" value={stored} onChange={setStored} />
    </InfoDialog>
  );
}
