import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { Text } from "@astryxdesign/core/Text";
import { useEffect, useRef, useState } from "react";
import { hasDisplayName, memberLabel } from "../people/personRecord";
import { DateText } from "../ui/DateText";
import { Actions, SecretCard, TightStack } from "../ui/layout";
import { OneTimeValueField } from "../ui/OneTimeValueField";
import { InfoDialog } from "../ui/overlay/Dialogs";
import { signInLink } from "../workspace-session/signInLink";
import { invitationEmailFailure, useInvitationEmailAvailable, useSendInvitationEmail } from "./invitationEmail";
import type { WorkspaceAccess } from "../api";
import type { MemberRow, OneTimeCode } from "./transport";

const COPY_FAILED_MESSAGE = "Could not copy the link. Select it and copy it manually.";

/**
 * Shows a member's one-time sign-in link once. For a member who has never signed in it is their
 * invitation, which lasts a week; otherwise it is a short sign-in link.
 */
export default function OneTimeCodeDialog({ access, member, code, onClose }: {
  access: WorkspaceAccess; member: MemberRow; code: OneTimeCode; onClose: () => void;
}) {
  const [stored, setStored] = useState(false);
  const copyButton = useRef<HTMLButtonElement>(null);
  // Runs after the dialog's own opening focus, which this component's passive effect follows.
  useEffect(() => { copyButton.current?.focus(); }, []);
  const invitation = member.lastSignedInAt === null;
  const recipient = hasDisplayName(member) ? memberLabel(member) : "this member";
  const email = useSendInvitationEmail();
  const contactEmail = member.contactEmail;
  const emailAvailable = useInvitationEmailAvailable(access, Boolean(contactEmail));
  // The email button leaves once the email is sent; focus goes back to the link.
  useEffect(() => { if (email.isSuccess) copyButton.current?.focus(); }, [email.isSuccess]);

  return (
    <InfoDialog
      title={`${invitation ? "Invitation link" : "Sign-in link"} for ${memberLabel(member)}`}
      subtitle={hasDisplayName(member) ? undefined : member.memberId}
      purpose="required"
      hasHeaderClose={false}
      onClose={() => undefined}
      footer={<Button label="Done" variant={stored || email.isSuccess ? "primary" : "secondary"}
        isDisabled={!stored && !email.isSuccess} onClick={onClose} />}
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
      {emailAvailable && contactEmail && (
        email.isSuccess
          ? <Text as="p" color="secondary" role="status">Emailed to {contactEmail}.</Text>
          : (
            <TightStack>
              <Actions>
                <Button label={`Email it to ${contactEmail}`} variant="secondary" isLoading={email.isPending}
                  onClick={() => email.mutate(code.code)} />
              </Actions>
              {email.isError && <Text as="p" color="secondary" role="status">{invitationEmailFailure(email.error)}</Text>}
            </TightStack>
          )
      )}
      <CheckboxInput label="I copied this link" value={stored} onChange={setStored} />
    </InfoDialog>
  );
}
