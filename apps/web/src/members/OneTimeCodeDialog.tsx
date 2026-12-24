import { Trans, useTranslation } from "react-i18next";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { Text } from "@astryxdesign/core/Text";
import { useEffect, useRef, useState } from "react";
import { hasDisplayName } from "../people/personRecord";
import { LocalAddressBanner } from "./LocalAddressBanner";
import { memberLabel } from "./memberText";
import { DateText } from "../ui/DateText";
import { Actions, SecretCard, TightStack } from "../ui/layout";
import { OneTimeValueField } from "../ui/OneTimeValueField";
import { InfoDialog } from "../ui/overlay/Dialogs";
import { signInLink } from "../workspace-session/signInLink";
import { invitationEmailFailureKey, useInvitationEmailAvailable, useSendInvitationEmail } from "./invitationEmail";
import type { WorkspaceAccess } from "../api";
import type { MemberRow, OneTimeCode } from "./transport";

/**
 * Shows a member's one-time sign-in link once. For a member who has never signed in it is their
 * invitation, which lasts a week; otherwise it is a short sign-in link.
 */
export default function OneTimeCodeDialog({ access, member, code, onClose }: {
  access: WorkspaceAccess; member: MemberRow; code: OneTimeCode; onClose: () => void;
}) {
  const { t } = useTranslation("workspace-admin");
  const [stored, setStored] = useState(false);
  const copyButton = useRef<HTMLButtonElement>(null);
  // Runs after the dialog's own opening focus, which this component's passive effect follows.
  useEffect(() => { copyButton.current?.focus(); }, []);
  const invitation = member.lastSignedInAt === null;
  const recipient = hasDisplayName(member) ? memberLabel(member) : t("members.thisMember");
  const email = useSendInvitationEmail();
  const contactEmail = member.contactEmail;
  const emailAvailable = useInvitationEmailAvailable(access, Boolean(contactEmail));
  // The email button leaves once the email is sent; focus goes back to the link.
  useEffect(() => { if (email.isSuccess) copyButton.current?.focus(); }, [email.isSuccess]);

  return (
    <InfoDialog
      title={t(invitation ? "members.invitationFor" : "members.signInFor", { name: memberLabel(member) })}
      subtitle={hasDisplayName(member) ? undefined : member.memberId}
      purpose="required"
      hasHeaderClose={false}
      onClose={() => undefined}
      footer={<Button label={t("members.done")} variant={stored || email.isSuccess ? "primary" : "secondary"}
        isDisabled={!stored && !email.isSuccess} onClick={onClose} />}
      confirmation={<CheckboxInput label={t("members.bulk.copied", { count: 1 })} value={stored} onChange={setStored} />}
    >
      <Banner
        status="warning"
        title={t("members.bulk.linkOnce", { count: 1 })}
        description={t("members.linkHintOnce")}
      />
      <LocalAddressBanner />
      <SecretCard>
        <OneTimeValueField
          value={signInLink(code.code)}
          label={invitation ? t("members.invitationLink") : t("members.signInLink")}
          copyLabel={t("members.copyLink")}
          copiedAnnouncement={t("members.linkCopied")}
          copyFailedMessage={t("members.copyFailure")}
          copyButtonRef={copyButton}
        />
      </SecretCard>
      <Text as="p" color="secondary">
        <Trans ns="workspace-admin" i18nKey="members.expiresAndSend" components={{ date: <DateText value={code.expiresAt} withTime />, recipient: <>{recipient}</> }} />
      </Text>
      {emailAvailable && contactEmail && (
        email.isSuccess
          ? <Text as="p" color="secondary" role="status">{t("members.mailedTo", { email: contactEmail })}</Text>
          : (
            <TightStack>
              <Actions>
                <Button label={t("members.emailTo", { email: contactEmail })} variant="secondary" isLoading={email.isPending}
                  onClick={() => email.mutate(code.code)} />
              </Actions>
              {email.isError && <Text as="p" color="secondary" role="status">{t(invitationEmailFailureKey(email.error))}</Text>}
            </TightStack>
          )
      )}
    </InfoDialog>
  );
}
