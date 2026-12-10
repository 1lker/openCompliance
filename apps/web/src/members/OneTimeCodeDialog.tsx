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
import type { MemberRow, OneTimeCode } from "./transport";

const COPY_FAILED_MESSAGE = "Could not copy the sign-in code. Select it and copy it manually.";

export default function OneTimeCodeDialog({ member, code, onClose }: {
  member: MemberRow; code: OneTimeCode; onClose: () => void;
}) {
  const [stored, setStored] = useState(false);
  const copyButton = useRef<HTMLButtonElement>(null);
  // Runs after the dialog's own opening focus, which this component's passive effect follows.
  useEffect(() => { copyButton.current?.focus(); }, []);

  return (
    <InfoDialog
      title={`Sign-in code for ${memberLabel(member)}`}
      subtitle={hasDisplayName(member) ? undefined : member.memberId}
      purpose="required"
      hasHeaderClose={false}
      onClose={() => undefined}
      footer={<Button label="Done" variant={stored ? "primary" : "secondary"} isDisabled={!stored} onClick={onClose} />}
    >
      <Banner
        status="warning"
        title="This sign-in code is shown only once"
        description="It cannot be shown again. Issuing a new code replaces it."
      />
      <SecretCard>
        <OneTimeValueField
          value={code.code}
          label="Sign-in code"
          copyLabel="Copy sign-in code"
          copiedAnnouncement="Sign-in code copied"
          copyFailedMessage={COPY_FAILED_MESSAGE}
          copyButtonRef={copyButton}
        />
      </SecretCard>
      <Text as="p" color="secondary">
        Expires <DateText value={code.expiresAt} withTime />. Share it with {hasDisplayName(member) ? memberLabel(member) : "this member"} through a private channel; it works once.
      </Text>
      <CheckboxInput label="I stored this sign-in code" value={stored} onChange={setStored} />
    </InfoDialog>
  );
}
