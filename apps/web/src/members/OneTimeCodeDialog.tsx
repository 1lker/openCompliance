import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { Dialog, DialogHeader } from "@astryxdesign/core/Dialog";
import { HStack } from "@astryxdesign/core/HStack";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useEffect, useRef, useState } from "react";
import { hasDisplayName, memberLabel } from "../people/personRecord";
import { DateText } from "../ui/DateText";
import { OneTimeValueField } from "../ui/OneTimeValueField";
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
    <Dialog isOpen onOpenChange={() => undefined} purpose="required" width="min(40rem, 100%)">
      <DialogHeader title={`Sign-in code for ${memberLabel(member)}`} subtitle={hasDisplayName(member) ? undefined : member.memberId} />
      <VStack gap={4} padding={4}>
        <Banner status="warning" title="This sign-in code is shown only once"
          description="It cannot be shown again. Issuing a new code replaces it." />
        <OneTimeValueField
          value={code.code}
          label="Sign-in code"
          copyLabel="Copy sign-in code"
          copiedAnnouncement="Sign-in code copied"
          copyFailedMessage={COPY_FAILED_MESSAGE}
          copyButtonRef={copyButton}
        />
        <Text as="p" type="supporting">
          Expires <DateText value={code.expiresAt} withTime />. Share it with {hasDisplayName(member) ? memberLabel(member) : "this member"} through a private channel; it works once.
        </Text>
        <CheckboxInput label="I stored this sign-in code" value={stored} onChange={setStored} />
        <HStack justify="end">
          <Button label="Done" isDisabled={!stored} onClick={onClose} />
        </HStack>
      </VStack>
    </Dialog>
  );
}
