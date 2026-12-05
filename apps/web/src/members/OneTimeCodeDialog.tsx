import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { Code } from "@astryxdesign/core/Code";
import { Dialog, DialogHeader } from "@astryxdesign/core/Dialog";
import { HStack } from "@astryxdesign/core/HStack";
import { useClipboard } from "@astryxdesign/core/hooks";
import { Icon } from "@astryxdesign/core/Icon";
import { IconButton } from "@astryxdesign/core/IconButton";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useEffect, useRef, useState } from "react";
import { CheckTimestamp } from "../WorkspaceOverview";
import { hasDisplayName, memberLabel } from "../people/personRecord";
import type { MemberRow, OneTimeCode } from "./transport";

export default function OneTimeCodeDialog({ member, code, onClose }: {
  member: MemberRow; code: OneTimeCode; onClose: () => void;
}) {
  const { copy, isCopied } = useClipboard({ announce: "Sign-in code copied" });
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
        <VStack gap={1}>
          <Text weight="semibold" id="sign-in-code-label">Sign-in code</Text>
          <HStack gap={2} vAlign="center">
            <Code aria-labelledby="sign-in-code-label" style={{ overflowWrap: "anywhere", flex: 1, minWidth: 0 }}>{code.code}</Code>
            <IconButton ref={copyButton} label="Copy sign-in code" size="lg" tooltip={isCopied ? "Copied" : "Copy sign-in code"}
              icon={<Icon icon={isCopied ? "check" : "copy"} />} onClick={() => void copy(code.code)} />
          </HStack>
        </VStack>
        <Text as="p" type="supporting">
          Expires <CheckTimestamp value={code.expiresAt} />. Share it with {hasDisplayName(member) ? memberLabel(member) : "this member"} through a private channel; it works once.
        </Text>
        <CheckboxInput label="I stored this sign-in code" value={stored} onChange={setStored} />
        <HStack justify="end">
          <Button label="Done" isDisabled={!stored} onClick={onClose} />
        </HStack>
      </VStack>
    </Dialog>
  );
}
