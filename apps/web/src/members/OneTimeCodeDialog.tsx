import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { Code } from "@astryxdesign/core/Code";
import { Dialog, DialogHeader } from "@astryxdesign/core/Dialog";
import { Field } from "@astryxdesign/core/Field";
import { HStack } from "@astryxdesign/core/HStack";
import { useAnnounce, useClipboard } from "@astryxdesign/core/hooks";
import { Icon } from "@astryxdesign/core/Icon";
import { IconButton } from "@astryxdesign/core/IconButton";
import { StackItem } from "@astryxdesign/core/Stack";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useEffect, useId, useRef, useState } from "react";
import { hasDisplayName, memberLabel } from "../people/personRecord";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { DateText } from "../ui/DateText";
import type { MemberRow, OneTimeCode } from "./transport";

const COPY_FAILED_MESSAGE = "Could not copy the sign-in code. Select it and copy it manually.";

export default function OneTimeCodeDialog({ member, code, onClose }: {
  member: MemberRow; code: OneTimeCode; onClose: () => void;
}) {
  const { copy, isCopied } = useClipboard({ announce: "Sign-in code copied" });
  const announce = useAnnounce();
  const [copyFailed, setCopyFailed] = useState(false);
  const [stored, setStored] = useState(false);
  const copyButton = useRef<HTMLButtonElement>(null);
  const mounted = useRef(true);
  const codeId = useId();
  const labelId = useId();
  const statusId = useId();
  // Runs after the dialog's own opening focus, which this component's passive effect follows.
  useEffect(() => { copyButton.current?.focus(); }, []);
  useEffect(() => {
    mounted.current = true;
    return () => { mounted.current = false; };
  }, []);

  async function handleCopy() {
    const copied = await copy(code.code);
    if (!mounted.current) return;
    if (copied) {
      setCopyFailed(false);
    } else {
      if (copyFailed) announce(COPY_FAILED_MESSAGE, "assertive");
      setCopyFailed(true);
    }
  }

  return (
    <Dialog isOpen onOpenChange={() => undefined} purpose="required" width="min(40rem, 100%)">
      <DialogHeader title={`Sign-in code for ${memberLabel(member)}`} subtitle={hasDisplayName(member) ? undefined : member.memberId} />
      <VStack gap={4} padding={4}>
        <Banner status="warning" title="This sign-in code is shown only once"
          description="It cannot be shown again. Issuing a new code replaces it." />
        <Field
          label="Sign-in code"
          inputID={codeId}
          labelID={labelId}
          isGroupLabel
          status={copyFailed ? { type: "error", message: COPY_FAILED_MESSAGE, messageID: statusId } : undefined}
          statusVariant="detached"
        >
          <HStack gap={2} vAlign="center">
            <StackItem size="fill">
              <VStack role="group" aria-labelledby={labelId} aria-describedby={copyFailed ? statusId : undefined}>
                <Code className="oc-break-at-separators"><BreakAtSeparators value={code.code} /></Code>
              </VStack>
            </StackItem>
            <StackItem size="static">
              <IconButton ref={copyButton} label="Copy sign-in code" size="lg" tooltip={isCopied ? "Copied" : "Copy sign-in code"}
                aria-describedby={copyFailed ? statusId : undefined}
                icon={<Icon icon={isCopied ? "check" : "copy"} />} onClick={() => void handleCopy()} />
            </StackItem>
          </HStack>
        </Field>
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
