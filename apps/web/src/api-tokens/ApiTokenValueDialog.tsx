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
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { DateText } from "../ui/DateText";
import type { ApiTokenRow } from "./transport";

const COPY_FAILED_MESSAGE = "Could not copy the API token. Select it and copy it manually.";

/**
 * DESIGN.md pattern 12: a new API token's value, shown once. The value stays in this dialog's props: it never
 * enters the address, a toast, the register or the browser's storage, and closing the dialog drops it.
 */
export default function ApiTokenValueDialog({ token, value, onClose }: {
  token: ApiTokenRow;
  value: string;
  onClose: () => void;
}) {
  const { copy, isCopied } = useClipboard({ announce: "API token copied" });
  const announce = useAnnounce();
  const [copyFailed, setCopyFailed] = useState(false);
  const [stored, setStored] = useState(false);
  const copyButton = useRef<HTMLButtonElement>(null);
  const mounted = useRef(true);
  const tokenId = useId();
  const labelId = useId();
  const statusId = useId();
  // Runs after the dialog's own opening focus, which this component's passive effect follows.
  useEffect(() => { copyButton.current?.focus(); }, []);
  useEffect(() => {
    mounted.current = true;
    return () => { mounted.current = false; };
  }, []);

  async function handleCopy() {
    const copied = await copy(value);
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
      <DialogHeader title="New API token" subtitle={<bdi>{token.name}</bdi>} />
      <VStack gap={4} padding={4}>
        <Banner status="warning" title="This API token is shown only once"
          description="It cannot be shown again. If it is lost, revoke it and create a new one." />
        <Field
          label="API token"
          inputID={tokenId}
          labelID={labelId}
          isGroupLabel
          status={copyFailed ? { type: "error", message: COPY_FAILED_MESSAGE, messageID: statusId } : undefined}
          statusVariant="detached"
        >
          <HStack gap={2} vAlign="center">
            <StackItem size="fill">
              <VStack role="group" aria-labelledby={labelId} aria-describedby={copyFailed ? statusId : undefined}>
                <Code className="oc-break-at-separators"><BreakAtSeparators value={value} /></Code>
              </VStack>
            </StackItem>
            <StackItem size="static">
              <IconButton ref={copyButton} label="Copy API token" size="lg" tooltip={isCopied ? "Copied" : "Copy API token"}
                aria-describedby={copyFailed ? statusId : undefined}
                icon={<Icon icon={isCopied ? "check" : "copy"} />} onClick={() => void handleCopy()} />
            </StackItem>
          </HStack>
        </Field>
        <Text as="p" type="supporting">
          Send it as <Code size="inherit">Authorization: Bearer</Code>. It stops working at the start
          of <DateText value={token.expiresAt} /> (UTC). Keep it where the script reads its secrets, never in its code.
        </Text>
        <CheckboxInput label="I stored this API token" value={stored} onChange={setStored} />
        <HStack justify="end">
          <Button label="Done" isDisabled={!stored} onClick={onClose} />
        </HStack>
      </VStack>
    </Dialog>
  );
}
