import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { Code } from "@astryxdesign/core/Code";
import { Dialog, DialogHeader } from "@astryxdesign/core/Dialog";
import { HStack } from "@astryxdesign/core/HStack";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useEffect, useRef, useState } from "react";
import { DateText } from "../ui/DateText";
import { OneTimeValueField } from "../ui/OneTimeValueField";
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
  const [stored, setStored] = useState(false);
  const copyButton = useRef<HTMLButtonElement>(null);
  // Runs after the dialog's own opening focus, which this component's passive effect follows.
  useEffect(() => { copyButton.current?.focus(); }, []);

  return (
    <Dialog isOpen onOpenChange={() => undefined} purpose="required" width="min(40rem, 100%)">
      <DialogHeader title="New API token" subtitle={<bdi>{token.name}</bdi>} />
      <VStack gap={4} padding={4}>
        <Banner status="warning" title="This API token is shown only once"
          description="It cannot be shown again. If it is lost, revoke it and create a new one." />
        <OneTimeValueField
          value={value}
          label="API token"
          copyLabel="Copy API token"
          copiedAnnouncement="API token copied"
          copyFailedMessage={COPY_FAILED_MESSAGE}
          copyButtonRef={copyButton}
        />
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
