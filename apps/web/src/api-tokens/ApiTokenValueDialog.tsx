import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { Code } from "@astryxdesign/core/Code";
import { Text } from "@astryxdesign/core/Text";
import { useEffect, useRef, useState } from "react";
import { DateText } from "../ui/DateText";
import { SecretCard } from "../ui/layout";
import { OneTimeValueField } from "../ui/OneTimeValueField";
import { InfoDialog } from "../ui/overlay/Dialogs";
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
    <InfoDialog
      title="New API token"
      subtitle={<bdi>{token.name}</bdi>}
      purpose="required"
      hasHeaderClose={false}
      onClose={() => undefined}
      footer={<Button label="Done" variant={stored ? "primary" : "secondary"} isDisabled={!stored} onClick={onClose} />}
    >
      <Banner
        status="warning"
        title="This API token is shown only once"
        description="It cannot be shown again. If it is lost, revoke it and create a new one."
      />
      <SecretCard>
        <OneTimeValueField
          value={value}
          label="API token"
          copyLabel="Copy API token"
          copiedAnnouncement="API token copied"
          copyFailedMessage={COPY_FAILED_MESSAGE}
          copyButtonRef={copyButton}
        />
      </SecretCard>
      <Text as="p" color="secondary">
        Send it as <Code size="inherit">Authorization: Bearer</Code>. It stops working at the start
        of <DateText value={token.expiresAt} /> (UTC). Keep it where the script reads its secrets, never in its code.
      </Text>
      <CheckboxInput label="I stored this API token" value={stored} onChange={setStored} />
    </InfoDialog>
  );
}
