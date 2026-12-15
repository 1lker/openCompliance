import { Code } from "@astryxdesign/core/Code";
import { HStack } from "@astryxdesign/core/HStack";
import { Icon } from "@astryxdesign/core/Icon";
import { IconButton } from "@astryxdesign/core/IconButton";
import { useClipboard } from "@astryxdesign/core/hooks";
import { useState } from "react";

/**
 * A key fingerprint people compare by reading it aloud: every group shown, wrapping between
 * groups on narrow screens, with a copy control that copies the whole value. `label` names what
 * is copied ("signing key fingerprint"), never the value itself.
 */
export function Fingerprint({ value, label }: { value: string; label: string }) {
  const { copy, isCopied } = useClipboard({ announce: `Copied ${label}` });
  // The browser can refuse the write (no permission, an insecure origin): say so instead of doing nothing.
  const [hasFailed, setHasFailed] = useState(false);
  return (
    <HStack gap={1} vAlign="start">
      <Code size="inherit">{value}</Code>
      <IconButton
        label={`Copy ${label}`}
        tooltip={isCopied ? "Copied" : hasFailed ? "Could not copy. Select the value to copy it." : `Copy ${label}`}
        icon={<Icon icon={isCopied ? "check" : "copy"} size="sm" />}
        variant="ghost"
        size="sm"
        onClick={() => void copy(value).then((copied) => setHasFailed(!copied))}
      />
    </HStack>
  );
}
