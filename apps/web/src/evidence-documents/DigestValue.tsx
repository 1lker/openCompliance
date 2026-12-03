import { Code } from "@astryxdesign/core/Code";
import { HStack } from "@astryxdesign/core/HStack";
import { Icon } from "@astryxdesign/core/Icon";
import { IconButton } from "@astryxdesign/core/IconButton";
import { useState } from "react";
import "./evidence-documents.css";

const VISIBLE_EDGE = 8;

/** A SHA-256 hash, middle-truncated in monospace, with a copy control for the full value. */
export function DigestValue({ digest }: { digest: string }) {
  const [copied, setCopied] = useState(false);
  const hex = digest.replace(/^sha256:/, "");
  const short = hex.length > VISIBLE_EDGE * 2 ? `${hex.slice(0, VISIBLE_EDGE)}…${hex.slice(-VISIBLE_EDGE)}` : hex;
  return (
    <HStack gap={1} vAlign="center" wrap="nowrap">
      <Code size="inherit" className="digest-value"><bdi>{short}</bdi></Code>
      <IconButton
        label={copied ? "SHA-256 hash copied" : "Copy SHA-256 hash"}
        tooltip={copied ? "Copied" : "Copy SHA-256 hash"}
        icon={<Icon icon={copied ? "check" : "copy"} />}
        variant="ghost"
        size="sm"
        onClick={() => {
          void navigator.clipboard?.writeText(digest).then(() => setCopied(true), () => setCopied(false));
        }}
      />
    </HStack>
  );
}
