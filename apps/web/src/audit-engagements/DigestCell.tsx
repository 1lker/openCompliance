import { Code } from "@astryxdesign/core/Code";
import { HStack } from "@astryxdesign/core/HStack";
import { Icon } from "@astryxdesign/core/Icon";
import { IconButton } from "@astryxdesign/core/IconButton";
import { useClipboard } from "@astryxdesign/core/hooks";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";

/** Trailing characters kept visible when a digest is middle-truncated. */
export const DIGEST_TAIL_CHARS = 8;

/**
 * A digest on one line: monospace, truncated in the middle, with the full value in the title,
 * in the accessible text and behind a copy button.
 */
export function DigestCell({ value, label = "digest" }: { value: string; label?: string }) {
  const { copy, isCopied } = useClipboard({ announce: "Copied" });
  const head = value.slice(0, Math.max(value.length - DIGEST_TAIL_CHARS, 0));
  const tail = value.slice(head.length);
  return (
    <HStack gap={1} vAlign="center" className="engagements-digest">
      <span className="engagements-digest-focus" title={value} tabIndex={0}>
      <Code color="secondary" className="engagements-digest-text">
        <VisuallyHidden>{value}</VisuallyHidden>
        <span aria-hidden="true" className="engagements-digest-head">{head}</span>
        <span aria-hidden="true" className="engagements-digest-tail">{tail}</span>
      </Code>
      </span>
      <IconButton
        label={`Copy ${label}`}
        tooltip="Copy"
        variant="ghost"
        size="sm"
        icon={<Icon icon={isCopied ? "check" : "copy"} />}
        onClick={() => void copy(value)}
      />
    </HStack>
  );
}
