import { Code } from "@astryxdesign/core/Code";
import { HStack } from "@astryxdesign/core/HStack";
import { Icon } from "@astryxdesign/core/Icon";
import { IconButton } from "@astryxdesign/core/IconButton";
import { useClipboard } from "@astryxdesign/core/hooks";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";

/** Trailing characters kept visible when a digest is middle-truncated. */
export const DIGEST_TAIL_CHARS = 8;

function TruncatedDigest({ value }: { value: string }) {
  const head = value.slice(0, Math.max(value.length - DIGEST_TAIL_CHARS, 0));
  return (
    <Code color="secondary" className="engagements-digest-text">
      <VisuallyHidden>{value}</VisuallyHidden>
      <span aria-hidden="true" className="engagements-digest-head">{head}</span>
      <span aria-hidden="true" className="engagements-digest-tail">{value.slice(head.length)}</span>
    </Code>
  );
}

function CopyDigestButton({ value, label }: { value: string; label: string }) {
  const { copy, isCopied } = useClipboard({ announce: "Copied" });
  return (
    <IconButton
      label={`Copy ${label}`}
      tooltip="Copy"
      variant="ghost"
      size="sm"
      icon={<Icon icon={isCopied ? "check" : "copy"} />}
      onClick={() => void copy(value)}
    />
  );
}

/**
 * A digest on one line: monospace, truncated in the middle, with the full value in the title,
 * in the accessible text and behind a copy button. Inside a control that is already interactive,
 * pass `isInline` to show the truncated value alone.
 */
export function DigestCell({
  value,
  label = "digest",
  isInline = false,
}: {
  value: string;
  label?: string;
  isInline?: boolean;
}) {
  if (isInline) {
    return (
      <span className="engagements-digest-focus" title={value}>
        <TruncatedDigest value={value} />
      </span>
    );
  }
  return (
    <HStack gap={1} vAlign="center" className="engagements-digest">
      <span className="engagements-digest-focus" title={value} tabIndex={0}>
        <TruncatedDigest value={value} />
      </span>
      <CopyDigestButton value={value} label={label} />
    </HStack>
  );
}
