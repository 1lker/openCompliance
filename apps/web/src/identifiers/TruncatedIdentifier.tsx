import { Button } from "@astryxdesign/core/Button";
import { Code } from "@astryxdesign/core/Code";
import { HStack } from "@astryxdesign/core/HStack";
import { Icon } from "@astryxdesign/core/Icon";

/** DESIGN.md: identifiers longer than this are middle-truncated. */
const maxVisibleCharacters = 16;

export function middleTruncate(value: string): string {
  if (value.length <= maxVisibleCharacters) return value;
  const tail = Math.floor((maxVisibleCharacters - 1) / 2);
  const head = maxVisibleCharacters - 1 - tail;
  return `${value.slice(0, head)}…${value.slice(-tail)}`;
}

/** A long machine identifier in monospace, middle-truncated, with a control that copies the full value. */
export default function TruncatedIdentifier({ value, name }: { value: string; name: string }) {
  return (
    <HStack as="span" gap={1} vAlign="center">
      <Code className="engagements-code"><bdi title={value}>{middleTruncate(value)}</bdi></Code>
      <Button
        label={`Copy ${name}`}
        variant="ghost"
        size="sm"
        isIconOnly
        icon={<Icon icon="copy" size="sm" />}
        tooltip={`Copy ${name}`}
        onClick={() => void navigator.clipboard?.writeText(value)}
      />
    </HStack>
  );
}
