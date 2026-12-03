import { Code } from "@astryxdesign/core/Code";
import { HStack } from "@astryxdesign/core/HStack";
import { Icon } from "@astryxdesign/core/Icon";
import { IconButton } from "@astryxdesign/core/IconButton";
import { useClipboard } from "@astryxdesign/core/hooks";
import { truncateMiddle } from "./truncate";
import "./ui.css";

/**
 * A machine identifier users copy: monospace, middle-truncated, with a copy
 * control that copies the full value. `label` names what is copied
 * ("revision fingerprint"), never the value itself.
 */
export function Identifier({ value, label }: { value: string; label: string }) {
  const { copy, isCopied } = useClipboard({ announce: `Copied ${label}` });
  return (
    <HStack gap={1} vAlign="center" className="oc-identifier">
      <Code size="inherit">{truncateMiddle(value)}</Code>
      <IconButton
        label={`Copy ${label}`}
        icon={<Icon icon={isCopied ? "check" : "copy"} size="sm" />}
        variant="ghost"
        size="sm"
        onClick={() => void copy(value)}
      />
    </HStack>
  );
}
