import { Code } from "@astryxdesign/core/Code";
import { HStack } from "@astryxdesign/core/HStack";
import { Icon } from "@astryxdesign/core/Icon";
import { IconButton } from "@astryxdesign/core/IconButton";
import { useClipboard } from "@astryxdesign/core/hooks";
import { BreakAtSeparators } from "./BreakAtSeparators";
import { truncateMiddle } from "./truncate";
import "./ui.css";

/**
 * A machine identifier users copy: monospace, middle-truncated, with a copy
 * control that copies the full value. `label` names what is copied
 * ("revision fingerprint"), never the value itself. `isWhole` shows a value
 * someone must read in full, such as a setup URL, wrapping at its separators.
 */
export function Identifier({ value, label, isWhole = false }: { value: string; label: string; isWhole?: boolean }) {
  const { copy, isCopied } = useClipboard({ announce: `Copied ${label}` });
  return (
    <HStack
      as="span"
      gap={1}
      vAlign="center"
      className={isWhole ? "oc-identifier oc-break-at-separators" : "oc-identifier"}
    >
      <Code size="inherit">{isWhole ? <BreakAtSeparators value={value} /> : truncateMiddle(value)}</Code>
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
