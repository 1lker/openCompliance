import { Code } from "@astryxdesign/core/Code";
import { HStack } from "@astryxdesign/core/HStack";
import { Icon } from "@astryxdesign/core/Icon";
import { IconButton } from "@astryxdesign/core/IconButton";
import { useClipboard } from "@astryxdesign/core/hooks";
import type { ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { BreakAtSeparators } from "./BreakAtSeparators";
import { identifierEnding, truncateMiddle } from "./truncate";
import "./ui.css";

/**
 * Shared inline copy control: renders `children` beside a compact ghost copy `IconButton`
 * using Astryx `useClipboard`. `label` is a noun naming what is copied (such as "link" or
 * "revision fingerprint"), so button label ("Copy <label>"), tooltip, and default screen-reader
 * announcement ("Copied <label>") stay consistent.
 */
function InlineCopy({
  value,
  label,
  announce,
  className,
  onCopyFailed,
  children,
}: {
  value: string;
  label: string;
  announce?: string;
  className?: string;
  onCopyFailed?: () => void;
  children: ReactNode;
}) {
  const { t } = useTranslation();
  const copyLabel = t("inlineCopy.action", { label });
  const { copy, isCopied } = useClipboard({ announce: announce ?? t("inlineCopy.announcement", { label }) });
  return (
    <HStack as="span" gap={1} vAlign="center" className={className ? `oc-copy-line ${className}` : "oc-copy-line"}>
      {children}
      <IconButton
        label={copyLabel}
        tooltip={isCopied ? t("inlineCopy.copied") : copyLabel}
        icon={<Icon icon={isCopied ? "check" : "copy"} size="sm" color={isCopied ? "success" : "secondary"} />}
        variant="ghost"
        size="sm"
        onClick={() => {
          void copy(value).then((ok) => {
            if (!ok) onCopyFailed?.();
          });
        }}
      />
    </HStack>
  );
}

/**
 * A machine identifier users copy: monospace, middle-truncated, with a copy
 * control that copies the full value. `label` names what is copied
 * ("revision fingerprint"), never the value itself. `isWhole` shows a value
 * someone must read in full, such as a setup URL, wrapping at its separators.
 * `isShort` shows just the ending even when the ID would normally fit.
 */
export function Identifier({ value, label, isWhole = false, isShort = false }: {
  value: string;
  label: string;
  isWhole?: boolean;
  isShort?: boolean;
}) {
  return (
    <InlineCopy
      value={value}
      label={label}
      className={isWhole ? "oc-identifier oc-break-at-separators" : "oc-identifier"}
    >
      <Code size="inherit">{isWhole ? <BreakAtSeparators value={value} /> : isShort ? identifierEnding(value) : truncateMiddle(value)}</Code>
    </InlineCopy>
  );
}

/**
 * Pairs an inline value (such as a link inside `Facts`) with the same compact copy control and
 * Astryx clipboard hook as `Identifier`, copying the full `value`. `label` names what is copied
 * (for example `"link"` -> `"Copy link"` / `"Copied link"`).
 */
export function CopyInline({
  value,
  label,
  announce,
  onCopyFailed,
  children,
}: {
  value: string;
  label: string;
  announce?: string;
  onCopyFailed?: () => void;
  children: ReactNode;
}) {
  return (
    <InlineCopy value={value} label={label} announce={announce} onCopyFailed={onCopyFailed}>
      {children}
    </InlineCopy>
  );
}
