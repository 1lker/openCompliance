import { Button, type ButtonProps } from "@astryxdesign/core/Button";
import type { LucideIcon } from "lucide-react";
import { useIsNarrow } from "./breakpoints";

/** The button keeps the full touch target. Only the inner mark draws the compact outline. */
export function RowActionIcon({ icon: Glyph }: { icon: LucideIcon }) {
  return <span className="oc-row-action-icon" aria-hidden="true"><Glyph size="1em" /></span>;
}

/** Also used by dropdown triggers. Keep the label when the caller has no suitable mark. */
export function rowActionProps(icon: LucideIcon | undefined, label: string) {
  if (!icon) return {};
  return { icon: <RowActionIcon icon={icon} />, label, isIconOnly: true, tooltip: label, variant: "ghost" as const };
}

export function RowActionButton({ rowIcon, ...props }: ButtonProps & { rowIcon?: LucideIcon }) {
  const narrow = useIsNarrow();
  const name = props["aria-label"] ?? props.label;
  if (!narrow || !name || !rowIcon) return <Button {...props} />;
  return <Button {...props} {...rowActionProps(rowIcon, name)} tooltip={props.tooltip ?? name} />;
}
