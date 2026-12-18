import { Tooltip } from "@astryxdesign/core/Tooltip";
import type { ReactElement } from "react";

export function ShortcutTooltip({ label, keys, children, anchorRef, placement = "below" }: {
  label: string;
  keys?: string;
  children?: ReactElement;
  anchorRef?: React.RefObject<HTMLElement | null>;
  placement?: "below" | "end";
}) {
  return (
    <Tooltip placement={placement} anchorRef={anchorRef} content={
      <span className="oc-shortcut-label">
        {label}{" "}
        {keys?.replace("⌘", "⌘ ").split(" ").map((key, index) => <kbd key={index}>{key}</kbd>)}
      </span>
    }>
      {children}
    </Tooltip>
  );
}
