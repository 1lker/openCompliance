import { Tooltip } from "@astryxdesign/core/Tooltip";
import type { ReactElement } from "react";

export function ShortcutTooltip({ label, keys, children }: {
  label: string;
  keys: string;
  children: ReactElement;
}) {
  return (
    <Tooltip placement="below" content={
      <span className="oc-shortcut-label">
        {label}{" "}
        {keys.replace("⌘", "⌘ ").split(" ").map((key) => <kbd key={key}>{key}</kbd>)}
      </span>
    }>
      {children}
    </Tooltip>
  );
}
