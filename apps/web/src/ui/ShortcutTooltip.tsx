import { Tooltip } from "@astryxdesign/core/Tooltip";
import { Fragment, type ReactElement, type RefObject } from "react";
import { useTranslation } from "react-i18next";
import { goPrefix } from "./shortcuts";

export function ShortcutTooltip({ label, keys, children, anchorRef, placement = "below" }: {
  label: string;
  keys?: string;
  children?: ReactElement;
  anchorRef?: RefObject<HTMLElement | null>;
  placement?: "below" | "end";
}) {
  const { t } = useTranslation("shell-home");
  const sequence = keys?.startsWith(`${goPrefix} `);
  return (
    <Tooltip placement={placement} anchorRef={anchorRef} content={
      <span className="oc-shortcut-label">
        {label}{" "}
        {keys?.replace("⌘", "⌘ ").split(" ").map((key, index) => (
          <Fragment key={index}>
            {sequence && index > 0 && t("shell.shortcutThen")}
            <kbd>{key}</kbd>
          </Fragment>
        ))}
      </span>
    }>
      {children}
    </Tooltip>
  );
}
