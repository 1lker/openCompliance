import { ContextMenu } from "@astryxdesign/core/ContextMenu";
import { MoreMenu, type MoreMenuProps } from "@astryxdesign/core/MoreMenu";
import { withDestructiveLast } from "./menuOrder";
import { hasActiveTextSelection, INTERACTIVE_ROW_TARGET } from "./rowClick";

// Astryx consumes contextmenu before calling its own onContextMenu prop. Forward
// only eligible events from the whole row, including the table cell's padding.
function bindRowMenu(anchor: HTMLElement | null) {
  const row = anchor?.closest("tr");
  if (!anchor || !row) return;
  const open = (event: MouseEvent) => {
    if (event.defaultPrevented || hasActiveTextSelection()) return;
    const target = event.target;
    if (!(target instanceof Element) || target.closest(INTERACTIVE_ROW_TARGET) || target === anchor) return;
    event.preventDefault();
    anchor.dispatchEvent(new MouseEvent("contextmenu", {
      bubbles: true, cancelable: true, clientX: event.clientX, clientY: event.clientY,
    }));
  };
  row.addEventListener("contextmenu", open);
  return () => row.removeEventListener("contextmenu", open);
}

export function RegisterRowMenu({ label, items, isDisabled }: Pick<MoreMenuProps, "label" | "items" | "isDisabled">) {
  const ordered = withDestructiveLast(items);
  return (
    <>
      <MoreMenu label={label} alignment="end" items={ordered} isDisabled={isDisabled} />
      {!isDisabled && (
        <ContextMenu ref={bindRowMenu} data-oc-row-context="true" label={label} items={ordered} menuWidth="max-content">
          {null}
        </ContextMenu>
      )}
    </>
  );
}
