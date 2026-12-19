/**
 * Each two-line summary has its own grid. Share the widest translated status and action
 * within one list, including the action track on rows without an action. The slots align
 * to the start of their tracks so resizing the tracks does not resize the measured labels.
 */
function slotRef(property: string) {
  const lists = new WeakMap<Element, { widths: Map<Element, number>; observer: ResizeObserver }>();

  return (slot: HTMLSpanElement | null) => {
    const list = slot?.closest<HTMLElement>("tbody, .oc-rows, .oc-divider-rows");
    if (!slot || !list || typeof ResizeObserver === "undefined") return;
    const update = (widths: Map<Element, number>) => {
      const width = Math.max(0, ...widths.values());
      if (width) list.style.setProperty(property, `calc(${width}px + var(--spacing-2))`);
      else list.style.removeProperty(property);
    };
    let group = lists.get(list);
    if (!group) {
      const widths = new Map<Element, number>();
      const observer = new ResizeObserver((entries) => {
        for (const entry of entries) {
          if (widths.has(entry.target)) widths.set(entry.target, entry.borderBoxSize[0]?.inlineSize ?? entry.contentRect.width);
        }
        update(widths);
      });
      group = { widths, observer };
      lists.set(list, group);
    }
    const { widths, observer } = group;
    widths.set(slot, 0);
    observer.observe(slot);
    return () => {
      observer.unobserve(slot);
      widths.delete(slot);
      update(widths);
      if (!widths.size) lists.delete(list);
    };
  };
}

export const alignRowStatus = slotRef("--oc-row-status-track");
export const alignRowAction = slotRef("--oc-row-action-track");
