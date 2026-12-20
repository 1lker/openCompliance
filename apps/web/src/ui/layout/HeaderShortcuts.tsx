import { useEffect, useState, type RefObject } from "react";
import { ShortcutTooltip } from "../ShortcutTooltip";
import { listShortcuts, pageTabKeys } from "../shortcuts";

const createKey = listShortcuts.find(({ action }) => action === "create")?.keys[0].toUpperCase();

type Hint = { anchor: HTMLElement; label: string; keys: string };

// Keep the tab strip's direct children and the header's portalled actions intact.
export function HeaderShortcuts({ header, actions }: { header: RefObject<HTMLElement | null>; actions?: HTMLElement | null }) {
  const [hints, setHints] = useState<Hint[]>([]);
  useEffect(() => {
    const root = header.current;
    if (!root) return;
    const refresh = () => {
      const next: Hint[] = [];
      const add = (anchor: HTMLElement, keys: string) => {
        const label = anchor.getAttribute("aria-label") || anchor.textContent.trim();
        next.push({ anchor, label, keys });
      };
      root.querySelectorAll<HTMLElement>(pageTabSelector).forEach((tab, index) => {
        if (pageTabKeys[index]) add(tab, pageTabKeys[index]);
      });
      const create = (actions ?? root).querySelector<HTMLElement>('[data-create-action="true"]');
      if (create && createKey) add(create, createKey);
      setHints(next);
    };
    refresh();
    const observer = new MutationObserver(refresh);
    const options = { childList: true, subtree: true, characterData: true };
    observer.observe(root, options);
    if (actions) observer.observe(actions, options);
    return () => observer.disconnect();
  }, [header, actions]);
  return hints.map(({ anchor, label, keys }) => (
    <ShortcutTooltip key={keys} anchorRef={{ current: anchor }} label={label} keys={keys} />
  ));
}

export const pageTabSelector = '.oc-page-tabs :is([role="tab"], [data-tab-value]), .oc-view-tabs [data-tab-value]';
