import { DropdownMenu, DropdownMenuItem } from "@astryxdesign/core/DropdownMenu";
import { Tab, type TabListProps, type TabProps } from "@astryxdesign/core/TabList";
import { Children, cloneElement, isValidElement, useLayoutEffect, useRef, useState, type ReactElement, type RefObject } from "react";
import { useTranslation } from "react-i18next";
import { isPlainLinkClick } from "../plainLinkClick";
import { formatCount, formatFigure } from "../format";
import type { AreaNavItem } from "./AreaNav";

/**
 * Tabs that do not fit their row fold into an "N more" menu, on a phone and beside an open panel alike. Folded tabs stay
 * measurable, so a new count, font or width can bring them back.
 */
export function usePhoneTabs(
  rowRef: RefObject<HTMLElement | null>,
  items: readonly AreaNavItem[],
  currentId: string,
  onSelect?: (id: string) => void,
  onActivate?: (href: string) => void,
) {
  const { t } = useTranslation("shell-home");
  const [hidden, setHidden] = useState<string[]>([]);
  /**
   * The widest the menu's button has been for this row's tabs. Its own words differ in width with the number it names,
   * so reserving only its present width folds a tab, narrows the button, unfolds the tab again, and never settles.
   */
  const menuRoom = useRef({ key: "", width: 0 });
  const ids = items.map(item => item.id).join("\n");
  /** The button's words without a count: they change with the language alone. */
  const menuWord = t("moreTabs", { value: "" });
  const folded = items.filter(item => item.id !== currentId && hidden.includes(item.id));

  useLayoutEffect(() => {
    const row = rowRef.current;
    if (!row) return;
    const strip = row.querySelector<HTMLElement>(".oc-area-nav-list, .astryx-tab-strip");
    if (!strip) return;
    const tabs = Array.from(strip.querySelectorAll<HTMLElement>("[data-tab-value]"));
    const more = row.querySelector<HTMLElement>(".oc-tabs-more");
    // Beside filters the tabs are only as wide as they need, so the room they may take is their whole row's.
    const room = row.closest<HTMLElement>(".oc-view-tabs") ?? row;
    const measure = () => {
      const style = getComputedStyle(strip);
      const available = room.getBoundingClientRect().width - parseFloat(style.paddingLeft) - parseFloat(style.paddingRight);
      const gap = parseFloat(style.columnGap);
      // Measure without wrapping even when a long current label has to share the row with the menu.
      strip.setAttribute("data-measuring", "");
      const sizes = tabs.map(tab => ({ id: tab.dataset.tabValue, width: tab.getBoundingClientRect().width }));
      strip.removeAttribute("data-measuring");
      const current = sizes.find(tab => tab.id === currentId) ?? sizes[0];
      if (!current) return;
      const next: string[] = [];
      if (sizes.reduce((sum, tab) => sum + tab.width + gap, -gap) > available) {
        // First reserve the current tab. Once mounted, the translated trigger supplies its actual width.
        const key = `${menuWord}\n${ids}`;
        if (menuRoom.current.key !== key) menuRoom.current = { key, width: 0 };
        if (more) menuRoom.current.width = Math.max(menuRoom.current.width, more.getBoundingClientRect().width);
        const menuWidth = more && menuRoom.current.width + parseFloat(getComputedStyle(row).columnGap);
        let free = menuWidth ? available - current.width - menuWidth : 0;
        for (const tab of sizes) {
          if (tab === current || !tab.id) continue;
          const cost = tab.width + gap;
          if (cost <= free) free -= cost;
          else next.push(tab.id);
        }
      }
      setHidden(previous => previous.join("\n") === next.join("\n") ? previous : next);
    };
    measure();
    const observer = new ResizeObserver(measure);
    observer.observe(row);
    observer.observe(room);
    if (more) observer.observe(more);
    tabs.forEach(tab => observer.observe(tab));
    return () => observer.disconnect();
  }, [rowRef, currentId, ids, menuWord, folded.length]);

  const menu = folded.length > 0 && (
    <div className="oc-tabs-more">
      <DropdownMenu button={{ label: t("moreTabs", { value: formatCount(folded.length) }), variant: "ghost" }} alignment="end">
        {folded.map(item => (
          <DropdownMenuItem
            key={item.id}
            label={item.label}
            href={item.href || undefined}
            endContent={formatFigure(item.endContent)}
            onClick={onSelect || onActivate ? event => {
              if (item.href && isPlainLinkClick(event)) onActivate?.(item.href);
              if (!onSelect) return;
              event.preventDefault();
              onSelect(item.id);
            } : undefined}
          />
        ))}
      </DropdownMenu>
    </div>
  );
  return { menu, isFolded: (id: string) => folded.some(item => item.id === id) };
}

export function PhoneTabList({ list }: { list: ReactElement<TabListProps> }) {
  const row = useRef<HTMLDivElement>(null);
  const { value, onChange, children } = list.props;
  const elements = Children.toArray(children);
  const tabs = elements.filter((child): child is ReactElement<TabProps> =>
    isValidElement(child) && child.type === Tab);
  const items = tabs.map(({ props }) => ({
    id: props.value, label: props.label, href: props.href ?? "", endContent: props.endContent,
  }));
  const { menu, isFolded } = usePhoneTabs(row, items, value, onChange);
  if (tabs.length !== elements.length) return list;
  return (
    <div ref={row} className="oc-phone-tabs">
      {cloneElement(list, { overflow: "visible" }, tabs.map(tab => isFolded(tab.props.value)
        ? cloneElement(tab, { className: "oc-folded-tab", "aria-disabled": true })
        : tab))}
      {menu}
    </div>
  );
}
