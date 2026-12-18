import { DropdownMenu, DropdownMenuItem } from "@astryxdesign/core/DropdownMenu";
import { Tab, type TabListProps, type TabProps } from "@astryxdesign/core/TabList";
import { Children, cloneElement, isValidElement, useLayoutEffect, useRef, useState, type ReactElement, type RefObject } from "react";
import { useTranslation } from "react-i18next";
import { useIsNarrow } from "../breakpoints";
import { formatCount, formatFigure } from "../format";
import type { AreaNavItem } from "./AreaNav";

/** Leave folded tabs measurable so a new count, font or viewport can bring them back. */
export function usePhoneTabs(
  rowRef: RefObject<HTMLElement | null>,
  items: readonly AreaNavItem[],
  currentId: string,
  onSelect?: (id: string) => void,
) {
  const { t } = useTranslation("shell-home");
  const narrow = useIsNarrow();
  const [hidden, setHidden] = useState<string[]>([]);
  const ids = items.map(item => item.id).join("\n");
  const folded = items.filter(item => narrow && item.id !== currentId && hidden.includes(item.id));

  useLayoutEffect(() => {
    const row = rowRef.current;
    if (!row || !narrow) return;
    const strip = row.querySelector<HTMLElement>(".oc-area-nav-list, .astryx-tab-strip");
    if (!strip) return;
    const tabs = Array.from(strip.querySelectorAll<HTMLElement>("[data-tab-value]"));
    const more = row.querySelector<HTMLElement>(".oc-tabs-more");
    const measure = () => {
      const style = getComputedStyle(strip);
      const available = row.getBoundingClientRect().width - parseFloat(style.paddingLeft) - parseFloat(style.paddingRight);
      const gap = parseFloat(style.columnGap);
      const widths = tabs.map(tab => tab.getBoundingClientRect().width);
      const current = Math.max(0, tabs.findIndex(tab => tab.dataset.tabValue === currentId));
      const next: string[] = [];
      if (widths.reduce((sum, width) => sum + width + gap, -gap) > available) {
        // First reserve the current tab. Once mounted, the translated trigger supplies its actual width.
        let free = more ? available - widths[current] - more.getBoundingClientRect().width - parseFloat(getComputedStyle(row).columnGap) : 0;
        tabs.forEach((tab, index) => {
          if (index === current) return;
          const cost = widths[index] + gap;
          if (cost <= free) free -= cost;
          else next.push(tab.dataset.tabValue!);
        });
      }
      setHidden(previous => previous.join("\n") === next.join("\n") ? previous : next);
    };
    measure();
    const observer = new ResizeObserver(measure);
    observer.observe(row);
    if (more) observer.observe(more);
    tabs.forEach(tab => observer.observe(tab));
    return () => observer.disconnect();
  }, [rowRef, narrow, currentId, ids, folded.length]);

  const menu = folded.length > 0 && (
    <div className="oc-tabs-more">
      <DropdownMenu button={{ label: t("moreTabs", { value: formatCount(folded.length) }), variant: "ghost" }} alignment="end">
        {folded.map(item => (
          <DropdownMenuItem
            key={item.id}
            label={item.label}
            href={item.href || undefined}
            endContent={formatFigure(item.endContent)}
            onClick={onSelect ? event => {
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
  const tabs = Children.toArray(children).filter((child): child is ReactElement<TabProps> =>
    isValidElement(child) && child.type === Tab);
  const items = tabs.map(({ props }) => ({
    id: props.value, label: props.label, href: props.href ?? "", endContent: props.endContent,
  }));
  const { menu, isFolded } = usePhoneTabs(row, items, value, onChange);
  return (
    <div ref={row} className="oc-phone-tabs">
      {cloneElement(list, { overflow: "visible" }, tabs.map(tab => isFolded(tab.props.value)
        ? cloneElement(tab, { className: "oc-folded-tab", "aria-disabled": true })
        : tab))}
      {menu}
    </div>
  );
}
