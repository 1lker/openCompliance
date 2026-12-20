import { Icon } from "@astryxdesign/core/Icon";
import { useLayoutEffect, useRef, useState, type ReactNode } from "react";
import { useIsNarrow } from "../breakpoints";
import { DetailTip } from "../DescriptionTip";

/** Minimum touch target for the help button on a phone (DESIGN.md §4.4). */
const PHONE_BUTTON_WIDTH = 44;

export type StatusSymbol = "complete" | "unchecked";

/**
 * Keep the normal badge unless the words force a second line. Only a static
 * title or a row of facts may gain a button. Never nest it inside a link.
 */
export function FittingStatus({ label, symbol, children }: {
  label: string;
  symbol: StatusSymbol;
  children: ReactNode;
}) {
  const narrow = useIsNarrow();
  const root = useRef<HTMLSpanElement>(null);
  const [compact, setCompact] = useState(false);

  useLayoutEffect(() => {
    const host = root.current;
    if (!narrow || !host) return;
    const line = host.closest<HTMLElement>(".oc-header-title-row, .oc-compact-meta, .oc-facts-line");
    if (!line || host.closest("button, a, label, [role=button], [role=link], [aria-hidden=true]")) {
      setCompact(false);
      return;
    }

    // Measure the full label even while showing the symbol, so replacing it
    // cannot make the next measurement alternate between the two forms.
    const measure = () => {
      const full = host.firstElementChild;
      if (!full || !line.clientWidth) return;
      const item = Array.from(line.children).find((child) => child.contains(host));
      if (!item) return;
      const style = getComputedStyle(line);
      const gap = parseFloat(style.columnGap) || 0;
      const siblings = Array.from(line.children).filter((child) => child !== item && child.getClientRects().length);
      const occupied = siblings.reduce((sum, child) => sum + child.getBoundingClientRect().width + gap, 0);
      const available = line.clientWidth - occupied;
      const width = full.getBoundingClientRect().width;
      const target = PHONE_BUTTON_WIDTH;
      setCompact(width > target && width > available && (available >= target || line.classList.contains("oc-header-title-row")));
    };
    const observer = new ResizeObserver(measure);
    observer.observe(line);
    if (host.firstElementChild) observer.observe(host.firstElementChild);
    measure();
    return () => observer.disconnect();
  }, [label, narrow]);

  if (!narrow) return <>{children}</>;
  return (
    <span className="oc-fitting-status" data-symbol={compact ? symbol : undefined} ref={root}>
      <span aria-hidden={compact || undefined}>{children}</span>
      {compact && (
        <DetailTip
          label={label}
          description={label}
          icon={symbol === "complete"
            ? <Icon icon="check" size="md" color="success" />
            : <Icon icon="oc:notRun" size="md" color="secondary" />}
        />
      )}
    </span>
  );
}
