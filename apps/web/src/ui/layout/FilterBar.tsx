import { Button } from "@astryxdesign/core/Button";
import { Icon } from "@astryxdesign/core/Icon";
import {
  MultiSelector,
  type MultiSelectorProps,
  type MultiSelectorSelectedItem,
} from "@astryxdesign/core/MultiSelector";
import { Popover } from "@astryxdesign/core/Popover";
import { Selector, type SelectorProps } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import {
  Children,
  cloneElement,
  createContext,
  Fragment,
  isValidElement,
  useCallback,
  useContext,
  useEffect,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type ReactElement,
  type ReactNode,
} from "react";
import { useIsNarrow } from "../breakpoints";
import "../ui.css";
import "./page.css";

const InsideFilterBarContext = createContext(false);
const DEFAULT_FILTER_WIDTH = 120;
const INITIAL_OVERFLOW_BUTTON_WIDTH = 88;

/**
 * Default trigger label for filter-bar `MultiSelector` controls: show the chosen option's own label when
 * one option is selected ("Open"), and the compact count when multiple options are checked ("2 selected").
 */
export function formatMultiFilterValue(items: readonly MultiSelectorSelectedItem[]): string {
  return items.length === 1 ? (items[0]?.label ?? "1 selected") : `${items.length} selected`;
}

function flattenChildren(nodes: ReactNode): ReactNode[] {
  const result: ReactNode[] = [];
  Children.forEach(nodes, (child) => {
    if (child === null || child === undefined || typeof child === "boolean" || child === "") return;
    if (isValidElement<{ children?: ReactNode }>(child) && child.type === Fragment) {
      result.push(...flattenChildren(child.props.children));
    } else {
      result.push(child);
    }
  });
  return result;
}

function isSortSelector(node: ReactNode): node is ReactElement<SelectorProps> {
  if (!isValidElement(node) || node.type !== Selector) return false;
  const label = (node.props as SelectorProps).label;
  return typeof label === "string" && /^sort\b/i.test(label.trim());
}

function isOverflowableFilter(node: ReactNode): node is ReactElement<SelectorProps | MultiSelectorProps> {
  if (!isValidElement(node)) return false;
  if (node.type === Selector) return !isSortSelector(node);
  return node.type === MultiSelector;
}

function isFilterActive(node: ReactElement<SelectorProps | MultiSelectorProps>): boolean {
  if (node.type === Selector) {
    const value = (node.props as SelectorProps).value;
    return value !== null && value !== undefined && value !== "";
  }
  const value = (node.props as MultiSelectorProps).value;
  return Array.isArray(value) && value.length > 0;
}

function enhanceToolbarControl(child: ReactNode): ReactNode {
  if (!isValidElement(child)) return child;
  if (child.type === Fragment) {
    const fragmentProps = child.props as { children?: ReactNode };
    return cloneElement(child, undefined, Children.map(fragmentProps.children, enhanceToolbarControl));
  }
  if (child.type === Selector) {
    const props = child.props as SelectorProps;
    if (props.variant === undefined) {
      return cloneElement(child as ReactElement<SelectorProps>, {
        variant: "ghost",
      });
    }
  }
  if (child.type === MultiSelector) {
    const props = child.props as MultiSelectorProps;
    const patch: Partial<MultiSelectorProps> = {};
    if (props.variant === undefined) {
      patch.variant = "ghost";
    }
    if (props.formatValue === undefined && (props.triggerDisplay === undefined || props.triggerDisplay === "count")) {
      patch.formatValue = formatMultiFilterValue;
    }
    if (Object.keys(patch).length > 0) {
      return cloneElement(child as ReactElement<MultiSelectorProps>, patch);
    }
  }
  return child;
}

function enhancePopoverFilter(child: ReactElement<SelectorProps | MultiSelectorProps>): ReactNode {
  if (child.type === Selector) {
    return cloneElement(child as ReactElement<SelectorProps>, {
      isLabelHidden: false,
      isOptional: false,
      width: "100%",
    });
  }
  const props = child.props as MultiSelectorProps;
  const patch: Partial<MultiSelectorProps> = {
    isLabelHidden: false,
    width: "100%",
  };
  if (props.formatValue === undefined && (props.triggerDisplay === undefined || props.triggerDisplay === "count")) {
    patch.formatValue = formatMultiFilterValue;
  }
  return cloneElement(child as ReactElement<MultiSelectorProps>, patch);
}

function filterSignature(items: readonly ReactElement<SelectorProps | MultiSelectorProps>[]): string {
  return items.map((item, idx) => {
    const props = item.props as { label?: string; value?: unknown; placeholder?: string };
    const valueStr = Array.isArray(props.value) ? props.value.join(",") : String(props.value ?? "");
    return `${idx}:${props.label ?? ""}:${props.placeholder ?? ""}:${valueStr}`;
  }).join("|");
}

export type FilterBarProps = {
  /** Accessible name for `role="search"`. */
  label?: string;
  /** Result count text shown at the trailing end (for example `Showing 30 controls`). */
  count?: ReactNode;
  /** Optional trailing controls kept beside the count text. */
  endContent?: ReactNode;
  children?: ReactNode;
};

/**
 * Register filter row (LAYOUT-SPEC §1, §2 and §3, DESIGN 5.1, R4):
 * - At desktop widths (`>= 40rem`), keeps search, fitting quiet filters, an optional `"Filters"`
 *   overflow popover for any remaining filters, a quiet trailing sort control, and a non-wrapping
 *   muted result count on one single row.
 * - Below `40rem` (or when nested inside another `FilterBar`), renders stacked controls directly.
 */
export function FilterBar({ label, count, endContent, children }: FilterBarProps) {
  const narrow = useIsNarrow();
  const insideFilterBar = useContext(InsideFilterBarContext);

  const countNode = count !== undefined && count !== null && count !== false ? (
    typeof count === "string" || typeof count === "number"
      ? <Text type="supporting" color="secondary" role="status" hasTabularNumbers>{count}</Text>
      : count
  ) : null;

  const { leadingItems, filterItems, sortItems, trailingItems } = useMemo(() => {
    const flat = flattenChildren(children);
    const leading: ReactNode[] = [];
    const filters: ReactElement<SelectorProps | MultiSelectorProps>[] = [];
    const sorts: ReactElement<SelectorProps>[] = [];
    const trailing: ReactNode[] = [];
    let seenFilter = false;
    for (const item of flat) {
      if (isSortSelector(item)) {
        sorts.push(item);
      } else if (isOverflowableFilter(item)) {
        seenFilter = true;
        filters.push(item);
      } else if (!seenFilter) {
        leading.push(item);
      } else {
        trailing.push(item);
      }
    }
    return {
      leadingItems: leading,
      filterItems: filters,
      sortItems: sorts,
      trailingItems: trailing,
    };
  }, [children]);

  const manageOverflow = !narrow && !insideFilterBar && (filterItems.length > 0 || sortItems.length > 0);
  const [visibleFilterCount, setVisibleFilterCount] = useState<number>(filterItems.length);
  const [filtersOpen, setFiltersOpen] = useState(false);

  const barRef = useRef<HTMLDivElement>(null);
  const controlsRef = useRef<HTMLDivElement>(null);
  const endRef = useRef<HTMLDivElement>(null);
  const overflowBtnRef = useRef<HTMLDivElement>(null);
  const filterWidthsRef = useRef<number[]>([]);
  const overflowBtnWidthRef = useRef<number>(INITIAL_OVERFLOW_BUTTON_WIDTH);

  const sig = filterSignature(filterItems);
  const effectiveVisibleCount = manageOverflow
    ? Math.min(visibleFilterCount, filterItems.length)
    : filterItems.length;
  const visibleFilters = filterItems.slice(0, effectiveVisibleCount);
  const overflowFilters = filterItems.slice(effectiveVisibleCount);
  const activeOverflowCount = overflowFilters.filter(isFilterActive).length;

  useEffect(() => {
    if (overflowFilters.length === 0 && filtersOpen) {
      setFiltersOpen(false);
    }
  }, [overflowFilters.length, filtersOpen]);

  const recomputeOverflow = useCallback(() => {
    if (!manageOverflow) return;
    const bar = barRef.current;
    const controls = controlsRef.current;
    if (!bar || !controls) return;
    const availableWidth = bar.clientWidth;
    if (availableWidth <= 0) return;

    const barStyle = getComputedStyle(bar);
    const controlsStyle = getComputedStyle(controls);
    const barGap = Number.parseFloat(barStyle.columnGap) || 12;
    const controlsGap = Number.parseFloat(controlsStyle.columnGap) || 8;

    const leadingWidths: number[] = [];
    const trailingWidths: number[] = [];

    for (const child of Array.from(controls.children)) {
      if (!(child instanceof HTMLElement)) continue;
      const slot = child.dataset.ocFilterSlot;
      const rectWidth = Math.ceil(child.getBoundingClientRect().width);
      if (slot === "leading") {
        leadingWidths.push(rectWidth);
      } else if (slot === "trailing") {
        trailingWidths.push(rectWidth);
      } else if (slot === "filter") {
        const index = Number(child.dataset.ocFilterIndex);
        if (Number.isInteger(index) && index >= 0) {
          filterWidthsRef.current[index] = rectWidth;
        }
      }
    }

    if (overflowBtnRef.current) {
      const measuredBtn = Math.ceil(overflowBtnRef.current.getBoundingClientRect().width);
      if (measuredBtn > 0) overflowBtnWidthRef.current = measuredBtn;
    }

    const endWidth = endRef.current ? Math.ceil(endRef.current.scrollWidth) : 0;
    const endTotal = endWidth > 0 ? endWidth + barGap : 0;
    const leadingTotal = leadingWidths.reduce((sum, w) => sum + w, 0);
    const trailingTotal = trailingWidths.reduce((sum, w) => sum + w, 0);
    const fixedControlCount = leadingWidths.length + trailingWidths.length;

    const totalWidthFor = (shownFilters: number, hasOverflowBtn: boolean): number => {
      let width = leadingTotal + trailingTotal + endTotal;
      for (let i = 0; i < shownFilters; i += 1) {
        width += filterWidthsRef.current[i] ?? DEFAULT_FILTER_WIDTH;
      }
      if (hasOverflowBtn) {
        width += overflowBtnWidthRef.current;
      }
      const controlCount = fixedControlCount + shownFilters + (hasOverflowBtn ? 1 : 0);
      if (controlCount > 1) {
        width += (controlCount - 1) * controlsGap;
      }
      return width;
    };

    const filterCount = filterItems.length;
    let nextVisible = filterCount;
    if (filterCount > 0 && totalWidthFor(filterCount, false) > availableWidth) {
      nextVisible = 0;
      for (let k = filterCount - 1; k >= 0; k -= 1) {
        if (totalWidthFor(k, true) <= availableWidth) {
          nextVisible = k;
          break;
        }
      }
    }

    setVisibleFilterCount((previous) => (previous === nextVisible ? previous : nextVisible));
  }, [manageOverflow, filterItems.length]);

  useLayoutEffect(() => {
    if (!manageOverflow) {
      setVisibleFilterCount(filterItems.length);
      return;
    }
    filterWidthsRef.current.length = filterItems.length;
    recomputeOverflow();
  }, [manageOverflow, filterItems.length, sig, leadingItems.length, trailingItems.length, sortItems.length, count, endContent, recomputeOverflow]);

  useEffect(() => {
    if (!manageOverflow) return;
    const bar = barRef.current;
    if (!bar || typeof ResizeObserver === "undefined") return;
    const observer = new ResizeObserver(() => {
      recomputeOverflow();
    });
    observer.observe(bar);
    if (endRef.current) observer.observe(endRef.current);
    return () => observer.disconnect();
  }, [manageOverflow, recomputeOverflow]);

  if (!manageOverflow) {
    return (
      <InsideFilterBarContext.Provider value={true}>
        <div role={label ? "search" : undefined} aria-label={label} className="oc-filter-bar">
          <div className="oc-filter-bar-controls">
            {Children.map(children, enhanceToolbarControl)}
          </div>
          {(countNode || endContent) && (
            <div className="oc-filter-bar-end">
              {countNode}
              {endContent}
            </div>
          )}
        </div>
      </InsideFilterBarContext.Provider>
    );
  }

  const hasEnd = sortItems.length > 0 || Boolean(countNode) || Boolean(endContent);

  return (
    <InsideFilterBarContext.Provider value={true}>
      <div
        ref={barRef}
        role={label ? "search" : undefined}
        aria-label={label}
        className="oc-filter-bar"
        data-overflow-managed="true"
      >
        <div ref={controlsRef} className="oc-filter-bar-controls">
          {leadingItems.map((item, index) => (
            <div
              key={isValidElement(item) && item.key != null ? item.key : `lead-${index}`}
              className="oc-filter-bar-item"
              data-oc-filter-slot="leading"
            >
              {enhanceToolbarControl(item)}
            </div>
          ))}
          {visibleFilters.map((item, index) => (
            <div
              key={item.key ?? `filter-${index}`}
              className="oc-filter-bar-item"
              data-oc-filter-slot="filter"
              data-oc-filter-index={index}
            >
              {enhanceToolbarControl(item)}
            </div>
          ))}
          {overflowFilters.length > 0 && (
            <div ref={overflowBtnRef} className="oc-filter-bar-item" data-oc-filter-slot="overflow">
              <Popover
                label="More filters"
                isOpen={filtersOpen}
                onOpenChange={setFiltersOpen}
                isModal={false}
                placement="below"
                alignment="start"
                padding={4}
                content={(
                  <div className="oc-filter-popover">
                    <VStack gap={3}>
                      {overflowFilters.map((filter, index) => (
                        <Fragment key={filter.key ?? `overflow-${index}`}>
                          {enhancePopoverFilter(filter)}
                        </Fragment>
                      ))}
                    </VStack>
                  </div>
                )}
              >
                <Button
                  label={activeOverflowCount > 0 ? `Filters (${activeOverflowCount})` : "Filters"}
                  variant="ghost"
                  className="oc-filter-overflow-trigger"
                  data-active={activeOverflowCount > 0 ? "true" : undefined}
                  endContent={<Icon icon="chevronDown" size="sm" />}
                />
              </Popover>
            </div>
          )}
          {trailingItems.map((item, index) => (
            <div
              key={isValidElement(item) && item.key != null ? item.key : `trail-${index}`}
              className="oc-filter-bar-item"
              data-oc-filter-slot="trailing"
            >
              {enhanceToolbarControl(item)}
            </div>
          ))}
        </div>
        {hasEnd && (
          <div ref={endRef} className="oc-filter-bar-end">
            {sortItems.map((item, index) => (
              <div
                key={item.key ?? `sort-${index}`}
                className="oc-filter-bar-item"
              >
                {enhanceToolbarControl(item)}
              </div>
            ))}
            {countNode}
            {endContent}
          </div>
        )}
      </div>
    </InsideFilterBarContext.Provider>
  );
}
