import { translate } from "../../i18n/controlsFrameworks";
import { formatCount } from "../format";
import { Button } from "@astryxdesign/core/Button";
import { Icon } from "@astryxdesign/core/Icon";
import {
  MultiSelector,
  type MultiSelectorProps,
  type MultiSelectorSelectedItem,
} from "@astryxdesign/core/MultiSelector";
import { Popover } from "@astryxdesign/core/Popover";
import { SegmentedControl } from "@astryxdesign/core/SegmentedControl";
import { Selector, type SelectorOptionType, type SelectorProps } from "@astryxdesign/core/Selector";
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
import { DateField, type DateFieldProps } from "../DateField";
import { PowerSearch } from "@astryxdesign/core/PowerSearch";
import type { PowerSearchConfig, PowerSearchField, PowerSearchFilter } from "@astryxdesign/core/PowerSearch";
import { TextInput } from "@astryxdesign/core/TextInput";
import { Token } from "@astryxdesign/core/Token";
import { DateRangeFilter, dateRangeText, type DateRangeFilterProps } from "./DateRangeFilter";
import { formatFigure } from "../format";
import "../ui.css";
import "./page.css";

const InsideFilterBarContext = createContext(false);
const DEFAULT_FILTER_WIDTH = 120;
const INITIAL_OVERFLOW_BUTTON_WIDTH = 88;
/** Below 600 px (for example, SplitView list panes), wrap filters naturally rather than collapsing into a Filters popover. */
const NARROW_PANE_THRESHOLD_PX = 600;

/* PROTOTYPE: which filter bar direction to draw: a (chips + date chip), b (Filters button + applied chips),
 * c (two rows), d (one search field with filter tokens). Chosen with ?fbar=<letter>, kept for the tab. */
type FilterBarVariant = "a" | "b" | "c" | "d";
const VARIANT: FilterBarVariant = (() => {
  try {
    const asked = new URLSearchParams(window.location.search).get("fbar");
    if (asked) window.localStorage.setItem("oc-fbar", asked);
    const kept = window.localStorage.getItem("oc-fbar");
    return kept === "b" || kept === "c" || kept === "d" ? kept : "a";
  } catch {
    return "a";
  }
})();

function isDateRange(node: ReactNode): node is ReactElement<DateRangeFilterProps> {
  return isValidElement(node) && node.type === DateRangeFilter;
}

/**
 * Default trigger label for filter-bar `MultiSelector` controls: show the chosen option's own label when
 * one option is selected ("Open"), and the compact count when multiple options are checked ("2 selected").
 */
export function formatMultiFilterValue(items: readonly MultiSelectorSelectedItem[]): string {
  return items.length === 1 ? (items[0]?.label ?? translate("selectionTotal", { value: formatCount(1) })) : translate("selectionTotal", { value: formatCount(items.length) });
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

/**
 * Filter-bar selector props: extends Astryx `SelectorProps` with an explicit `defaultValue`
 * representing the resting, unfiltered state of a non-clearable selector (for example `"active"`
 * or `"all"`). `FilterBar` counts the filter as active only when `value` differs from `defaultValue`.
 *
 * `isScope` marks a context picker that has no unfiltered state (for example a version or a
 * distribution round): it stays inline, never folds into the `"Filters"` popover and never counts.
 */
export type FilterSelectorProps<T extends SelectorOptionType = SelectorOptionType> = SelectorProps<T> & {
  defaultValue?: string;
  isScope?: boolean;
};

/**
 * Shared filter-bar wrapper around Astryx `Selector` that accepts a resting `defaultValue` so
 * `FilterBar`'s `"Filters (N)"` overflow badge ignores non-clearable sentinel defaults.
 */
export function FilterSelector<T extends SelectorOptionType = SelectorOptionType>({
  defaultValue: _defaultValue,
  isScope: _isScope,
  ...props
}: FilterSelectorProps<T>) {
  return <Selector {...(props as SelectorProps<T>)} />;
}

function isSelectorElement(node: ReactNode): node is ReactElement<FilterSelectorProps> {
  return isValidElement(node) && (node.type === Selector || node.type === FilterSelector);
}

function isSortSelector(node: ReactNode): node is ReactElement<FilterSelectorProps> {
  if (!isSelectorElement(node)) return false;
  const label = node.props.label;
  return typeof label === "string" && /^sort\b/i.test(label.trim());
}

/**
 * Scope items choose what the list is about rather than narrowing it: every `SegmentedControl`
 * (all of its options are already visible) and any `FilterSelector` marked `isScope`.
 */
function isScopeItem(node: ReactNode): boolean {
  if (!isValidElement(node)) return false;
  if (node.type === SegmentedControl) return true;
  return isSelectorElement(node) && Boolean(node.props.isScope);
}

function isDirectFilter(node: ReactNode): node is ReactElement<FilterSelectorProps | MultiSelectorProps> {
  if (!isValidElement(node)) return false;
  if (isSelectorElement(node)) return !isSortSelector(node);
  return node.type === MultiSelector || node.type === DateRangeFilter;
}

function isTrailingActionButton(node: ReactNode): boolean {
  return isValidElement(node) && node.type === Button;
}

function isHiddenLabelGhostControl(node: ReactNode): boolean {
  if (!isValidElement(node)) return false;
  if (isSelectorElement(node)) {
    const props = node.props;
    return (props.variant === undefined || props.variant === "ghost") && Boolean(props.isLabelHidden);
  }
  if (node.type === MultiSelector) {
    const props = node.props as MultiSelectorProps;
    return (props.variant === undefined || props.variant === "ghost") && Boolean(props.isLabelHidden);
  }
  return false;
}

function appendClassName(existing: string | undefined, extra: string): string {
  return existing ? `${existing} ${extra}` : extra;
}

function countActiveValues(node: ReactNode): number {
  if (!isValidElement(node)) return 0;
  if (isDateRange(node)) return node.props.from || node.props.to ? 1 : 0;
  if (isSelectorElement(node)) {
    const { value, defaultValue } = node.props;
    if (value === null || value === undefined || value === "") return 0;
    if (defaultValue !== undefined) {
      return value === defaultValue ? 0 : 1;
    }
    return 1;
  }
  if (node.type === MultiSelector) {
    const value = (node.props as MultiSelectorProps).value;
    return Array.isArray(value) && value.length > 0 ? 1 : 0;
  }
  const props = node.props as { value?: unknown; defaultValue?: unknown; children?: ReactNode };
  if (typeof props.value === "string") {
    if (props.defaultValue !== undefined) {
      return props.value === props.defaultValue ? 0 : 1;
    }
    return props.value.trim() !== "" ? 1 : 0;
  }
  if (Array.isArray(props.value)) {
    return props.value.length > 0 ? 1 : 0;
  }
  let total = 0;
  Children.forEach(props.children, (child) => {
    total += countActiveValues(child);
  });
  return total;
}

/**
 * The button a facet filter draws in the toolbar (tables spec): the row's one control shape, a solid hairline like the
 * search and the sort, whose label is the facet ("Owner") before a chevron. With nothing chosen its ink is secondary;
 * once it narrows the list its ink is primary, its fill tinted, it names the facet before the value
 * ("Owner  Priya Shah") and a clear button takes the chevron's place. The facet is drawn by CSS from `data-oc-facet`,
 * so the control's text (what a screen reader and a test read) stays the value.
 */
function chipClassName(existing: string | undefined, isActive: boolean, isClearable: boolean): string {
  const names = ["oc-filter-ghost-control", "oc-filter-chip"];
  // A clearable chip shows its chevron while empty and a clear button once set; a valued one always keeps the chevron.
  names.push(isClearable ? "oc-filter-chip-clearable" : "oc-filter-chip-valued");
  if (isActive) names.push("oc-filter-chip-active");
  return appendClassName(existing, names.join(" "));
}

function facetValue(facet: string) {
  return (option: { label?: string; value: string }) => (
    <span className="oc-filter-chip-value" data-oc-facet={facet}>{option.label ?? option.value}</span>
  );
}

function enhanceToolbarControl(child: ReactNode): ReactNode {
  if (!isValidElement(child)) return child;
  if (isDateRange(child)) {
    const isActive = countActiveValues(child) > 0;
    return cloneElement(child, { controlClassName: `oc-filter-date-chip${isActive ? " oc-filter-date-chip-active" : ""}` });
  }
  if (child.type === Fragment) {
    const fragmentProps = child.props as { children?: ReactNode };
    return cloneElement(child, undefined, Children.map(fragmentProps.children, enhanceToolbarControl));
  }
  if (isSelectorElement(child)) {
    const props = child.props;
    const isGhost = props.variant === undefined || props.variant === "ghost";
    const patch: Partial<FilterSelectorProps> = {};
    if (props.variant === undefined) {
      patch.variant = "ghost";
    }
    if (isGhost && isHiddenLabelGhostControl(child) && !isSortSelector(child)) {
      // A facet filter: a clearable one reads as an empty chip until something is chosen; one with a resting value
      // (`defaultValue`) or a scope picker always shows its value, as a chip that is tinted only off its rest.
      const isActive = countActiveValues(child) > 0 && !props.isScope;
      const isClearable = props.defaultValue === undefined && !props.isScope;
      patch.controlClassName = chipClassName(props.controlClassName, isActive, isClearable);
      if (isActive && isClearable && props.renderValue === undefined) patch.renderValue = facetValue(props.label);
    } else if (isGhost) {
      patch.controlClassName = appendClassName(props.controlClassName, "oc-filter-ghost-control");
    }
    if (Object.keys(patch).length > 0) {
      return cloneElement(child, patch);
    }
  }
  if (child.type === MultiSelector) {
    const props = child.props as MultiSelectorProps;
    const isGhost = props.variant === undefined || props.variant === "ghost";
    const patch: Partial<MultiSelectorProps> = {};
    if (props.variant === undefined) {
      patch.variant = "ghost";
    }
    const usesCountDisplay = props.triggerDisplay === undefined || props.triggerDisplay === "count";
    if (isGhost && isHiddenLabelGhostControl(child)) {
      const isActive = countActiveValues(child) > 0;
      patch.controlClassName = chipClassName(props.controlClassName, isActive, true);
      // As a `Selector` chip does: the facet before the value ("Owner | Priya Shah"). Drawn in the start slot and
      // hidden from the accessibility tree, so the control's text stays the value and its name stays the label.
      if (isActive && props.startIcon === undefined && typeof props.label === "string") {
        patch.startIcon = <span className="oc-filter-chip-facet" aria-hidden="true">{props.label}</span>;
      }
    } else if (isGhost) {
      patch.controlClassName = appendClassName(props.controlClassName, "oc-filter-ghost-control");
    }
    if (props.formatValue === undefined && usesCountDisplay) {
      patch.formatValue = formatMultiFilterValue;
    }
    if (Object.keys(patch).length > 0) {
      return cloneElement(child as ReactElement<MultiSelectorProps>, patch);
    }
  }
  return child;
}

function enhancePopoverFilter(child: ReactNode): ReactNode {
  if (!isValidElement(child)) return child;
  if (isDateRange(child)) return cloneElement(child, { isLabelHidden: false, width: "100%" });
  if (isSelectorElement(child)) {
    return cloneElement(child, {
      isLabelHidden: false,
      isOptional: false,
      width: "100%",
    });
  }
  if (child.type === MultiSelector) {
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
  if (child.type === DateField) {
    // Folded into the popover a date field names itself like the selectors do; its default placeholder
    // replaces the one that stood in for the label in the toolbar.
    return cloneElement(child as ReactElement<DateFieldProps>, { isLabelHidden: false, placeholder: undefined });
  }
  // A screen's own filter field (a search-as-you-type record picker) that hides its label in the toolbar names itself
  // in the popover like the selectors do.
  if ((child.props as { isLabelHidden?: boolean }).isLabelHidden === true) {
    return cloneElement(child as ReactElement<{ isLabelHidden?: boolean }>, { isLabelHidden: false });
  }
  return child;
}

function filterSignature(items: readonly ReactNode[]): string {
  return items.map((item, idx) => {
    if (!isValidElement(item)) return `${idx}:raw`;
    const props = item.props as { label?: string; value?: unknown; placeholder?: string };
    const valueStr = Array.isArray(props.value) ? props.value.join(",") : String(props.value ?? "");
    return `${idx}:${props.label ?? ""}:${props.placeholder ?? ""}:${valueStr}`;
  }).join("|");
}

/** The label of the option whose value is `value`, among plain strings, `{ value, label }` options and sections of them. */
function optionLabel(options: unknown, value: string): string | null {
  if (!Array.isArray(options)) return null;
  for (const option of options) {
    if (typeof option === "string") {
      if (option === value) return option;
      continue;
    }
    if (option === null || typeof option !== "object") continue;
    const entry = option as { value?: unknown; label?: unknown; options?: unknown };
    // An option without a text label has no name to show: never its raw value (an ID or a slug).
    if (entry.value === value) return typeof entry.label === "string" ? entry.label : null;
    const nested = optionLabel(entry.options, value);
    if (nested !== null) return nested;
  }
  return null;
}

/**
 * When exactly one of the folded filters narrows the list and it is a selector with one chosen option, its facet and
 * value ("Result: Failed"), so the folded button names the filter as the wide row's chip does; otherwise null. Scope
 * items (a `SegmentedControl`, an `isScope` picker) are not filters, as in `FilterBar`'s own count. The value is the
 * text the wide chip shows: a `MultiSelector`'s own `formatValue` where the screen passes one (an option label may
 * carry a total the chip leaves out).
 */
function singleActiveFilterName(filters: readonly ReactNode[]): string | null {
  let name: string | null = null;
  let active = 0;
  for (const filter of filters) {
    if (isScopeItem(filter)) continue;
    const count = countActiveValues(filter);
    if (count === 0) continue;
    active += count;
    if (active > 1 || !isValidElement(filter)) return null;
    const isMulti = filter.type === MultiSelector;
    if (!isSelectorElement(filter) && !isMulti) return null;
    const props = filter.props as { label?: unknown; value?: unknown; options?: unknown; renderValue?: unknown };
    const chosen = Array.isArray(props.value) ? (props.value.length === 1 ? props.value[0] : null) : props.value;
    if (typeof props.label !== "string" || typeof chosen !== "string") return null;
    const label = optionLabel(props.options, chosen);
    if (label === null) return null;
    // A selector that draws its own value shows something this text cannot repeat.
    if (!isMulti && props.renderValue !== undefined) return null;
    const formatValue = isMulti ? (filter.props as MultiSelectorProps).formatValue : undefined;
    const value = formatValue ? formatValue([{ value: chosen, label }]) : label;
    name = translate("namedFilter", { facet: props.label, value });
  }
  return name;
}

/**
 * A narrow register's secondary filters (below 40rem): the same quiet "Filters" button the wide row shows when filters
 * overflow, opening the controls in a popover. It sits on the search's line instead of taking a line of its own, and the
 * list stays where it was while the filters open. `activeCount` counts the filters that narrow the list. With one
 * filter applied the button names it ("Result: Failed"), cut with an ellipsis where the row has no room for it; with
 * several it counts them ("Filters (2)"). A screen's own `triggerLabel` is the text for every other case.
 */
export function NarrowFilters({ activeCount, label = translate("moreFilters"), triggerLabel, children }: {
  triggerLabel?: string;
  activeCount: number;
  label?: string;
  children: ReactNode;
}) {
  const [open, setOpen] = useState(false);
  const filters = flattenChildren(children);
  const activeName = activeCount === 1 ? singleActiveFilterName(filters) : null;
  return (
    <Popover
      label={label}
      isOpen={open}
      onOpenChange={setOpen}
      isModal={false}
      placement="below"
      alignment="end"
      padding={4}
      content={(
        <div className="oc-filter-popover">
          <InsideFilterBarContext.Provider value={true}>
            <VStack gap={3}>
              {filters.map((filter, index) => (
                <Fragment key={isValidElement(filter) && filter.key != null ? filter.key : `narrow-${index}`}>
                  {enhancePopoverFilter(filter)}
                </Fragment>
              ))}
            </VStack>
          </InsideFilterBarContext.Provider>
        </div>
      )}
    >
      <Button
        label={activeName ?? triggerLabel ?? (activeCount > 0 ? translate("activeFilters", { value: formatCount(activeCount) }) : translate("filters"))}
        // A named button still says what it opens.
        aria-label={activeName ? `${translate("filters")}, ${activeName}` : undefined}
        data-named={activeName ? "true" : undefined}
        variant="ghost"
        className="oc-filter-overflow-trigger"
        data-active={activeCount > 0 ? "true" : undefined}
        endContent={<Icon icon="chevronDown" size="sm" />}
      />
    </Popover>
  );
}

/* ---- PROTOTYPE helpers for directions b, c and d ---- */

type FlatOption = { value: string; label: string };

function flatOptions(options: unknown): FlatOption[] {
  if (!Array.isArray(options)) return [];
  const result: FlatOption[] = [];
  for (const option of options) {
    if (typeof option === "string") result.push({ value: option, label: option });
    else if (option && typeof option === "object") {
      const entry = option as { value?: unknown; label?: unknown; options?: unknown };
      if (typeof entry.value === "string" && typeof entry.label === "string") result.push({ value: entry.value, label: entry.label });
      result.push(...flatOptions(entry.options));
    }
  }
  return result;
}

type AppliedFilter = { key: string; facet: string; value: string; clear: () => void };

function appliedFilters(filters: readonly ReactNode[]): AppliedFilter[] {
  const applied: AppliedFilter[] = [];
  filters.forEach((filter, index) => {
    if (!isValidElement(filter) || isScopeItem(filter) || countActiveValues(filter) === 0) return;
    if (isDateRange(filter)) {
      const { label, from, to, onChange } = filter.props;
      applied.push({ key: `${index}`, facet: label, value: dateRangeText(from, to), clear: () => onChange({}) });
      return;
    }
    if (isSelectorElement(filter)) {
      const props = filter.props;
      const value = typeof props.value === "string" ? (optionLabel(props.options, props.value) ?? props.value) : "";
      const onChange = props.onChange as unknown as (value: string | null) => void;
      applied.push({ key: `${index}`, facet: props.label, value, clear: () => onChange(props.defaultValue ?? null) });
      return;
    }
    if (filter.type === MultiSelector) {
      const props = filter.props as MultiSelectorProps;
      const chosen = (props.value ?? []) as readonly string[];
      const labels = chosen.map((value) => optionLabel(props.options, value) ?? value);
      const onChange = props.onChange as unknown as (value: string[]) => void;
      applied.push({ key: `${index}`, facet: String(props.label), value: labels.length > 2 ? `${labels.length} selected` : labels.join(", "), clear: () => onChange([]) });
    }
  });
  return applied;
}

function AppliedFilterRow({ filters, trailing }: { filters: readonly ReactNode[]; trailing?: ReactNode }) {
  const applied = appliedFilters(filters);
  if (applied.length === 0) return null;
  return (
    <div className="oc-filter-applied">
      {applied.map((item) => (
        <Token key={item.key} label={`${item.facet}: ${item.value}`} onRemove={item.clear} />
      ))}
      {trailing}
    </div>
  );
}

function isSearchInput(node: ReactNode): node is ReactElement<{ value?: string; placeholder?: string; label?: string; onChange?: (value: string) => void; onEnter?: () => void }> {
  return isValidElement(node) && node.type === TextInput && (node.props as { type?: string }).type === "search";
}

const SEARCH_FIELD = "__text";

/** Direction d: the search and every filter in one field; a chosen filter is a token in it. */
function TokenSearch({ search, filters, endContent }: {
  search: ReactElement<{ value?: string; placeholder?: string; label?: string; onChange?: (value: string) => void; onEnter?: () => void }> | undefined;
  filters: readonly ReactNode[];
  endContent?: ReactNode;
}) {
  const latestSearch = useRef(search);
  latestSearch.current = search;
  const usable = filters.filter((filter): filter is ReactElement<Record<string, unknown>> => isValidElement(filter) && (isSelectorElement(filter) || filter.type === MultiSelector || isDateRange(filter)));
  const fields: PowerSearchField[] = [];
  const current: PowerSearchFilter[] = [];
  if (search) {
    fields.push({ key: SEARCH_FIELD, label: "Text", operators: [{ key: "contains", label: "contains", value: { type: "string", isArbitraryStringAllowed: true } }] });
    if (search.props.value) current.push({ field: SEARCH_FIELD, operator: "contains", value: { type: "string", value: search.props.value } });
  }
  usable.forEach((filter, index) => {
    const key = `f${index}`;
    const label = String(filter.props.label);
    if (isDateRange(filter)) {
      fields.push({ key, label, operators: [{ key: "between", label: "between", value: { type: "date_range" } }] });
      const { from, to } = filter.props;
      if (from || to) {
        const seconds = (value: string) => Math.floor(new Date(`${value}T00:00:00Z`).getTime() / 1000);
        current.push({ field: key, operator: "between", value: { type: "date_range", value: {
          start: { type: "ABSOLUTE", unixSeconds: seconds(from ?? "2000-01-01") },
          end: to ? { type: "ABSOLUTE", unixSeconds: seconds(to) } : { type: "NOW" },
        } } });
      }
    } else if (filter.type === MultiSelector) {
      fields.push({ key, label, operators: [{ key: "any", label: "is any of", value: { type: "enum_list", values: flatOptions(filter.props.options) } }] });
      const chosen = (filter.props.value ?? []) as string[];
      if (chosen.length > 0) current.push({ field: key, operator: "any", value: { type: "enum_list", value: chosen } });
    } else {
      fields.push({ key, label, operators: [{ key: "is", label: "is", value: { type: "enum", values: flatOptions(filter.props.options) } }] });
      const value = filter.props.value;
      const resting = (filter.props as unknown as FilterSelectorProps).defaultValue;
      if (typeof value === "string" && value !== "" && value !== resting) current.push({ field: key, operator: "is", value: { type: "enum", value } });
    }
  });
  const config: PowerSearchConfig = { name: "register", fields, contentSearchFieldKey: search ? SEARCH_FIELD : undefined };

  const onChange = (next: ReadonlyArray<PowerSearchFilter>) => {
    const byField = new Map<string, PowerSearchFilter>();
    for (const filter of next) byField.set(filter.field, filter);
    if (search) {
      const text = byField.get(SEARCH_FIELD);
      const value = text && text.value.type === "string" ? text.value.value : "";
      if (value !== (search.props.value ?? "")) {
        search.props.onChange?.(value);
        // A screen that commits its search on Enter reads the draft from its next render.
        window.setTimeout(() => latestSearch.current?.props.onEnter?.(), 0);
      }
    }
    usable.forEach((filter, index) => {
      const chosen = byField.get(`f${index}`);
      if (isDateRange(filter)) {
        const iso = (part: { type: string; unixSeconds?: number }) => (part.type === "ABSOLUTE" && part.unixSeconds !== undefined ? new Date(part.unixSeconds * 1000).toISOString().slice(0, 10) : new Date().toISOString().slice(0, 10));
        const range = chosen && chosen.value.type === "date_range" ? { from: iso(chosen.value.value.start), to: iso(chosen.value.value.end) } : {};
        if (range.from !== filter.props.from || range.to !== filter.props.to) filter.props.onChange(range);
      } else if (filter.type === MultiSelector) {
        const value = chosen && chosen.value.type === "enum_list" ? [...chosen.value.value] : [];
        const before = (filter.props.value ?? []) as string[];
        if (value.join("|") !== before.join("|")) (filter.props.onChange as (value: string[]) => void)(value);
      } else {
        const resting = (filter.props as unknown as FilterSelectorProps).defaultValue ?? null;
        const value = chosen && chosen.value.type === "enum" ? chosen.value.value : resting;
        if (value !== (filter.props.value ?? null)) (filter.props.onChange as (value: string | null) => void)(value);
      }
    });
  };

  return (
    <PowerSearch
      className="oc-filter-token-search"
      config={config}
      filters={current}
      onChange={onChange}
      label={search?.props.label ?? "Search and filter"}
      isLabelHidden
      placeholder={usable.length > 0 ? "Search or add a filter" : (search?.props.placeholder ?? "Search")}
      hasClear
      startIcon="search"
      endContent={endContent}
    />
  );
}

export type FilterBarProps = {
  overflowLabels?: { more: string; trigger: (activeCount: number) => string };
  /** Accessible name for `role="search"`. */
  label?: string;
  /** Result count text shown at the trailing end (for example `30 controls`). */
  count?: ReactNode;
  /** Optional trailing controls kept beside the count text. */
  endContent?: ReactNode;
  children?: ReactNode;
};

/**
 * Register filter row (LAYOUT-SPEC §1, §2 and §3, DESIGN 5.1, R4):
 * - Keeps one stable DOM hierarchy across breakpoints and filter changes so search inputs,
 *   segmented controls, and selectors never unmount or lose focus across 640 px.
 * - At desktop widths (`>= 40rem`) inside desktop-width bars (`>= 600 px`), keeps search, fitting
 *   quiet filters, an optional `"Filters"` overflow popover for any remaining filters, a quiet
 *   trailing sort control, and a non-wrapping muted result count on one single row.
 * - Below `40rem`, inside narrow split panes (`< 600 px`), or when nested inside another
 *   `FilterBar`, renders controls directly without collapsing into an overflow popover.
 * - Scope pickers (every `SegmentedControl`, and `FilterSelector` with `isScope`) always stay
 *   inline and never count toward `"Filters (N)"`.
 */
export function FilterBar({ label, count, endContent, children, overflowLabels }: FilterBarProps) {
  const narrow = useIsNarrow();
  const insideFilterBar = useContext(InsideFilterBarContext);

  const countNode = count !== undefined && count !== null && count !== false ? (
    typeof count === "string" || typeof count === "number"
      ? <Text type="supporting" color="secondary" role="status" hasTabularNumbers>{formatFigure(count)}</Text>
      : count
  ) : null;

  const { leadingItems, filterItems, sortItems, trailingItems } = useMemo(() => {
    const flat = VARIANT === "a"
      ? flattenChildren(children)
      // Directions b, c and d lay a narrow register's filters out themselves.
      : flattenChildren(children).flatMap((item) => (isValidElement<{ children?: ReactNode }>(item) && item.type === NarrowFilters ? flattenChildren(item.props.children) : [item]));
    const leading: ReactNode[] = [];
    const filters: ReactNode[] = [];
    const sorts: ReactElement<FilterSelectorProps>[] = [];
    const trailing: ReactNode[] = [];
    let seenFilter = false;
    for (const item of flat) {
      if (isSortSelector(item)) {
        sorts.push(item);
      } else if (isScopeItem(item)) {
        // Scope pickers never fold into the Filters popover and never count as active filters.
        if (seenFilter) trailing.push(item);
        else leading.push(item);
      } else if (isDirectFilter(item) || (VARIANT !== "a" && seenFilter && !isTrailingActionButton(item))) {
        seenFilter = true;
        filters.push(item);
      } else if (!seenFilter) {
        leading.push(item);
      } else if (isTrailingActionButton(item)) {
        trailing.push(item);
      } else {
        // Secondary non-button filter groups after the first filter (for example Activity date inputs)
        // overflow into the Filters popover ahead of primary dropdowns instead of starving the row.
        filters.push(item);
      }
    }
    return {
      leadingItems: leading,
      filterItems: filters,
      sortItems: sorts,
      trailingItems: trailing,
    };
  }, [children]);

  const canManageOverflow = VARIANT === "a" && !narrow && !insideFilterBar && (filterItems.length > 0 || sortItems.length > 0);
  const foldAll = VARIANT === "b" && !insideFilterBar && filterItems.length > 1;
  const [isNarrowPane, setIsNarrowPane] = useState(false);
  const [visibleFilterCount, setVisibleFilterCount] = useState<number>(filterItems.length);
  const [filtersOpen, setFiltersOpen] = useState(false);

  const barRef = useRef<HTMLDivElement>(null);
  const controlsRef = useRef<HTMLDivElement>(null);
  const endRef = useRef<HTMLDivElement>(null);
  const overflowBtnRef = useRef<HTMLDivElement>(null);
  const filterWidthsRef = useRef<number[]>([]);
  const overflowBtnWidthsRef = useRef<Record<number, number>>({
    0: INITIAL_OVERFLOW_BUTTON_WIDTH,
    1: INITIAL_OVERFLOW_BUTTON_WIDTH + 20,
    2: INITIAL_OVERFLOW_BUTTON_WIDTH + 28,
  });

  const manageOverflow = canManageOverflow && !isNarrowPane;
  const sig = filterSignature(filterItems);
  const effectiveVisibleCount = foldAll ? 0 : manageOverflow
    ? Math.min(visibleFilterCount, filterItems.length)
    : filterItems.length;
  const visibleFilters = filterItems.slice(0, effectiveVisibleCount);
  const overflowFilters = filterItems.slice(effectiveVisibleCount);
  const hasOverflowButton = overflowFilters.length > 0;
  const filterActiveCounts = useMemo(
    () => filterItems.map((item) => countActiveValues(item)),
    [filterItems],
  );
  const activeOverflowCount = filterActiveCounts
    .slice(effectiveVisibleCount)
    .reduce<number>((sum, countForItem) => sum + countForItem, 0);
  const overflowWidthTier = activeOverflowCount === 0 ? 0 : activeOverflowCount < 10 ? 1 : 2;

  useEffect(() => {
    if (overflowFilters.length === 0 && filtersOpen) {
      setFiltersOpen(false);
    }
  }, [overflowFilters.length, filtersOpen]);

  const recomputeOverflow = useCallback(() => {
    if (!canManageOverflow) {
      setIsNarrowPane(false);
      setVisibleFilterCount(filterItems.length);
      return;
    }
    const bar = barRef.current;
    const controls = controlsRef.current;
    if (!bar || !controls) return;
    const availableWidth = bar.clientWidth;
    if (availableWidth <= 0) return;

    // A bar in the end slot of a list's tabs row (ViewTabs) shares that row on purpose: the pane is the row, so a
    // short end slot folds filters into "Filters" instead of wrapping them onto lines of their own.
    const paneWidth = bar.closest<HTMLElement>(".oc-view-tabs")?.clientWidth ?? availableWidth;
    const tabsRowEnd = bar.closest<HTMLElement>(".oc-view-tabs-end");
    if (paneWidth < NARROW_PANE_THRESHOLD_PX) {
      tabsRowEnd?.style.removeProperty("--oc-view-tabs-end-min");
      setIsNarrowPane(true);
      setVisibleFilterCount(filterItems.length);
      return;
    }
    setIsNarrowPane(false);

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
      if (measuredBtn > 0) {
        const prevTierWidth = overflowWidthTier > 0 ? (overflowBtnWidthsRef.current[overflowWidthTier - 1] ?? 0) : 0;
        overflowBtnWidthsRef.current[overflowWidthTier] = Math.max(measuredBtn, prevTierWidth);
      }
    }

    const endWidth = endRef.current ? Math.ceil(endRef.current.scrollWidth) : 0;
    const endTotal = endWidth > 0 ? endWidth + barGap : 0;
    const leadingTotal = leadingWidths.reduce((sum, w) => sum + w, 0);
    const trailingTotal = trailingWidths.reduce((sum, w) => sum + w, 0);
    const fixedControlCount = leadingWidths.length + trailingWidths.length;

    const overflowTierFor = (shownFilters: number): number => {
      let active = 0;
      for (let i = shownFilters; i < filterActiveCounts.length; i += 1) {
        active += filterActiveCounts[i] ?? 0;
      }
      return active === 0 ? 0 : active < 10 ? 1 : 2;
    };

    const totalWidthFor = (shownFilters: number, hasOverflowBtn: boolean): number => {
      let width = leadingTotal + trailingTotal + endTotal;
      for (let i = 0; i < shownFilters; i += 1) {
        width += filterWidthsRef.current[i] ?? DEFAULT_FILTER_WIDTH;
      }
      if (hasOverflowBtn) {
        const tier = overflowTierFor(shownFilters);
        width += overflowBtnWidthsRef.current[tier] ?? INITIAL_OVERFLOW_BUTTON_WIDTH;
      }
      const controlCount = fixedControlCount + shownFilters + (hasOverflowBtn ? 1 : 0);
      if (controlCount > 1) {
        width += (controlCount - 1) * controlsGap;
      }
      return width;
    };

    const filterCount = filterItems.length;
    // On a tabs row the end slot keeps room for the controls that never fold (search, count and the "Filters"
    // button), so when the tabs leave less than that the bar moves under the tabs instead of running over them.
    tabsRowEnd?.style.setProperty("--oc-view-tabs-end-min", `${totalWidthFor(0, filterCount > 0)}px`);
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
  }, [canManageOverflow, filterItems.length, filterActiveCounts, overflowWidthTier]);

  useLayoutEffect(() => {
    if (!canManageOverflow) {
      setIsNarrowPane(false);
      setVisibleFilterCount(filterItems.length);
      return;
    }
    filterWidthsRef.current.length = filterItems.length;
    recomputeOverflow();
  }, [
    canManageOverflow,
    filterItems.length,
    sig,
    leadingItems.length,
    trailingItems.length,
    sortItems.length,
    count,
    endContent,
    hasOverflowButton,
    overflowWidthTier,
    recomputeOverflow,
  ]);

  useEffect(() => {
    if (!canManageOverflow) return;
    const bar = barRef.current;
    if (!bar || typeof ResizeObserver === "undefined") return;
    const observer = new ResizeObserver(() => {
      recomputeOverflow();
    });
    observer.observe(bar);
    if (endRef.current) observer.observe(endRef.current);
    if (overflowBtnRef.current) observer.observe(overflowBtnRef.current);
    // A scope picker in the leading or trailing slot changes width with its chosen label; the row re-measures then too.
    for (const slot of bar.querySelectorAll<HTMLElement>('[data-oc-filter-slot="leading"], [data-oc-filter-slot="trailing"]')) {
      observer.observe(slot);
    }
    return () => observer.disconnect();
  }, [canManageOverflow, hasOverflowButton, leadingItems.length, recomputeOverflow, trailingItems.length]);

  const hasEnd = sortItems.length > 0 || Boolean(countNode) || Boolean(endContent);

  if (!insideFilterBar && VARIANT === "d" && (filterItems.length > 0 || leadingItems.some(isSearchInput))) {
    const search = leadingItems.find(isSearchInput);
    return (
      <InsideFilterBarContext.Provider value={true}>
        <div ref={barRef} role={label ? "search" : undefined} aria-label={label} className="oc-filter-bar oc-filter-bar-tokens" data-variant="d">
          {leadingItems.filter((item) => item !== search).map((item, index) => (
            <div key={`lead-${index}`} className="oc-filter-bar-item">{enhanceToolbarControl(item)}</div>
          ))}
          <div className="oc-filter-token-field">
            <TokenSearch search={search} filters={filterItems} />
          </div>
          {trailingItems.map((item, index) => <div key={`trail-${index}`} className="oc-filter-bar-item">{item}</div>)}
          {hasEnd && (
            <div ref={endRef} className="oc-filter-bar-end">
              {countNode}
              {endContent}
            </div>
          )}
        </div>
      </InsideFilterBarContext.Provider>
    );
  }

  if (!insideFilterBar && VARIANT === "c" && filterItems.length > 0) {
    return (
      <InsideFilterBarContext.Provider value={true}>
        <div ref={barRef} role={label ? "search" : undefined} aria-label={label} className="oc-filter-bar oc-filter-bar-rows" data-variant="c">
          <div className="oc-filter-row-one">
            {leadingItems.map((item, index) => (
              <div key={`lead-${index}`} className="oc-filter-bar-item" data-oc-filter-slot="leading">{enhanceToolbarControl(item)}</div>
            ))}
            {hasEnd && (
              <div ref={endRef} className="oc-filter-bar-end">
                {countNode}
                {endContent}
              </div>
            )}
          </div>
          <div className="oc-filter-row-two">
            {filterItems.map((item, index) => (
              <div key={`filter-${index}`} className="oc-filter-bar-item">{enhanceToolbarControl(item)}</div>
            ))}
            {trailingItems.map((item, index) => <div key={`trail-${index}`} className="oc-filter-bar-item">{item}</div>)}
          </div>
        </div>
      </InsideFilterBarContext.Provider>
    );
  }

  return (
    <InsideFilterBarContext.Provider value={true}>
      <div
        ref={barRef}
        role={label ? "search" : undefined}
        aria-label={label}
        className="oc-filter-bar"
        data-variant={VARIANT}
        data-fold-all={foldAll ? "true" : undefined}
        data-overflow-managed={manageOverflow ? "true" : undefined}
        data-narrow-row={narrow && !insideFilterBar ? "true" : undefined}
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
              key={isValidElement(item) && item.key != null ? item.key : `filter-${index}`}
              className="oc-filter-bar-item"
              data-oc-filter-slot="filter"
              data-oc-filter-index={index}
            >
              {enhanceToolbarControl(item)}
            </div>
          ))}
          {hasOverflowButton && (
            <div
              ref={overflowBtnRef}
              className="oc-filter-bar-item"
              data-oc-filter-slot="overflow"
            >
              <Popover
                label={overflowLabels?.more ?? translate("moreFilters")}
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
                        <Fragment
                          key={isValidElement(filter) && filter.key != null
                            ? filter.key
                            : `overflow-${effectiveVisibleCount + index}`}
                        >
                          {enhancePopoverFilter(filter)}
                        </Fragment>
                      ))}
                    </VStack>
                  </div>
                )}
              >
                <Button
                  label={overflowLabels?.trigger(activeOverflowCount) ?? (activeOverflowCount > 0 ? translate("activeFilters", { value: formatCount(activeOverflowCount) }) : translate("filters"))}
                  variant="ghost"
                  className="oc-filter-overflow-trigger"
                  data-active={activeOverflowCount > 0 ? "true" : undefined}
                  endContent={<Icon icon="chevronDown" size="sm" />}
                />
              </Popover>
            </div>
          )}
          {!foldAll && trailingItems.map((item, index) => (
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
        {foldAll && <AppliedFilterRow filters={filterItems} trailing={trailingItems} />}
      </div>
    </InsideFilterBarContext.Provider>
  );
}
