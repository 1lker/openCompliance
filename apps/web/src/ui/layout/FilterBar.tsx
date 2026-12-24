import { translate } from "../../i18n/controlsFrameworks";
import { formatCount, formatDate, formatFigure } from "../format";
import { Button } from "@astryxdesign/core/Button";
import { Icon } from "@astryxdesign/core/Icon";
import {
  MultiSelector,
  type MultiSelectorProps,
  type MultiSelectorSelectedItem,
} from "@astryxdesign/core/MultiSelector";
import { Popover } from "@astryxdesign/core/Popover";
import { SegmentedControl, SegmentedControlItem } from "@astryxdesign/core/SegmentedControl";
import { Selector, type SelectorOptionData, type SelectorOptionType, type SelectorProps } from "@astryxdesign/core/Selector";
import { TextInput, type TextInputProps } from "@astryxdesign/core/TextInput";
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
import { InlineRow } from "./InlineFacts";
import { useListKeyboard } from "./useListKeyboard";
import { useIsNarrow } from "../breakpoints";
import { Token } from "@astryxdesign/core/Token";
import { DateField, type DateFieldProps } from "../DateField";
import { DateRangeFilter, dateRangeText, type DateRangeFilterProps } from "./DateRangeFilter";
import "../ui.css";
import "./page.css";

const InsideFilterBarContext = createContext(false);
const DEFAULT_FILTER_WIDTH = 120;
const INITIAL_OVERFLOW_BUTTON_WIDTH = 88;
/** Below 600 px (for example, SplitView list panes), wrap filters naturally rather than collapsing into a Filters popover. */
const NARROW_PANE_THRESHOLD_PX = 600;
/** A bar with more facets than this holds them all behind `Filters`, so the records lead the page and not the controls. */
const MAX_OPEN_FACETS = 2;

/**
 * Default trigger label for filter-bar `MultiSelector` controls: show the chosen option's own label when
 * one option is selected ("Open"), and the compact count when multiple options are checked ("2 selected").
 */
export function formatMultiFilterValue(items: readonly MultiSelectorSelectedItem[]): string {
  return items.length === 1 ? (items[0]?.label ?? selectionCount(1)) : selectionCount(items.length);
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
 *
 * `isViewSwitch` marks a filter that hides records by default (Active / Retired, Open / Closed): it stays on the row,
 * or keeps the `"Filters"` button, while the list shows its first-use empty state, so the other records stay in reach.
 */
export type FilterSelectorProps<T extends SelectorOptionType = SelectorOptionType> = SelectorProps<T> & {
  defaultValue?: string;
  isScope?: boolean;
  isViewSwitch?: boolean;
  /** At rest, show the resting option (`Everyone`) in place of the label, for a label that alone reads as a choice (`Show`, `Needs a decision`). */
  showsRestingOption?: boolean;
};

/** Resting values that leave nothing out. A filter resting on another value (`"active"`) hides records and says so. */
const UNFILTERED_VALUES: readonly (string | undefined)[] = ["all", "any", "everyone"];

/**
 * Shared filter-bar wrapper around Astryx `Selector` that accepts a resting `defaultValue` so
 * `FilterBar`'s `"Filters (N)"` overflow badge ignores non-clearable sentinel defaults.
 * While it leaves nothing out it reads as its own name (or its resting option, `showsRestingOption`) in secondary ink, like a clearable filter's placeholder,
 * so black words on a filter always mean that it narrows the list.
 */
export function FilterSelector<T extends SelectorOptionType = SelectorOptionType>({
  defaultValue,
  isScope: _isScope,
  isViewSwitch: _isViewSwitch,
  showsRestingOption = false,
  ...props
}: FilterSelectorProps<T>) {
  const isResting = props.isLabelHidden && props.value === defaultValue && UNFILTERED_VALUES.includes(defaultValue);
  return (
    <Selector
      {...(props as SelectorProps<T>)}
      {...(isResting && { renderValue: (option: SelectorOptionData) => (
        <Text as="span" type="inherit" color="secondary">{showsRestingOption ? option.label ?? option.value : props.label}</Text>
      ) })}
    />
  );
}

function isDateRange(node: ReactNode): node is ReactElement<DateRangeFilterProps> {
  return isValidElement(node) && node.type === DateRangeFilter;
}

function isSelectorElement(node: ReactNode): node is ReactElement<FilterSelectorProps> {
  return isValidElement(node) && (node.type === Selector || node.type === FilterSelector);
}

function isViewSwitch(node: ReactNode): boolean {
  if (isValidElement<{ children?: ReactNode }>(node) && node.type === NarrowFilters) {
    return flattenChildren(node.props.children).some(isViewSwitch);
  }
  return isSelectorElement(node) && Boolean(node.props.isViewSwitch);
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
  // A range is one filter, whether an address set one of its days or both.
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
 * once it narrows the list its ink is primary, its fill tinted, and a clear button takes the chevron's place
 * on a clearable chip.
 */
function chipClassName(existing: string | undefined, isActive: boolean, isClearable: boolean): string {
  const names = ["oc-filter-ghost-control", "oc-filter-chip"];
  // A clearable chip shows its chevron while empty and a clear button once set; a valued one always keeps the chevron.
  names.push(isClearable ? "oc-filter-chip-clearable" : "oc-filter-chip-valued");
  if (isActive) names.push("oc-filter-chip-active");
  return appendClassName(existing, names.join(" "));
}

function selectionCount(count: number) {
  return translate("selectionTotal", { value: formatCount(count) });
}

function enhanceToolbarControl(child: ReactNode): ReactNode {
  if (!isValidElement(child)) return child;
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
      // Keep the trigger's shape and clear affordance. Only the line below names the chosen option.
      if (isActive && !props.isDisabled && props.renderValue === undefined && props.onChange &&
        typeof props.value === "string" && optionLabel(props.options, props.value) !== null) {
        patch.renderValue = () => isClearable
          ? <span className="oc-filter-chip-value" data-oc-facet={props.label}>{selectionCount(1)}</span>
          : props.label;
      }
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
      // Keep the count beside the facet. Individual choices are removable on the next line.
      if (isActive && props.startIcon === undefined && typeof props.label === "string") {
        patch.startIcon = <span className="oc-filter-chip-facet" aria-hidden="true">{props.label}</span>;
      }
    } else if (isGhost) {
      patch.controlClassName = appendClassName(props.controlClassName, "oc-filter-ghost-control");
    }
    if (usesCountDisplay && isGhost && isHiddenLabelGhostControl(child) && !props.isDisabled) {
      patch.formatValue = (items) => selectionCount(items.length);
    } else if (props.formatValue === undefined && usesCountDisplay) {
      patch.formatValue = formatMultiFilterValue;
    }
    if (props.renderOption === undefined && hasMarkedOption(props.options)) {
      patch.renderOption = renderMarkedOption;
    }
    if (Object.keys(patch).length > 0) {
      return cloneElement(child as ReactElement<MultiSelectorProps>, patch);
    }
  }
  return child;
}

/** A choice that has its own mark, such as a person's initials, shows it: `MultiSelector` itself draws only the label. */
function renderMarkedOption(option: SelectorOptionData): ReactNode {
  if (!isValidElement(option.icon)) return option.label ?? option.value;
  return <InlineRow>{option.icon}<Text as="span" type="inherit">{option.label ?? option.value}</Text></InlineRow>;
}

function hasMarkedOption(options: MultiSelectorProps["options"]): boolean {
  return options.some((option) => typeof option === "object" && "icon" in option && isValidElement(option.icon));
}

function enhancePopoverFilter(child: ReactNode): ReactNode {
  if (!isValidElement(child)) return child;
  if (isDateRange(child)) return cloneElement(child, { isLabelHidden: false });
  if (isSelectorElement(child)) {
    return cloneElement(child, {
      isLabelHidden: false,
      isOptional: false,
      width: "100%",
      // The label is on show here, so the empty box says what it means instead of repeating the label.
      placeholder: translate("any"),
    });
  }
  if (child.type === MultiSelector) {
    const props = child.props as MultiSelectorProps;
    const patch: Partial<MultiSelectorProps> = {
      isLabelHidden: false,
      width: "100%",
      placeholder: translate("any"),
    };
    if (props.formatValue === undefined && (props.triggerDisplay === undefined || props.triggerDisplay === "count")) {
      patch.formatValue = formatMultiFilterValue;
    }
    if (props.renderOption === undefined && hasMarkedOption(props.options)) {
      patch.renderOption = renderMarkedOption;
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

type AppliedFilter = {
  key: string;
  facet: string;
  value: string;
  clear: () => void;
  search?: boolean;
};

// Read the original controls, before the row folds them or formats their selected values.
// Each chosen option can be removed independently, including in a multi-select.
function appliedFilters(filters: readonly ReactNode[], committedSearch?: string): AppliedFilter[] {
  const applied: AppliedFilter[] = [];
  filters.forEach((filter, index) => {
    if (!isValidElement(filter) || isScopeItem(filter) || isSortSelector(filter)) return;
    const key = filter.key ?? `applied-${index}`;
    if (filter.type === TextInput) {
      const { value, isDisabled } = filter.props as TextInputProps;
      const onChange = (filter.props as { onChange?: (value: string) => void }).onChange;
      const term = (committedSearch ?? value)?.trim();
      if (term && onChange && !isDisabled) {
        applied.push({ key, facet: translate("filterSearch"), value: term, search: true, clear: () => onChange("") });
      }
      return;
    }
    if (countActiveValues(filter) === 0) return;
    if (isDateRange(filter)) {
      const { label, from, to, onChange } = filter.props;
      applied.push({ key, facet: label, value: dateRangeText(from, to), clear: () => onChange({}) });
    } else if (filter.type === DateField) {
      const { label, value, onChange, isDisabled } = filter.props as DateFieldProps;
      if (value && onChange && !isDisabled) {
        applied.push({ key, facet: label, value: formatDate(value), clear: () => onChange(undefined) });
      }
    } else if (isSelectorElement(filter)) {
      const { label, value, options, defaultValue, isDisabled } = filter.props;
      const onChange = filter.props.onChange as ((value: string | null) => void) | undefined;
      const chosen = typeof value === "string" ? optionLabel(options, value) : null;
      if (chosen === null || !onChange || isDisabled) return;
      applied.push({ key, facet: label, value: chosen, clear: () => onChange(defaultValue ?? null) });
    } else if (filter.type === MultiSelector) {
      const { label, value, options, formatValue, isDisabled } = filter.props as MultiSelectorProps;
      const onChange = (filter.props as MultiSelectorProps).onChange as ((values: string[]) => void) | undefined;
      if (!Array.isArray(value) || !onChange || isDisabled || typeof label !== "string") return;
      for (const selected of value) {
        const name = optionLabel(options, selected);
        if (!name) continue;
        const text = formatValue ? formatValue([{ value: selected, label: name }]) : name;
        applied.push({
          key: `${key}:${selected}`, facet: label, value: text,
          clear: () => onChange(value.filter((item) => item !== selected)),
        });
      }
    }
  });
  return applied;
}

function AppliedFilters({ applied }: { applied: readonly AppliedFilter[] }) {
  const groupRef = useRef<HTMLDivElement>(null);
  // A removed chip takes its button, and the focus on it, with it: focus goes to the chip that took its place, or, when
  // none is left on the line, to the bar.
  const removedRef = useRef<{ index: number; bar: HTMLElement | null } | null>(null);
  const keys = applied.map((item) => item.key).join("\u0000");
  useEffect(() => {
    const removed = removedRef.current;
    if (!removed) return;
    removedRef.current = null;
    const buttons = groupRef.current?.querySelectorAll<HTMLElement>("button") ?? [];
    buttons[Math.min(removed.index, buttons.length - 1)]?.focus();
  }, [keys]);
  useEffect(() => () => {
    const removed = removedRef.current;
    if (!removed) return;
    requestAnimationFrame(() => {
      const bar = removed.bar;
      const target = bar?.querySelector<HTMLElement>(".oc-filter-overflow-trigger")
        ?? bar?.querySelector<HTMLElement>("input:not(:disabled), button:not(:disabled)");
      target?.focus();
    });
  }, []);
  return (
    <div ref={groupRef} className="oc-filter-applied" role="group" aria-label={translate("appliedFilters")}>
      {applied.map((item, index) => (
        <Token
          key={item.key}
          label={translate("namedFilter", { facet: item.facet, value: item.value })}
          isLabelHidden
          className="oc-applied-token"
          endContent={(
            <span className="oc-applied-parts" aria-hidden="true">
              <span>{item.facet}</span>
              <span>{translate(item.search ? "filterContains" : "filterIs")}</span>
              <bdi title={item.value}>{item.value}</bdi>
            </span>
          )}
          onRemove={() => {
            removedRef.current = { index, bar: groupRef.current?.closest<HTMLElement>(".oc-filter-bar") ?? null };
            item.clear();
          }}
        />
      ))}
    </div>
  );
}

/** The trigger counts folded facets. The parent bar names the choices on the applied line. */
export function NarrowFilters({ activeCount, label = translate("moreFilters"), triggerLabel, children }: {
  triggerLabel?: string;
  activeCount: number;
  label?: string;
  children: ReactNode;
}) {
  const [open, setOpen] = useState(false);
  const filters = flattenChildren(children);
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
        label={triggerLabel ?? (activeCount > 0 ? translate("activeFilters", { value: formatCount(activeCount) }) : translate("filters"))}
        variant="ghost"
        className="oc-filter-overflow-trigger"
        data-active={activeCount > 0 ? "true" : undefined}
        data-oc-view-switch={filters.some(isViewSwitch) ? "true" : undefined}
        endContent={<Icon icon="chevronDown" size="sm" />}
      />
    </Popover>
  );
}

/** Both counts must cover the same scope and all pages. An empty state can supply its own clear action. */
export function FilterFooter({ total, matching, onClear }: {
  total: number;
  matching: number;
  onClear?: () => void;
}) {
  if (matching >= total) return null;
  return (
    <div className="oc-filter-footer">
      <Text type="supporting" color="secondary" hasTabularNumbers>
        {translate("hiddenByFilters", { value: formatCount(total - matching) })}
      </Text>
      {onClear && (
        <Button variant="ghost" icon={<Icon icon="close" size="sm" />} label={translate("clearFilters")} onClick={onClear} />
      )}
    </div>
  );
}

export type FilterBarProps = {
  /** Keep wide-screen facets visible when trailing actions need a second line. */
  wrapFacets?: boolean;
  /** On a tabs row, take the line under the tabs before folding a filter into "Filters". */
  wrapBeforeFolding?: boolean;
  /** Fold facets into Filters below 40rem, keeping search and count inline. */
  foldOnNarrow?: boolean;
  /** Filters outside the standard selectors, such as a selected matrix cell. */
  extraFilters?: readonly AppliedFilter[];
  /** For searches applied on Enter, use the committed term instead of the input draft. */
  committedSearch?: string;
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
 *   `FilterBar`, renders controls directly unless the phone row opts into `foldOnNarrow`.
 * - Scope pickers (every `SegmentedControl`, and `FilterSelector` with `isScope`) always stay
 *   inline and never count toward `"Filters (N)"`.
 * - A bar with more than `MAX_OPEN_FACETS` facets folds them all into `"Filters"` at every width; a view switch
 *   (`isViewSwitch`) stays on the row, and the line under it names every applied filter.
 * - When the row has no room for every filter, the applied ones keep their place and the unapplied
 *   ones fold into `"Filters"` first. The line
 *   under the row names every applied filter, including the ones behind the overflow button.
 * - A first and a last day are one filter, `DateRangeFilter`, never two date fields.
 */
export function FilterBar({ label, extraFilters, committedSearch, count, endContent, children, overflowLabels, foldOnNarrow, wrapFacets, wrapBeforeFolding = false }: FilterBarProps) {
  const narrow = useIsNarrow();
  // Keep page shortcuts available when a filter leaves no rows.
  useListKeyboard();
  const insideFilterBar = useContext(InsideFilterBarContext);

  const countNode = count !== undefined && count !== null && count !== false ? (
    typeof count === "string" || typeof count === "number"
      ? <Text type="supporting" color="secondary" role="status" hasTabularNumbers>{formatFigure(count)}</Text>
      : count
  ) : null;

  const { leadingItems, filterItems, sortItems, trailingItems } = useMemo(() => {
    const flat = flattenChildren(children);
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
      } else if (isDirectFilter(item)) {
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

  const canManageOverflow = !wrapFacets && !narrow && !insideFilterBar && (filterItems.length > 0 || sortItems.length > 0);
  const [isNarrowPane, setIsNarrowPane] = useState(false);
  const [isStacked, setIsStacked] = useState(false);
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
  const foldFacets = narrow && !insideFilterBar && foldOnNarrow;
  const viewSwitchCount = filterItems.filter(isViewSwitch).length;
  const foldsAllFacets = !narrow && !insideFilterBar && filterItems.length - viewSwitchCount > MAX_OPEN_FACETS;
  const maxVisible = foldsAllFacets ? viewSwitchCount : filterItems.length;
  const effectiveVisibleCount = foldFacets ? 0 : manageOverflow
    ? Math.min(visibleFilterCount, maxVisible)
    : maxVisible;
  const filterActiveCounts = useMemo(
    () => filterItems.map((item) => countActiveValues(item)),
    [filterItems],
  );
  // An applied filter is never hidden behind "Filters" while an unapplied one has a place in the row: the row keeps
  // the applied ones first, each group in the order the screen gave. A filter chosen inside the open popover stays
  // there until the popover closes, so the control in use never moves from under the pointer.
  const filterIds = useMemo(() => filterItems.map((item, index) => {
    if (!isValidElement(item)) return `#${index}`;
    const itemLabel = (item.props as { label?: unknown }).label;
    return item.key ?? (typeof itemLabel === "string" ? itemLabel : `#${index}`);
  }), [filterItems]);
  // Named by filter, not by position: a filter that appears while the popover is open (a record picker after its type
  // is chosen) leaves the others where they were.
  const activeKey = filterIds.filter((_, index) => (filterActiveCounts[index] ?? 0) > 0).join("\u0000");
  const [pinnedKey, setPinnedKey] = useState(activeKey);
  useEffect(() => {
    if (!filtersOpen) setPinnedKey(activeKey);
  }, [filtersOpen, activeKey]);
  const keepOrder = useMemo(() => {
    const pinned = new Set(pinnedKey === "" ? [] : pinnedKey.split("\u0000"));
    const indexes = filterItems.map((_, index) => index);
    // Where every facet folds, only the view switches keep a place; an applied facet is named under the row.
    const isPinned = (index: number) => (foldsAllFacets ? isViewSwitch(filterItems[index]) : pinned.has(filterIds[index] ?? ""));
    return [...indexes.filter(isPinned), ...indexes.filter((index) => !isPinned(index))];
  }, [filterItems, filterIds, foldsAllFacets, pinnedKey]);
  const keepOrderRef = useRef(keepOrder);
  keepOrderRef.current = keepOrder;
  const visibleIndexes = keepOrder.slice(0, effectiveVisibleCount).sort((a, b) => a - b);
  const overflowIndexes = keepOrder.slice(effectiveVisibleCount).sort((a, b) => a - b);
  const visibleKey = visibleIndexes.join(",");
  const hasOverflowButton = overflowIndexes.length > 0;
  const activeOverflowCount = overflowIndexes
    .reduce<number>((sum, index) => sum + (filterActiveCounts[index] ?? 0), 0);
  const overflowWidthTier = activeOverflowCount === 0 ? 0 : activeOverflowCount < 10 ? 1 : 2;
  const applied = insideFilterBar ? [] : appliedFilters(flattenChildren(children).flatMap((item) =>
    isValidElement<{ children: ReactNode }>(item) && item.type === NarrowFilters
      ? flattenChildren(item.props.children)
      : [item],
  ), committedSearch).concat(extraFilters ?? []);

  useEffect(() => {
    if (overflowIndexes.length === 0 && filtersOpen) {
      setFiltersOpen(false);
    }
  }, [overflowIndexes.length, filtersOpen]);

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
    // Beside an open peek the page is narrow for a moment, on a wide screen: the bar keeps folding into "Filters" on
    // one line there instead of laying every control out as it does in a pane that is always narrow.
    const isBesidePeek = document.documentElement.dataset.ocPeekFold === "true" && !bar.closest("dialog");
    if (paneWidth < NARROW_PANE_THRESHOLD_PX && !isBesidePeek) {
      setIsStacked(false);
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
    // What a control that may shrink, the search on a row under its tabs, can still give up.
    let shrinkRoom = 0;

    for (const child of Array.from(controls.children)) {
      if (!(child instanceof HTMLElement)) continue;
      const slot = child.dataset.ocFilterSlot;
      const rectWidth = Math.ceil(child.getBoundingClientRect().width);
      const { flexShrink, marginInlineStart, minWidth } = getComputedStyle(child);
      const slotWidth = rectWidth + (Number.parseFloat(marginInlineStart) || 0);
      if (slot === "leading") {
        leadingWidths.push(slotWidth);
        if (Number.parseFloat(flexShrink) > 0) shrinkRoom += Math.max(0, rectWidth - (Number.parseFloat(minWidth) || 0));
      } else if (slot === "trailing") {
        trailingWidths.push(slotWidth);
      } else if (slot === "filter") {
        const index = Number(child.dataset.ocFilterIndex);
        if (Number.isInteger(index) && index >= 0) {
          filterWidthsRef.current[index] = slotWidth;
        }
      }
    }

    if (overflowBtnRef.current) {
      const btnWidth = Math.ceil(overflowBtnRef.current.getBoundingClientRect().width);
      if (btnWidth > 0) {
        const measuredBtn = btnWidth + (Number.parseFloat(getComputedStyle(overflowBtnRef.current).marginInlineStart) || 0);
        const prevTierWidth = overflowWidthTier > 0 ? (overflowBtnWidthsRef.current[overflowWidthTier - 1] ?? 0) : 0;
        overflowBtnWidthsRef.current[overflowWidthTier] = Math.max(measuredBtn, prevTierWidth);
      }
    }

    const endWidth = endRef.current ? Math.ceil(endRef.current.scrollWidth) : 0;
    const endTotal = endWidth > 0 ? endWidth + barGap : 0;
    const leadingTotal = leadingWidths.reduce((sum, w) => sum + w, 0);
    const trailingTotal = trailingWidths.reduce((sum, w) => sum + w, 0);
    const fixedControlCount = leadingWidths.length + trailingWidths.length;

    const order = keepOrderRef.current;
    const overflowTierFor = (shownFilters: number): number => {
      let active = 0;
      for (let i = shownFilters; i < order.length; i += 1) {
        active += filterActiveCounts[order[i] ?? -1] ?? 0;
      }
      return active === 0 ? 0 : active < 10 ? 1 : 2;
    };

    const totalWidthFor = (shownFilters: number, hasOverflowBtn: boolean): number => {
      let width = leadingTotal + trailingTotal + endTotal;
      for (let i = 0; i < shownFilters; i += 1) {
        width += filterWidthsRef.current[order[i] ?? -1] ?? DEFAULT_FILTER_WIDTH;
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
    // button), so when the tabs leave less than that the bar moves under the tabs instead of running over them. A bar that
    // wraps before folding asks for room for every filter.
    const roomBesideTabs = wrapBeforeFolding && !foldsAllFacets ? totalWidthFor(filterCount, false) : totalWidthFor(0, filterCount > 0);
    tabsRowEnd?.style.setProperty("--oc-view-tabs-end-min", `${roomBesideTabs}px`);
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
    // Larger text can make the controls that never fold wider than the row, even with the search at its smallest and the
    // gap before the end slot closed: they would be drawn over each other, so they take a second line.
    const narrowestWidth = totalWidthFor(nextVisible, nextVisible < filterCount) - shrinkRoom - (endWidth > 0 ? barGap : 0);
    setIsStacked(narrowestWidth > availableWidth);
  }, [canManageOverflow, filterItems.length, filterActiveCounts, foldsAllFacets, overflowWidthTier, wrapBeforeFolding]);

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
    visibleKey,
    pinnedKey,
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
    // The page has its own width again after a peek (`usePeekReservesPage`): a bar that folded for the peek only
    // measures once more.
    window.addEventListener("oc:peek-fold-end", recomputeOverflow);
    return () => {
      observer.disconnect();
      window.removeEventListener("oc:peek-fold-end", recomputeOverflow);
    };
  }, [canManageOverflow, hasOverflowButton, leadingItems.length, recomputeOverflow, trailingItems.length]);

  const hasEnd = sortItems.length > 0 || Boolean(countNode) || Boolean(endContent);

  return (
    <InsideFilterBarContext.Provider value={true}>
      <div
        ref={barRef}
        role={label ? "search" : undefined}
        aria-label={label}
        className="oc-filter-bar"
        data-overflow-managed={manageOverflow ? "true" : undefined}
        data-fold-facets={foldFacets ? "true" : undefined}
        data-narrow-row={narrow && !insideFilterBar ? "true" : undefined}
        data-applied-line={applied.length > 0 ? "true" : undefined}
        data-stacked={isStacked && manageOverflow ? "true" : undefined}
      >
        <div ref={controlsRef} className="oc-filter-bar-controls">
          {leadingItems.map((item, index) => (
            <div
              key={isValidElement(item) && item.key != null ? item.key : `lead-${index}`}
              className="oc-filter-bar-item"
              data-oc-filter-slot="leading"
              data-oc-list-search={isValidElement(item) && item.type === TextInput ? "true" : undefined}
            >
              {foldFacets && isValidElement<TextInputProps>(item) && item.type === TextInput
                ? cloneElement(item, { type: "search", placeholder: translate("filterSearch") })
                : enhanceToolbarControl(item)}
            </div>
          ))}
          {visibleIndexes.map((index) => {
            const item = filterItems[index];
            return (
              <div
                key={isValidElement(item) && item.key != null ? item.key : `filter-${index}`}
                className="oc-filter-bar-item"
                data-oc-filter-slot="filter"
                data-oc-filter-index={index}
                data-oc-view-switch={isViewSwitch(item) ? "true" : undefined}
              >
                {enhanceToolbarControl(item)}
              </div>
            );
          })}
          {hasOverflowButton && (
            <div
              ref={overflowBtnRef}
              className="oc-filter-bar-item"
              data-oc-filter-slot="overflow"
              data-oc-view-switch={overflowIndexes.some((index) => isViewSwitch(filterItems[index])) ? "true" : undefined}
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
                      {overflowIndexes.map((index) => {
                        const filter = filterItems[index];
                        return (
                          <Fragment
                            key={isValidElement(filter) && filter.key != null ? filter.key : `overflow-${index}`}
                          >
                            {enhancePopoverFilter(filter)}
                          </Fragment>
                        );
                      })}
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
        {applied.length > 0 && <AppliedFilters applied={applied} />}
      </div>
    </InsideFilterBarContext.Provider>
  );
}


/** A searchable list with a grouping choice. Keep both controls on one phone line. */
export function GroupedFilterBar({ label, searchLabel, search, options, value, onChange }: {
  label: string;
  searchLabel: string;
  search: Pick<TextInputProps, "value" | "onChange" | "onKeyDown">;
  options: { value: string; label: string }[];
  value: string;
  onChange: (value: string) => void;
}) {
  const narrow = useIsNarrow();
  return (
    <FilterBar label={searchLabel} foldOnNarrow>
      <TextInput {...search} type="search" label={searchLabel} isLabelHidden startIcon="search"
        placeholder={narrow ? translate("filterSearch") : searchLabel} />
      {narrow ? (
        <FilterSelector isScope isViewSwitch isLabelHidden label={label} options={options} value={value} onChange={onChange} />
      ) : (
        <SegmentedControl label={label} value={value} onChange={onChange}>
          {options.map((option) => <SegmentedControlItem key={option.value} {...option} />)}
        </SegmentedControl>
      )}
    </FilterBar>
  );
}
