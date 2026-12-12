import { Divider } from "@astryxdesign/core/Divider";
import { Layout, LayoutPanel } from "@astryxdesign/core/Layout";
import { List, ListItem } from "@astryxdesign/core/List";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import {
  Fragment,
  useEffect,
  useId,
  useMemo,
  useRef,
  type ComponentProps,
  type ReactNode,
} from "react";
import { useIsAutoHeightViewport, useIsCompact, useIsNarrow } from "../breakpoints";
import { Mark } from "../marks/Mark";
import type { MarkRef } from "../marks/manifest";
import { PageHostProvider } from "./PageHostContext";
import { useReportInnerSidebar } from "./RailInnerSidebarContext";
import "../shell.css";
import "./inner-nav.css";

export type InnerNavItem = {
  id: string;
  label: string;
  href?: string;
  startContent?: ReactNode;
  endContent?: ReactNode;
};

export type InnerNavGroup = {
  id: string;
  title?: string;
  items: readonly InnerNavItem[];
};

export type InnerNavKind = "default" | "settings";

export type InnerNavLayoutProps = {
  /** Accessible name for the `<LayoutPanel role="navigation">` landmark and `<Selector label>`. */
  label: string;
  /** Heading shown at the top of the desktop inner sidebar (e.g., "Settings", "ISO/IEC 27001", "Connectors", "Sections"). */
  heading: string;
  /** Optional mark beside the heading (e.g. ISO framework mark). */
  mark?: MarkRef;
  /** Groups of items rendered in the inner sidebar (groups separated by `Divider`). */
  groups: readonly InnerNavGroup[];
  /** Currently active item ID. */
  activeId: string;
  /** Called when a section is chosen from the `< 1024 px` `Selector` (or when an item has no `href`). */
  onSelect: (id: string) => void;
  /** Semantic sidebar kind (`"settings"` selects `"spacious"` density per `[T:settings-sidebar:275]`; `"default"` selects `"balanced"`). */
  kind?: InnerNavKind;
  /** Suppresses the `< 1024 px` section picker while keeping the desktop sidebar when `itemCount > 1`. */
  hideCompactPicker?: boolean;
  /** Visually hides the `< 1024 px` section picker's label while keeping `label` as its accessible name. */
  hideCompactPickerLabel?: boolean;
  /** False when this host defers desktop inner-sidebar reporting to a nested child screen. */
  reportPresence?: boolean;
  children: ReactNode;
};

type SelectorOptions = ComponentProps<typeof Selector>["options"];

/**
 * The one desktop width every host shares, in CSS px: the width of the widest inner menu on main, the
 * ISO/IEC 27001 framework workspace menu (199.8 px).
 */
const INNER_NAV_WIDTH = 200;

/**
 * Nested area navigation frame (`[T:settings-sidebar:270-343]`):
 * - >= 1024 px (`!useIsCompact()`): `Layout` with a scrollable `LayoutPanel` (`role="navigation"`,
 *   `INNER_NAV_WIDTH` on every host) beside the child `Page` when `itemCount > 1` (passed directly in
 *   `content` so `scrollRestoration.ts` keeps finding the child `Page`'s `LayoutContent`). Scrolls
 *   the selected item into view when `activeId` changes.
 * - < 1024 px (`useIsCompact()`): omits the side panel, supplies an Astryx `Selector` section picker
 *   through `PageHostProvider` below the hosted `Page`'s header (`width="100%"` below 640 px) when
 *   `itemCount > 1 && !hideCompactPicker` (showing `heading` while the open page is not one of its
 *   items), and forwards `mark` as `fallbackMark`.
 * - When `itemCount <= 1`: omits both panel and picker without remounting `children`.
 */
export function InnerNavLayout({
  label,
  heading,
  mark,
  groups,
  activeId,
  onSelect,
  kind = "default",
  hideCompactPicker = false,
  hideCompactPickerLabel = false,
  reportPresence = true,
  children,
}: InnerNavLayoutProps) {
  const isCompact = useIsCompact();
  const isNarrow = useIsNarrow();
  const isAutoHeight = useIsAutoHeightViewport();
  const panelRef = useRef<HTMLDivElement>(null);
  const groupIdPrefix = useId();
  const resolvedDensity = kind === "settings" ? "spacious" : "balanced";

  const nonEmptyGroups = useMemo(
    () => groups.filter((group) => group.items.length > 0),
    [groups],
  );

  const itemCount = useMemo(
    () => nonEmptyGroups.reduce((total, group) => total + group.items.length, 0),
    [nonEmptyGroups],
  );

  useEffect(() => {
    if (isCompact || itemCount <= 1) return;
    const panel = panelRef.current;
    if (!panel) return;
    const selected = panel.querySelector<HTMLElement>(
      '[aria-current="page"], [aria-current="true"], [aria-selected="true"]',
    );
    if (!selected) return;

    let scroller: HTMLElement = panel;
    for (let node = selected.parentElement; node && node !== panel; node = node.parentElement) {
      const overflowY = window.getComputedStyle(node).overflowY;
      if (overflowY === "auto" || overflowY === "scroll") {
        scroller = node;
        break;
      }
    }

    const scrollerRect = scroller.getBoundingClientRect();
    const itemRect = selected.getBoundingClientRect();
    if (itemRect.top < scrollerRect.top || itemRect.bottom > scrollerRect.bottom) {
      selected.scrollIntoView({ block: "nearest" });
    }
  }, [activeId, isCompact, itemCount]);

  const selectorOptions = useMemo<SelectorOptions>(() => {
    const result: Array<
      | { value: string; label: string }
      | { type: "section"; title: string; options: { value: string; label: string }[] }
    > = [];
    for (const group of nonEmptyGroups) {
      const items = group.items.map((item) => ({ value: item.id, label: item.label }));
      if (group.title) {
        result.push({ type: "section", title: group.title, options: items });
      } else {
        result.push(...items);
      }
    }
    return result;
  }, [nonEmptyGroups]);

  const picker =
    isCompact && itemCount > 1 && !hideCompactPicker ? (
      <div className="oc-inner-nav-picker">
        <Selector
          label={label}
          isLabelHidden={hideCompactPickerLabel}
          value={activeId}
          placeholder={heading}
          options={selectorOptions}
          presentation="adaptive"
          width={isNarrow ? "100%" : undefined}
          onChange={(value) => {
            if (value && value !== activeId) onSelect(value);
          }}
        />
      </div>
    ) : undefined;

  const headingTitle = (
    <Text type="large" weight="semibold" display="block">
      {heading}
    </Text>
  );
  const headingNode = (
    <div className="oc-inner-nav-heading">
      {mark ? <Mark {...mark} size="md">{headingTitle}</Mark> : headingTitle}
    </div>
  );

  const showsInnerSidebar = !isCompact && itemCount > 1;
  useReportInnerSidebar(reportPresence ? showsInnerSidebar : undefined);

  const panel = showsInnerSidebar ? (
    <LayoutPanel
      ref={panelRef}
      width={INNER_NAV_WIDTH}
      hasDivider
      isScrollable={!isAutoHeight}
      role="navigation"
      label={label}
      padding={0}
    >
      <VStack gap={4} className="oc-inner-nav-body">
        {headingNode}
        {nonEmptyGroups.map((group, index) => {
          const groupTitleId = group.title ? `${groupIdPrefix}-${group.id}` : undefined;
          return (
            <Fragment key={group.id}>
              {index > 0 && <Divider />}
              <VStack gap={1}>
                {group.title && (
                  <div className="oc-inner-nav-group-title">
                    <Text id={groupTitleId} type="supporting" color="secondary" weight="medium">
                      {group.title}
                    </Text>
                  </div>
                )}
                <List
                  density={resolvedDensity}
                  aria-labelledby={groupTitleId}
                  aria-label={!groupTitleId && nonEmptyGroups.length === 1 ? label : undefined}
                >
                  {group.items.map((item) => {
                    const isSelected = item.id === activeId;
                    return (
                      <ListItem
                        key={item.id}
                        label={<Text weight={isSelected ? "semibold" : undefined}>{item.label}</Text>}
                        align="first-line"
                        href={item.href}
                        startContent={item.startContent}
                        endContent={item.endContent}
                        className="oc-inner-nav-item oc-link-row"
                        aria-current={isSelected ? "page" : undefined}
                        onClick={item.href ? undefined : () => onSelect(item.id)}
                      />
                    );
                  })}
                </List>
              </VStack>
            </Fragment>
          );
        })}
      </VStack>
    </LayoutPanel>
  ) : undefined;

  return (
    <PageHostProvider
      sectionPicker={picker}
      fallbackMark={isCompact ? mark : undefined}
    >
      <Layout
        height={isAutoHeight ? "auto" : "fill"}
        start={panel}
        content={children}
      />
    </PageHostProvider>
  );
}
