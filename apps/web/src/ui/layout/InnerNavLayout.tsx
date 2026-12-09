import { Divider } from "@astryxdesign/core/Divider";
import { Heading } from "@astryxdesign/core/Heading";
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
  type MouseEvent,
  type ReactNode,
} from "react";
import { useIsCompact, useIsNarrow } from "../breakpoints";
import { Mark } from "../marks/Mark";
import type { MarkRef } from "../marks/manifest";
import { PageHostProvider } from "./PageHostContext";
import "./inner-nav.css";

export type InnerNavItem = {
  id: string;
  label: string;
  href?: string;
  startContent?: ReactNode;
  endContent?: ReactNode;
  onClick?: (event: MouseEvent) => void;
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
  /** Optional explicit list density override for internal `src/ui` callers. */
  density?: "compact" | "balanced" | "spacious";
  children: ReactNode;
};

type SelectorOptions = ComponentProps<typeof Selector>["options"];

/**
 * Nested area navigation frame (IAN-601, SPEC §5.2 & §6.1.2, `[T:settings-sidebar:270-343]`):
 * - >= 1024 px (`!useIsCompact()`): `Layout` with a 240 px scrollable `LayoutPanel` (`role="navigation"`)
 *   beside the child `Page` (passed directly in `content` so `scrollRestoration.ts` keeps finding the
 *   child `Page`'s `LayoutContent`). Scrolls the selected item into view when `activeId` changes.
 * - < 1024 px (`useIsCompact()`): omits the side panel and supplies an Astryx `Selector` section picker
 *   through `PageHostProvider` at the top of the hosted `Page`'s header (`width="100%"` below 640 px).
 */
export function InnerNavLayout({
  label,
  heading,
  mark,
  groups,
  activeId,
  onSelect,
  kind = "default",
  density,
  children,
}: InnerNavLayoutProps) {
  const isCompact = useIsCompact();
  const isNarrow = useIsNarrow();
  const panelRef = useRef<HTMLDivElement>(null);
  const groupIdPrefix = useId();
  const resolvedDensity = density ?? (kind === "settings" ? "spacious" : "balanced");

  const nonEmptyGroups = useMemo(
    () => groups.filter((group) => group.items.length > 0),
    [groups],
  );

  const itemCount = useMemo(
    () => nonEmptyGroups.reduce((total, group) => total + group.items.length, 0),
    [nonEmptyGroups],
  );

  useEffect(() => {
    if (isCompact) return;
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

  if (isCompact) {
    const picker = itemCount > 0 ? (
      <div className="oc-inner-nav-picker">
        <Selector
          label={label}
          value={activeId}
          options={selectorOptions}
          presentation="adaptive"
          width={isNarrow ? "100%" : undefined}
          onChange={(value) => {
            if (value && value !== activeId) onSelect(value);
          }}
        />
      </div>
    ) : undefined;

    return <PageHostProvider sectionPicker={picker}>{children}</PageHostProvider>;
  }

  const headingNode = mark ? (
    <div className="oc-inner-nav-heading">
      <Mark {...mark} size="lg">
        <Heading level={2}>{heading}</Heading>
      </Mark>
    </div>
  ) : (
    <Heading level={2} className="oc-inner-nav-heading">
      {heading}
    </Heading>
  );

  return (
    <Layout
      height="fill"
      start={
        <LayoutPanel
          ref={panelRef}
          hasDivider
          isScrollable
          role="navigation"
          label={label}
          width={240}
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
                            label={item.label}
                            href={item.href}
                            startContent={item.startContent}
                            endContent={item.endContent}
                            isSelected={isSelected}
                            aria-current={isSelected ? "page" : undefined}
                            onClick={item.href ? undefined : (item.onClick ?? (() => onSelect(item.id)))}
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
      }
      content={children}
    />
  );
}
