import { Layout, LayoutContent, LayoutHeader } from "@astryxdesign/core/Layout";
import { VStack } from "@astryxdesign/core/VStack";
import { useEffect, useState, type ReactNode } from "react";
import { useIsNarrow } from "../breakpoints";
import {
  HeaderAreasContext,
  PageHeader,
  useHeaderAreasController,
  type PageHeaderProps,
} from "../PageHeader";
import "../ui.css";
import { InsidePageContext, useShellPageContext } from "./PageContext";

export type PageType =
  | "register"
  | "record"
  | "connection"
  | "settings"
  | "form"
  | "overview"
  | "split";

const FOCUSABLE_SELECTOR = [
  "a[href]",
  "button:not([disabled])",
  "input:not([disabled]):not([type='hidden'])",
  "select:not([disabled])",
  "textarea:not([disabled])",
  "summary",
  "[contenteditable='true']",
  "[contenteditable='']",
  "[tabindex]:not([tabindex='-1'])",
].join(", ");

const CONTENT_WIDTH_BY_TYPE: Record<PageType, number | undefined> = {
  register: undefined,
  overview: undefined,
  split: undefined,
  record: 960,
  connection: 960,
  settings: 960,
  form: 640,
};

export type PageProps = Partial<PageHeaderProps> & {
  /** Page type deciding frame and `contentWidth` (LAYOUT-SPEC §2). */
  type: PageType;
  /** Register filter row (`FilterBar`) or section switcher pinned inside `LayoutHeader` ([T:table-filter:4370]). */
  toolbar?: ReactNode;
  /** Record tabs (`TabList`) sitting directly on the header divider (`paddingBlockEnd={0}`, [T:detail-page:180]). */
  tabs?: ReactNode;
  /** Record-level or connection-level `Facts` strip rendered above regions with a divider between them. */
  facts?: ReactNode;
  /** Page-level `Banner` rendered above `facts` and regions without drawing a divider beneath itself. */
  notice?: ReactNode;
  /** Drawers and dialogs owned by the screen, rendered outside the region divider stack. */
  overlays?: ReactNode;
  /** Suppresses the `LayoutHeader` slot while a dedicated record skeleton is shown. */
  hideHeader?: boolean;
  /** Marks the content area busy while refreshing. */
  isBusy?: boolean;
  /** Landmark role for standalone pages outside `AppShell`; omit inside `AppShell` which owns `<main>`. */
  contentRole?: "main";
  /** Optional DOM id attached to the page frame wrapper (e.g. `#engagement-detail`, `#finding-detail`). */
  id?: string;
  children?: ReactNode;
};

/**
 * The one page frame for every screen in Open Compliance (LAYOUT-SPEC §1, §2, §3 and §6).
 *
 * Responsive contract (LAYOUT-SPEC §6):
 * - Navigation: >=1024 rail | 640-1023 mobile drawer | <640 mobile drawer (`AppShell mobileNav.breakpoint="lg"`)
 * - Page header actions: >=1024 on title row | 640-1023 on title row | <640 stack full width (`useIsNarrow` in `PageHeader`)
 * - Register table: >=1024 columns | 640-1023 columns | <640 stacked rows (`useIsNarrow` in `RegisterTable`)
 * - Capped column (record/connection/settings=960, form=640): >=1024 capped | 640-1023 fills | <640 fills (`Layout contentWidth`)
 * - Facts, TileGrid, SettingsGroup: reflow automatically (`MetadataList columns="multi"`, `Grid columns={{minWidth, max}}`)
 * - Split reading pane: >=1024 side by side resizable (`useResizable`) | <1024 stacked with Divider (`useIsCompact` in `SplitView`)
 * - Peek and FormDrawer: >=640 400 / wide | <640 full width (`experimental.isFullWidthOnMobile`)
 */
export function Page({
  type,
  title,
  mark,
  status,
  description,
  breadcrumbs,
  primaryAction,
  secondaryActions,
  actions,
  headingId,
  headingRef,
  toolbar,
  tabs,
  facts,
  notice,
  overlays,
  hideHeader = false,
  isBusy,
  contentRole,
  id,
  children,
}: PageProps) {
  const shell = useShellPageContext();
  const isNarrow = useIsNarrow();
  const isAutoHeight = isNarrow && contentRole !== "main";
  const isRecord = type === "record";
  const [scrollEl, setScrollEl] = useState<HTMLDivElement | null>(null);
  const [bodyEl, setBodyEl] = useState<HTMLElement | null>(null);
  const [tabsContainer, setTabsContainer] = useState<HTMLDivElement | null>(null);

  useEffect(() => {
    if (!bodyEl || !scrollEl || type === "split" || isAutoHeight) {
      scrollEl?.removeAttribute("tabindex");
      return;
    }
    const syncFocusable = () => {
      const scrollable = scrollEl.scrollHeight > scrollEl.clientHeight + 1 || scrollEl.scrollWidth > scrollEl.clientWidth + 1;
      const hasFocusable = scrollEl.querySelector(FOCUSABLE_SELECTOR) !== null;
      if (scrollable && !hasFocusable) {
        if (scrollEl.getAttribute("tabindex") !== "0") scrollEl.setAttribute("tabindex", "0");
      } else if (scrollEl.hasAttribute("tabindex")) {
        scrollEl.removeAttribute("tabindex");
      }
    };
    syncFocusable();
    const mutationObserver = typeof MutationObserver !== "undefined" ? new MutationObserver(syncFocusable) : null;
    mutationObserver?.observe(scrollEl, {
      childList: true,
      subtree: true,
      attributes: true,
      attributeFilter: ["disabled", "tabindex", "href", "hidden", "contenteditable", "type"],
    });
    const resizeObserver = typeof ResizeObserver !== "undefined" ? new ResizeObserver(syncFocusable) : null;
    resizeObserver?.observe(scrollEl);
    resizeObserver?.observe(bodyEl);
    return () => {
      mutationObserver?.disconnect();
      resizeObserver?.disconnect();
    };
  }, [bodyEl, scrollEl, type, isAutoHeight]);

  // Keep the active tab cleanly visible clear of TabList's `<`/`>` scroll arrows on narrow viewports
  // (pin tabs clear of the right arrow left, pin the last tab or right-aligned tabs full right so the
  // right arrow clears, center middle tabs), while guarding programmatic scrolls and non-user scroll
  // settling so manual wheel, touch, and arrow-button scrolling are never overridden until the active
  // tab actually changes, and async label/font growth before user scroll always realigns cleanly.
  useEffect(() => {
    if (!tabsContainer) return;

    const TAB_SELECTOR = '[role="tab"], [data-tab-value]';
    const ARROW_CLEARANCE_PX = 52;
    let rafIds: number[] = [];
    let settleTimer: number | null = null;
    let lastAlignedKey = "";
    let lastActiveTabKey: string | null = null;
    let lastAlignedScrollLeft: number | null = null;
    let lastAlignedMaxScroll: number | null = null;
    let userScrolled = false;
    let isProgrammaticScroll = false;
    let programmaticTargetLeft: number | null = null;
    let programmaticRafIds: number[] = [];
    let cancelled = false;
    const observedResizeEls = new Set<Element>();
    let resizeObserver: ResizeObserver | null = null;

    const isActiveTab = (tab: HTMLElement): boolean =>
      tab.getAttribute("aria-selected") === "true" ||
      tab.getAttribute("aria-current") === "true" ||
      tab.getAttribute("aria-current") === "page" ||
      tab.hasAttribute("data-selected");

    const getActiveTabKey = (tab: HTMLElement, index: number): string =>
      tab.getAttribute("data-tab-value") || tab.getAttribute("id") || String(index);

    const findActiveTab = (): {
      allTabs: HTMLElement[];
      activeIndex: number;
      activeTab: HTMLElement;
      activeTabKey: string;
    } | null => {
      const allTabs = Array.from(tabsContainer.querySelectorAll<HTMLElement>(TAB_SELECTOR));
      if (allTabs.length === 0) return null;
      const activeIndex = allTabs.findIndex(isActiveTab);
      if (activeIndex < 0) return null;
      const activeTab = allTabs[activeIndex];
      if (!activeTab) return null;
      return {
        allTabs,
        activeIndex,
        activeTab,
        activeTabKey: getActiveTabKey(activeTab, activeIndex),
      };
    };

    const findScroller = (activeTab: HTMLElement): HTMLElement | null => {
      let current: HTMLElement | null = activeTab.parentElement;
      while (current && current !== tabsContainer) {
        if (current.scrollWidth > current.clientWidth + 1) {
          return current;
        }
        current = current.parentElement;
      }
      return null;
    };

    const syncResizeTargets = (activeTab?: HTMLElement | null) => {
      if (!resizeObserver) return;
      const nextTargets = new Set<Element>([tabsContainer]);
      if (activeTab && tabsContainer.contains(activeTab)) {
        nextTargets.add(activeTab);
        if (activeTab.parentElement && tabsContainer.contains(activeTab.parentElement)) {
          nextTargets.add(activeTab.parentElement);
        }
      }
      for (const el of observedResizeEls) {
        if (!nextTargets.has(el)) {
          resizeObserver.unobserve(el);
          observedResizeEls.delete(el);
        }
      }
      for (const el of nextTargets) {
        if (!observedResizeEls.has(el)) {
          resizeObserver.observe(el);
          observedResizeEls.add(el);
        }
      }
    };

    const clearProgrammaticGuard = () => {
      for (const id of programmaticRafIds) cancelAnimationFrame(id);
      programmaticRafIds = [];
      isProgrammaticScroll = false;
      programmaticTargetLeft = null;
    };

    const clearScheduled = () => {
      for (const id of rafIds) cancelAnimationFrame(id);
      rafIds = [];
      if (settleTimer !== null) {
        window.clearTimeout(settleTimer);
        settleTimer = null;
      }
    };

    const alignActiveTab = (force: boolean) => {
      const activeInfo = findActiveTab();
      if (!activeInfo) return;
      const { allTabs, activeIndex, activeTab, activeTabKey } = activeInfo;
      syncResizeTargets(activeTab);
      if (activeTabKey !== lastActiveTabKey) {
        userScrolled = false;
        lastAlignedKey = "";
        lastAlignedScrollLeft = null;
        lastAlignedMaxScroll = null;
        lastActiveTabKey = activeTabKey;
      }
      if (userScrolled) return;

      const scroller = findScroller(activeTab);
      if (!scroller) return;

      const maxScroll = Math.max(0, scroller.scrollWidth - scroller.clientWidth);
      if (maxScroll <= 1) {
        lastAlignedScrollLeft = null;
        lastAlignedMaxScroll = null;
        return;
      }

      const stateKey = [
        activeTabKey,
        activeTab.textContent ?? "",
        Math.round(scroller.clientWidth),
        Math.round(scroller.scrollWidth),
        Math.round(activeTab.offsetLeft),
        Math.round(activeTab.offsetWidth),
      ].join("|");
      if (!force && stateKey === lastAlignedKey) return;

      const scrollerRect = scroller.getBoundingClientRect();
      const tabRect = activeTab.getBoundingClientRect();
      const tabLeftInScroller = (tabRect.left - scrollerRect.left) + scroller.scrollLeft;
      const tabRightInScroller = tabLeftInScroller + tabRect.width;

      let targetLeft: number;
      if (activeIndex === 0 || tabRightInScroller <= scroller.clientWidth - ARROW_CLEARANCE_PX) {
        targetLeft = 0;
      } else if (activeIndex === allTabs.length - 1 || tabLeftInScroller >= maxScroll + ARROW_CLEARANCE_PX) {
        targetLeft = maxScroll;
      } else {
        const tabCenterInScroller = tabLeftInScroller + tabRect.width / 2;
        targetLeft = Math.max(0, Math.min(maxScroll, tabCenterInScroller - scroller.clientWidth / 2));
      }

      if (Math.abs(scroller.scrollLeft - targetLeft) > 1) {
        clearProgrammaticGuard();
        isProgrammaticScroll = true;
        scroller.scrollTo({ left: targetLeft, behavior: "instant" });
        scroller.scrollLeft = targetLeft;
        // Read back clamped/rounded scrollLeft after assignment so async scroll events match reliably.
        programmaticTargetLeft = scroller.scrollLeft;
        lastAlignedScrollLeft = scroller.scrollLeft;
        lastAlignedMaxScroll = maxScroll;
        scroller.dispatchEvent(new Event("scroll"));
        programmaticRafIds.push(requestAnimationFrame(() => {
          programmaticRafIds.push(requestAnimationFrame(() => {
            programmaticRafIds = [];
            isProgrammaticScroll = false;
            programmaticTargetLeft = null;
          }));
        }));
      } else {
        // Record the already-aligned offset so queued native scroll events from TabList mount do not
        // masquerade as manual user scrolling and block subsequent async label realignment.
        lastAlignedScrollLeft = scroller.scrollLeft;
        lastAlignedMaxScroll = maxScroll;
      }
      lastAlignedKey = stateKey;
    };

    const scheduleAlign = (force = false) => {
      clearScheduled();
      const run = () => alignActiveTab(force);
      rafIds.push(requestAnimationFrame(() => {
        run();
        rafIds.push(requestAnimationFrame(run));
      }));
      settleTimer = window.setTimeout(() => {
        settleTimer = null;
        if (!userScrolled) alignActiveTab(true);
      }, 150);
    };

    const onScroll = (event: Event) => {
      const target = event.target instanceof HTMLElement ? event.target : null;
      if (!target || !tabsContainer.contains(target) || target.scrollWidth <= target.clientWidth + 1) return;
      const currentScrollLeft = target.scrollLeft;
      const currentMaxScroll = Math.max(0, target.scrollWidth - target.clientWidth);
      if (
        isProgrammaticScroll
        && programmaticTargetLeft !== null
        && Math.abs(currentScrollLeft - programmaticTargetLeft) <= 2
      ) {
        return;
      }
      if (lastAlignedScrollLeft !== null && Math.abs(currentScrollLeft - lastAlignedScrollLeft) <= 2) {
        return;
      }
      if (
        lastAlignedMaxScroll !== null
        && lastAlignedScrollLeft !== null
        && currentMaxScroll < lastAlignedMaxScroll - 1
        && Math.abs(lastAlignedScrollLeft - lastAlignedMaxScroll) <= 2
        && Math.abs(currentScrollLeft - currentMaxScroll) <= 2
      ) {
        lastAlignedScrollLeft = currentScrollLeft;
        lastAlignedMaxScroll = currentMaxScroll;
        return;
      }
      clearProgrammaticGuard();
      userScrolled = true;
      clearScheduled();
    };

    const onWheel = (event: WheelEvent) => {
      if (Math.abs(event.deltaX) > 0 || (event.shiftKey && Math.abs(event.deltaY) > 0)) {
        clearProgrammaticGuard();
        userScrolled = true;
        clearScheduled();
      }
    };

    const onTouchMove = () => {
      clearProgrammaticGuard();
      userScrolled = true;
      clearScheduled();
    };

    tabsContainer.addEventListener("scroll", onScroll, { capture: true, passive: true });
    tabsContainer.addEventListener("wheel", onWheel, { passive: true });
    tabsContainer.addEventListener("touchmove", onTouchMove, { passive: true });

    resizeObserver = typeof ResizeObserver !== "undefined"
      ? new ResizeObserver(() => {
          if (!userScrolled) scheduleAlign(false);
        })
      : null;

    alignActiveTab(true);
    scheduleAlign(true);
    syncResizeTargets(findActiveTab()?.activeTab);

    const mutationObserver = typeof MutationObserver !== "undefined"
      ? new MutationObserver((records) => {
          const activeInfo = findActiveTab();
          const activeChanged = activeInfo !== null && activeInfo.activeTabKey !== lastActiveTabKey;
          if (userScrolled && !activeChanged) return;
          const relevant = activeChanged || records.some((record) => {
            const targetEl = record.target instanceof Element ? record.target : record.target.parentElement;
            if (!targetEl) return false;
            if (record.type === "characterData") {
              return tabsContainer.contains(targetEl);
            }
            return Boolean(targetEl.closest(TAB_SELECTOR) || targetEl.querySelector(TAB_SELECTOR));
          });
          if (!relevant) return;
          if (activeInfo) syncResizeTargets(activeInfo.activeTab);
          scheduleAlign(false);
        })
      : null;
    mutationObserver?.observe(tabsContainer, {
      attributes: true,
      attributeFilter: ["aria-selected", "aria-current", "data-selected"],
      childList: true,
      characterData: true,
      subtree: true,
    });

    if (typeof document !== "undefined" && document.fonts) {
      void document.fonts.ready.then(() => {
        if (!cancelled && !userScrolled) scheduleAlign(false);
      });
    }

    return () => {
      cancelled = true;
      clearProgrammaticGuard();
      clearScheduled();
      tabsContainer.removeEventListener("scroll", onScroll, { capture: true });
      tabsContainer.removeEventListener("wheel", onWheel);
      tabsContainer.removeEventListener("touchmove", onTouchMove);
      mutationObserver?.disconnect();
      resizeObserver?.disconnect();
      observedResizeEls.clear();
    };
  }, [tabsContainer]);
  const resolvedTitle = title ?? shell?.header?.title;
  const resolvedMark = mark !== undefined ? mark : (isRecord ? undefined : shell?.header?.mark);
  const resolvedDescription = description !== undefined ? description : (isRecord ? undefined : shell?.header?.description);
  const hasExplicitActions = primaryAction !== undefined || secondaryActions !== undefined || actions !== undefined;
  const resolvedActions = hasExplicitActions ? actions : (isRecord ? undefined : shell?.header?.actions);

  const showHeader = !hideHeader && resolvedTitle !== undefined;
  const { headingId: resolvedHeadingId, areas, areaRefs } = useHeaderAreasController(headingId, showHeader);
  const contentWidth = CONTENT_WIDTH_BY_TYPE[type];
  const hasTabs = Boolean(tabs);

  const headerSlot = showHeader ? (
    <LayoutHeader hasDivider padding={6} paddingBlockEnd={hasTabs && !toolbar ? 0 : undefined}>
      <VStack gap={4}>
        <PageHeader
          title={resolvedTitle}
          mark={resolvedMark}
          status={status}
          description={resolvedDescription}
          breadcrumbs={breadcrumbs}
          primaryAction={primaryAction}
          secondaryActions={secondaryActions}
          actions={resolvedActions}
          headingId={resolvedHeadingId}
          headingRef={headingRef}
          areaRefs={areaRefs}
        />
        {tabs && <div ref={setTabsContainer} className="oc-page-tabs">{tabs}</div>}
        {toolbar}
      </VStack>
    </LayoutHeader>
  ) : undefined;

  const contentSlot = type === "split" ? (
    children
  ) : (
    <LayoutContent ref={setScrollEl} padding={6} isScrollable={!isAutoHeight} role={contentRole}>
      <VStack ref={setBodyEl} gap={6} aria-busy={isBusy || undefined} className={isAutoHeight ? "oc-page-body-narrow" : undefined}>
        {shell?.banners}
        {notice}
        <VStack gap={6} className="oc-page-regions">
          {facts}
          {children}
        </VStack>
      </VStack>
    </LayoutContent>
  );

  const layout = (
    <Layout
      height={isAutoHeight ? "auto" : "fill"}
      contentWidth={contentWidth}
      defaultHasDividers={isRecord || undefined}
      header={headerSlot}
      content={contentSlot}
    />
  );

  const wrapped = isRecord && showHeader ? (
    <div
      id={id}
      role="region"
      aria-labelledby={resolvedHeadingId}
      className={isAutoHeight ? "oc-page-region oc-page-region-auto" : "oc-page-region"}
    >
      {layout}
    </div>
  ) : id ? (
    <div id={id} className="oc-page-root">{layout}</div>
  ) : layout;

  return (
    <InsidePageContext.Provider value={true}>
      <HeaderAreasContext.Provider value={areas}>
        {wrapped}
        {overlays}
      </HeaderAreasContext.Provider>
    </InsidePageContext.Provider>
  );
}
