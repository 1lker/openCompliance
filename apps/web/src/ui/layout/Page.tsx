import { Layout, LayoutContent, LayoutHeader } from "@astryxdesign/core/Layout";
import { TabList, type TabListOverflow, type TabListSize } from "@astryxdesign/core/TabList";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { cloneElement, Fragment, isValidElement, useCallback, useEffect, useState, type ReactNode } from "react";
import { useIsAutoHeightViewport, useMediaQuery } from "../breakpoints";
import {
  HeaderAreasContext,
  PageHeader,
  useHeaderAreasController,
  type PageHeaderProps,
} from "../PageHeader";
import "../ui.css";
import "./page.css";
import "./record-designs.css";
import { ArrivalBackLink } from "./ArrivalBackLink";
import { RecordHeaderFacts } from "./Facts";
import { InsidePageContext, useIsInsidePage, useShellPageContext } from "./PageContext";
import { usePageHostContext } from "./PageHostContext";
import { TabPanel } from "./TextHelpers";
import { WayfindingBreadcrumbs } from "./WayfindingBreadcrumbs";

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

const CONTENT_WIDTH_BY_TYPE: Record<PageType, number> = {
  register: 960,
  overview: 960,
  split: 960,
  record: 960,
  connection: 960,
  settings: 960,
  form: 640,
};

/** Record tabs are control height (`sm`) at a fine pointer from 640 px; touch and narrow keep the Astryx default. */
const TAB_CONTROL_SIZE_MEDIA_QUERY = "(pointer: fine) and (width >= 40rem)";

/**
 * Design exploration (16 Dec 2026, not for merge): `localStorage["oc-record-design"]` = "a" | "b" | "c" switches the
 * record page template between three candidate directions so they can be compared on real pages.
 */
export type RecordDesign = "a" | "b" | "c";
function readRecordDesign(): RecordDesign | null {
  if (typeof window === "undefined") return null;
  const value = window.localStorage.getItem("oc-record-design");
  return value === "a" || value === "b" || value === "c" ? value : null;
}
function readDemoArrival(): string | null {
  if (typeof window === "undefined") return null;
  return window.localStorage.getItem("oc-demo-arrival");
}

const TAB_SELECTOR = '[role="tab"], [data-tab-value]';
const TAB_STOP_SELECTOR = '[role="tab"], [data-tab-value], [data-tab-menu]';

function getActiveTabValue(tabs: ReactNode): string | undefined {
  if (!isValidElement<{ value?: unknown; current?: unknown; currentId?: unknown }>(tabs)) return undefined;
  if (typeof tabs.props.value === "string") return tabs.props.value;
  if (typeof tabs.props.current === "string") return tabs.props.current;
  if (typeof tabs.props.currentId === "string") return tabs.props.currentId;
  return undefined;
}

function findActiveTab(container: HTMLElement, activeValue: string | undefined): HTMLElement | null {
  const tabs = container.querySelectorAll<HTMLElement>(TAB_SELECTOR);
  if (activeValue !== undefined) {
    for (const tab of tabs) {
      if (tab.getAttribute("data-tab-value") === activeValue) return tab;
    }
  }
  for (const tab of tabs) {
    if (
      tab.getAttribute("aria-selected") === "true" ||
      tab.getAttribute("aria-current") === "true" ||
      tab.getAttribute("aria-current") === "page" ||
      tab.hasAttribute("data-selected")
    ) {
      return tab;
    }
  }
  return null;
}

function findTabStrip(container: HTMLElement, activeTab: HTMLElement): HTMLElement | null {
  let current: HTMLElement | null = activeTab.parentElement;
  while (current && current !== container) {
    if (current.scrollWidth > current.clientWidth + 1) return current;
    current = current.parentElement;
  }
  return activeTab.parentElement && activeTab.parentElement !== container ? activeTab.parentElement : null;
}

function isFocusOnAnotherTab(container: HTMLElement, activeTab: HTMLElement): boolean {
  const focused = document.activeElement;
  if (!(focused instanceof Element) || !container.contains(focused)) return false;
  const focusedStop = focused.closest(TAB_STOP_SELECTOR);
  return focusedStop !== null && focusedStop !== activeTab;
}

function measureScrollArrowInsets(container: HTMLElement, stripRect: DOMRect): { start: number; end: number } {
  const stripMid = (stripRect.left + stripRect.right) / 2;
  let start = 0;
  let end = 0;
  for (const button of container.querySelectorAll<HTMLButtonElement>("button")) {
    if (button.closest(TAB_STOP_SELECTOR)) continue;
    const rect = button.getBoundingClientRect();
    if (rect.width <= 0 || rect.height <= 0) continue;
    const style = getComputedStyle(button);
    if (style.display === "none" || style.visibility === "hidden") continue;
    if ((rect.left + rect.right) / 2 < stripMid) {
      start = Math.max(start, rect.right - stripRect.left);
    } else {
      end = Math.max(end, stripRect.right - rect.left);
    }
  }
  const fallback = Math.max(start, end);
  return { start: start || fallback, end: end || fallback };
}

/**
 * Aligns an overflowing tab strip on mount and active-tab changes, measuring clearance from the
 * visible scroll arrows' own bounds. Resize realignment runs only when the strip is still at the
 * recorded scroll position and keyboard focus is not on another tab.
 */
function useAlignActiveTabStrip(
  tabsContainer: HTMLDivElement | null,
  activeTabValue: string | undefined,
): void {
  useEffect(() => {
    if (!tabsContainer) return;
    const activeTab = findActiveTab(tabsContainer, activeTabValue);
    if (!activeTab) return;
    const strip = findTabStrip(tabsContainer, activeTab);
    if (!strip) return;

    const isOverflowing = () => strip.scrollWidth > strip.clientWidth + 1;
    let rafId: number | null = null;
    let recordedScrollLeft: number | null = null;
    let wasOverflowing = isOverflowing();
    let lastClientWidth = wasOverflowing ? strip.clientWidth : 0;
    let lastScrollWidth = wasOverflowing ? strip.scrollWidth : 0;
    let lastTabWidth = wasOverflowing ? activeTab.offsetWidth : 0;

    const cancelFrame = () => {
      if (rafId !== null) {
        cancelAnimationFrame(rafId);
        rafId = null;
      }
    };

    const resetOverflowState = () => {
      wasOverflowing = false;
      recordedScrollLeft = null;
      lastClientWidth = 0;
      lastScrollWidth = 0;
      lastTabWidth = 0;
    };

    const isAtRecordedPosition = () =>
      recordedScrollLeft !== null
      && Math.abs(strip.scrollLeft - Math.min(recordedScrollLeft, strip.scrollWidth - strip.clientWidth)) <= 1;

    const align = (checkRecordedPosition: boolean) => {
      rafId = null;
      if (!isOverflowing()) {
        resetOverflowState();
        return;
      }
      if (isFocusOnAnotherTab(tabsContainer, activeTab)) return;
      if (checkRecordedPosition && !isAtRecordedPosition()) return;

      const maxScroll = strip.scrollWidth - strip.clientWidth;
      const stripRect = strip.getBoundingClientRect();
      const tabRect = activeTab.getBoundingClientRect();
      const { start, end } = measureScrollArrowInsets(tabsContainer, stripRect);
      const tabLeft = tabRect.left - stripRect.left + strip.scrollLeft;
      const tabRight = tabLeft + tabRect.width;

      let targetLeft: number;
      if (activeTab === strip.firstElementChild || (end > 0 && tabRight <= stripRect.width - end)) {
        targetLeft = 0;
      } else if (activeTab === strip.lastElementChild || (start > 0 && tabLeft >= maxScroll + start)) {
        targetLeft = maxScroll;
      } else {
        const safeCenter = (start + stripRect.width - end) / 2;
        targetLeft = Math.max(0, Math.min(maxScroll, tabLeft + tabRect.width / 2 - safeCenter));
      }

      if (Math.abs(strip.scrollLeft - targetLeft) > 1) {
        if (typeof strip.scrollTo === "function") {
          strip.scrollTo({ left: targetLeft, behavior: "instant" });
        } else {
          strip.scrollLeft = targetLeft;
        }
        strip.dispatchEvent(new Event("scroll"));
      }
      lastClientWidth = strip.clientWidth;
      lastScrollWidth = strip.scrollWidth;
      lastTabWidth = activeTab.offsetWidth;
      recordedScrollLeft = strip.scrollLeft;
    };

    const scheduleAlign = (checkRecordedPosition: boolean) => {
      cancelFrame();
      rafId = requestAnimationFrame(() => align(checkRecordedPosition));
    };

    if (wasOverflowing) {
      scheduleAlign(false);
    }

    const resizeObserver = typeof ResizeObserver !== "undefined"
      ? new ResizeObserver(() => {
          if (!isOverflowing()) {
            resetOverflowState();
            cancelFrame();
            return;
          }
          const clientWidth = strip.clientWidth;
          const scrollWidth = strip.scrollWidth;
          const tabWidth = activeTab.offsetWidth;
          const sizeChanged =
            clientWidth !== lastClientWidth
            || scrollWidth !== lastScrollWidth
            || tabWidth !== lastTabWidth;
          lastClientWidth = clientWidth;
          lastScrollWidth = scrollWidth;
          lastTabWidth = tabWidth;
          if (!wasOverflowing) {
            wasOverflowing = true;
            scheduleAlign(false);
            return;
          }
          if (sizeChanged && !isFocusOnAnotherTab(tabsContainer, activeTab) && isAtRecordedPosition()) {
            scheduleAlign(true);
          }
        })
      : null;

    resizeObserver?.observe(strip);
    resizeObserver?.observe(activeTab);

    return () => {
      cancelFrame();
      resizeObserver?.disconnect();
    };
  }, [tabsContainer, activeTabValue]);
}

export type PageProps = Partial<PageHeaderProps> & {
  /** Page type deciding frame and `contentWidth` (LAYOUT-SPEC §2). */
  type: PageType;
  /** Register filter row (`FilterBar`) or section switcher pinned inside `LayoutHeader` ([T:table-filter:4370]). */
  toolbar?: ReactNode;
  /** Record tabs (`TabList`) sitting directly on the header divider (`paddingBlockEnd={0}`, [T:detail-page:180]). */
  tabs?: ReactNode;
  /**
   * The current tab's panel, for `tabs` that switch the content in place (`TabList role="tablist"`): the content is
   * wrapped in a `TabPanel` with this `id`, named by the tab whose `id` is `labelledBy` (`useTabPanelIds`).
   */
  tabPanel?: { id: string; labelledBy: string };
  /**
   * Record-level or connection-level `Facts` strip. On a record page with a tab row it sits between the title and the
   * tabs, one row of equal columns while every value fits; otherwise it opens the content, above the regions. A pinned
   * header holds it only while it fits one row; as label and value pairs it opens the content and scrolls with it.
   */
  facts?: ReactNode;
  /**
   * The `facts` belong to the current tab only (a record that shows them on one of its tabs): they open that tab's
   * content under the tab row, so the tab row never moves when the reader changes tab.
   */
  factsOnTab?: boolean;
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
 * - Navigation: >=1024 rail | 640-1023 mobile drawer | <640 bottom bar whose More opens the rail in a sheet (`AppShell mobileNav.breakpoint="lg"`, `useIsNarrow` in `WorkspaceShellFrame`)
 * - Page header pinning: >=40rem wide and >=40rem tall pinned | <40rem wide or <40rem tall scrolls with content (`useIsAutoHeightViewport` in `Page`, `SplitView`, `SelectionToolbarSlot`, `SelectionToolbarFrame`)
 * - Page header actions: >=1024 on title row | 640-1023 on title row | <640 stack full width (`useIsNarrow` in `PageHeader`)
 * - Register table: >=1024 columns | 640-1023 columns | <640 stacked rows (`useIsNarrow` in `RegisterTable`)
 * - Content column (R1): every workspace page sits in one centred 960 px column (`Layout contentWidth={960}`),
 *   with short forms keeping their centred 640 px column (`contentWidth={640}`). Below 960 px it fills naturally.
 * - Record header pinning: pins breadcrumb, title, actions, the facts strip while it fits one row, and tabs; description (and facts that fall back to pairs) scroll with the content (IAN-772)
 * - Facts, TileGrid, SettingsGroup: reflow automatically (`MetadataList columns="multi"`, `Grid columns={{minWidth, max}}`)
 * - Split reading pane: >=1024 side by side resizable (`useResizable`) while the split holds both 320 px pane floors | otherwise stacked with Divider, or detail in place of the list (`useIsCompact` and the measured split width in `SplitView`)
 * - Peek and FormDrawer: >=640 400 / wide | <640 full width (`experimental.isFullWidthOnMobile`)
 */
export function Page({
  type,
  title,
  mark,
  status,
  description,
  arrivalBack,
  breadcrumbs,
  primaryAction,
  secondaryActions,
  actions,
  headingId,
  headingRef,
  toolbar,
  tabs,
  tabPanel,
  facts,
  factsOnTab = false,
  notice,
  overlays,
  hideHeader = false,
  isBusy,
  contentRole,
  id,
  children,
}: PageProps) {
  const shell = useShellPageContext();
  const host = usePageHostContext();
  const insidePage = useIsInsidePage();
  const activeHost = insidePage ? undefined : host;
  const effectiveType = activeHost?.pageType ?? type;
  const isAutoHeightViewport = useIsAutoHeightViewport();
  const isAutoHeight = isAutoHeightViewport && contentRole !== "main";
  const isRecord = type === "record";
  const design = isRecord ? readRecordDesign() : null;
  const demoArrival = isRecord ? readDemoArrival() : null;
  const [scrollEl, setScrollEl] = useState<HTMLDivElement | null>(null);
  const [bodyEl, setBodyEl] = useState<HTMLElement | null>(null);
  const [isScrolled, setIsScrolled] = useState(false);
  const [areaTabsContainer, setAreaTabsContainer] = useState<HTMLDivElement | null>(null);
  const [tabsContainer, setTabsContainer] = useState<HTMLDivElement | null>(null);
  // While a record's facts open the content because one row did not fit the pinned header: the strip width then.
  const [headerFactsMisfitAt, setHeaderFactsMisfitAt] = useState<number | null>(null);
  const headerFactsMisfit = useCallback((width: number) => setHeaderFactsMisfitAt(width), []);
  // Back in the header once one row fits a wider strip than the one it did not fit, so the facts never flip at one width.
  const headerFactsFit = useCallback(
    (width: number) => setHeaderFactsMisfitAt((misfitAt) => (misfitAt !== null && width > misfitAt ? null : misfitAt)),
    [],
  );
  const tabControlSize: TabListSize | undefined = useMediaQuery(TAB_CONTROL_SIZE_MEDIA_QUERY) ? "sm" : undefined;

  useEffect(() => {
    if (!scrollEl || effectiveType === "split" || isAutoHeight) {
      setIsScrolled(false);
      return;
    }
    const syncScrolled = () => {
      const next = scrollEl.scrollTop > 0;
      setIsScrolled((prev) => (prev === next ? prev : next));
    };
    syncScrolled();
    scrollEl.addEventListener("scroll", syncScrolled, { passive: true });
    return () => {
      scrollEl.removeEventListener("scroll", syncScrolled);
    };
  }, [scrollEl, effectiveType, isAutoHeight]);

  useEffect(() => {
    if (!bodyEl || !scrollEl || effectiveType === "split" || isAutoHeight) {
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
  }, [bodyEl, scrollEl, effectiveType, isAutoHeight]);

  const areaTabsNode = activeHost?.areaTabs ?? undefined;
  const resolvedAreaTabs =
    areaTabsNode
    && isValidElement<{ hasDivider?: boolean }>(areaTabsNode)
    && typeof areaTabsNode.type !== "string"
    && areaTabsNode.type !== Fragment
      ? cloneElement(areaTabsNode, { hasDivider: false })
      : areaTabsNode;

  const resolvedTabs =
    tabs
    && isValidElement<{ isFullBleed?: boolean; overflow?: TabListOverflow; size?: TabListSize }>(tabs)
    && tabs.type === TabList
      ? cloneElement(tabs, {
          isFullBleed: tabs.props.isFullBleed ?? false,
          overflow: tabs.props.overflow ?? "scroll",
          size: tabs.props.size ?? tabControlSize,
        })
      : tabs;
  const isFullBleedTabs = Boolean(
    resolvedTabs
    && isValidElement<{ isFullBleed?: boolean }>(resolvedTabs)
    && resolvedTabs.props.isFullBleed,
  );
  const isTabListRow = isValidElement(resolvedTabs) && resolvedTabs.type === TabList;
  const tabsWrapperClass = isFullBleedTabs
    ? "oc-page-tabs oc-page-tabs-bleed"
    : isTabListRow
      ? "oc-page-tabs oc-page-tabs-list"
      : "oc-page-tabs";

  const activeAreaTabValue = getActiveTabValue(resolvedAreaTabs);
  const activeTabValue = getActiveTabValue(resolvedTabs);
  useAlignActiveTabStrip(areaTabsContainer, activeAreaTabValue);
  useAlignActiveTabStrip(tabsContainer, activeTabValue);

  const resolvedTitle = activeHost?.title ?? title ?? activeHost?.fallbackTitle ?? shell?.header?.title;
  const resolvedMark =
    activeHost?.mark !== undefined
      ? (activeHost.mark ?? undefined)
      : (mark !== undefined ? mark : (activeHost?.fallbackMark ?? (isRecord ? undefined : shell?.header?.mark)));
  const resolvedDescription =
    activeHost?.description !== undefined
      ? activeHost.description
      : (description !== undefined ? description : (isRecord ? undefined : shell?.header?.description));
  const hasExplicitActions = primaryAction !== undefined || secondaryActions !== undefined || actions !== undefined;
  const resolvedActions = hasExplicitActions ? actions : (isRecord ? undefined : shell?.header?.actions);
  const resolvedArrivalBack =
    arrivalBack !== undefined
      ? arrivalBack
      : activeHost?.arrivalBack
        ? <ArrivalBackLink {...activeHost.arrivalBack} />
        : demoArrival
          ? <ArrivalBackLink label={demoArrival} href="/my-work" />
          : undefined;
  const resolvedBreadcrumbs = (
    <WayfindingBreadcrumbs
      areaBreadcrumbs={activeHost?.areaBreadcrumbs}
      screenBreadcrumbs={breadcrumbs}
      hasAreaTabs={Boolean(resolvedAreaTabs)}
      title={resolvedTitle}
    />
  );

  const showHeader = !hideHeader && resolvedTitle !== undefined;
  const hidesHeaderDescription =
    type === "register"
    || type === "overview"
    || type === "split"
    || type === "settings"
    || effectiveType === "register"
    || effectiveType === "overview"
    || effectiveType === "split"
    || effectiveType === "settings";
  const shellHeader = !isRecord ? shell?.header : undefined;
  const shellHeadingId =
    shellHeader?.headingId !== undefined
    && (
      activeHost?.title !== undefined
      || activeHost?.fallbackTitle !== undefined
      || title === undefined
      || title === shellHeader.title
    )
      ? shellHeader.headingId
      : undefined;
  const effectiveHeadingId = shellHeadingId ?? headingId;
  const aliasedHeadingId =
    shellHeadingId !== undefined && headingId && headingId !== shellHeadingId ? headingId : undefined;
  const { headingId: resolvedHeadingId, areas, areaRefs } = useHeaderAreasController(
    effectiveHeadingId,
    showHeader,
    aliasedHeadingId,
  );
  const contentWidth = design === "b" || design === "c" ? 1200 : design === "a" ? 1040 : CONTENT_WIDTH_BY_TYPE[effectiveType];
  const recordDescription = showHeader && isRecord && resolvedDescription ? (
    <Text color="secondary" className="oc-header-description">{resolvedDescription}</Text>
  ) : null;
  // A record's facts sit between its title and its tab row (record-page-body anatomy), so they read the same on every
  // tab; the description stays under the tabs and scrolls with the content. Without a tab row, or when they belong to
  // one tab (`factsOnTab`), they open the content. A pinned header keeps them only on one row; as pairs they open the
  // content and scroll with it, until one row fits again.
  const hasTabRow = Boolean(resolvedTabs || resolvedAreaTabs);
  const asideFacts = design === "b" && showHeader && isRecord && facts ? facts : undefined;
  const recordHeaderFacts = !asideFacts && showHeader && isRecord && hasTabRow && !factsOnTab && facts ? facts : undefined;
  const headerPinned = !isAutoHeight;
  const factsInHeader = Boolean(recordHeaderFacts) && (design !== null || !headerPinned || headerFactsMisfitAt === null);
  const noop = useCallback(() => {}, []);
  const headerFacts = recordHeaderFacts && factsInHeader ? (
    <RecordHeaderFacts place="header" pinned={headerPinned} onRowMisfit={design ? noop : headerFactsMisfit} onRowFits={design ? noop : headerFactsFit}>
      {recordHeaderFacts}
    </RecordHeaderFacts>
  ) : undefined;
  const contentFacts = asideFacts ? undefined : recordHeaderFacts ? (factsInHeader ? undefined : (
    <RecordHeaderFacts place="content" pinned={headerPinned} onRowMisfit={headerFactsMisfit} onRowFits={headerFactsFit}>
      {recordHeaderFacts}
    </RecordHeaderFacts>
  )) : facts;
  const tabsInContent = design === "c" && Boolean(resolvedTabs) && !resolvedAreaTabs;
  const recordIntro = recordDescription && contentFacts ? (
    <VStack gap={4}>
      {recordDescription}
      {contentFacts}
    </VStack>
  ) : (recordDescription ?? contentFacts);

  const headerClassName = [
    "oc-layout-header",
    isFullBleedTabs ? "oc-page-header-bleed" : undefined,
    isScrolled ? "oc-layout-header-scrolled" : undefined,
  ].filter(Boolean).join(" ");

  const headerSlot = showHeader ? (
    <LayoutHeader
      padding={6}
      paddingBlockEnd={3}
      className={headerClassName}
      data-oc-scrolled={isScrolled ? "true" : undefined}
    >
      <VStack gap={4}>
        <PageHeader
          title={resolvedTitle}
          mark={resolvedMark}
          status={status}
          description={isRecord || hidesHeaderDescription ? undefined : resolvedDescription}
          arrivalBack={resolvedArrivalBack}
          breadcrumbs={resolvedBreadcrumbs}
          primaryAction={primaryAction}
          secondaryActions={secondaryActions}
          actions={resolvedActions}
          headingId={resolvedHeadingId}
          headingRef={headingRef}
          titleSize={activeHost?.titleSize}
          areaRefs={areaRefs}
        />
        {headerFacts}
        {tabsInContent ? null : resolvedAreaTabs && resolvedTabs ? (
          <VStack gap={2}>
            <div ref={setAreaTabsContainer} className="oc-page-tabs">{resolvedAreaTabs}</div>
            <div ref={setTabsContainer} className={tabsWrapperClass}>{resolvedTabs}</div>
          </VStack>
        ) : resolvedAreaTabs ? (
          <div ref={setAreaTabsContainer} className="oc-page-tabs">{resolvedAreaTabs}</div>
        ) : resolvedTabs ? (
          <div ref={setTabsContainer} className={tabsWrapperClass}>{resolvedTabs}</div>
        ) : null}
        {toolbar}
      </VStack>
    </LayoutHeader>
  ) : undefined;

  const bodyClassName = isAutoHeight ? "oc-page-body-narrow" : undefined;
  const hasCompactHeaderHandoff = showHeader && Boolean(toolbar || resolvedAreaTabs || resolvedTabs);
  const contentClassName = hasCompactHeaderHandoff
    ? "oc-page-content-compact-top"
    : showHeader
      ? "oc-page-content-after-header"
      : undefined;

  const contentSlot = effectiveType === "split" ? (
    <div className="oc-page-split-frame">
      <Layout height={isAutoHeight ? "auto" : "fill"} content={children} />
    </div>
  ) : (
    <LayoutContent
      ref={setScrollEl}
      padding={6}
      className={contentClassName}
      isScrollable={!isAutoHeight}
      role={contentRole}
    >
      <VStack ref={setBodyEl} gap={6} aria-busy={isBusy || undefined} className={bodyClassName}>
        {shell?.banners}
        {notice}
        <VStack gap={6} className="oc-page-regions">
          {recordIntro}
          {design && (asideFacts || tabsInContent) ? (
            <div className="oc-rv-columns" data-oc-rv-columns={design}>
              {tabsInContent ? (
                <div className="oc-rv-nav">
                  <div ref={setTabsContainer} className={tabsWrapperClass}>{resolvedTabs}</div>
                </div>
              ) : null}
              <div className="oc-rv-main">
                {tabPanel ? <TabPanel id={tabPanel.id} aria-labelledby={tabPanel.labelledBy}>{children}</TabPanel> : children}
              </div>
              {asideFacts ? (
                <aside className="oc-rv-aside" aria-label="Properties">
                  <Text type="label" weight="medium" display="block">Properties</Text>
                  {asideFacts}
                </aside>
              ) : null}
            </div>
          ) : tabPanel ? <TabPanel id={tabPanel.id} aria-labelledby={tabPanel.labelledBy}>{children}</TabPanel> : children}
        </VStack>
      </VStack>
    </LayoutContent>
  );

  const layout = (
    <Layout
      height={isAutoHeight ? "auto" : "fill"}
      contentWidth={contentWidth}
      className={contentWidth === 640 ? "oc-page-layout oc-page-layout-narrow" : "oc-page-layout"}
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
      data-oc-record-design={design ?? undefined}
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
