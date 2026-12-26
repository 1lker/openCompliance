import { Actions } from "./Actions";
import { i18n } from "../../i18n";
import { Layout, LayoutContent, LayoutHeader } from "@astryxdesign/core/Layout";
import { TabList, type TabListProps, type TabListSize } from "@astryxdesign/core/TabList";
import { Text } from "@astryxdesign/core/Text";
import { HStack } from "@astryxdesign/core/HStack";
import { VStack } from "@astryxdesign/core/VStack";
import { cloneElement, isValidElement, useCallback, useContext, useEffect, useId, useLayoutEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { useIsAutoHeightViewport, useIsNarrow, useMediaQuery } from "../breakpoints";
import {
  HeaderAreasContext,
  PageHeader,
  useHeaderAreasController,
  type PageHeaderProps,
} from "../PageHeader";
import "../ui.css";
import "./page.css";
import "./record-page.css";
import { PhoneRegisterTabs } from "./ViewTabs";
import { HeaderShortcuts } from "./HeaderShortcuts";
import { ArrivalBackLink } from "./ArrivalBackLink";
import { LeadFactsContext, RecordPropertiesContext } from "./Facts";
import { EmptyStateHeadingLevel } from "../headingLevel";
import { InsidePageContext, useIsInsidePage, useShellPageContext } from "./PageContext";
import { usePageHostContext } from "./PageHostContext";
import { PageSlotsContext, SlottedLeadFactsContext, type PageSlotName, type PageSlotsValue } from "./PageSlot";
import { PhoneTabList } from "./PhoneTabs";
import { RowColumnsScope } from "./Rows";
import { TabPanel } from "./TextHelpers";
import { TopBarTrailSlotContext, TrailTargetProvider } from "./TopBarTrail";
import { trailParent, WayfindingBreadcrumbs } from "./WayfindingBreadcrumbs";

const t = i18n.getFixedT(null, "shell-home");

export type PageType =
  | "register"
  | "record"
  | "connection"
  | "settings"
  | "form"
  | "overview"
  | "dashboard"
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

/** A length expression keeps Astryx's header and scrollable content aligned to the same CSS token. */
const CENTERED_COLUMN = "calc(var(--oc-page-column))";

/** Frame limits include the insets on both sides of the content. */
const FRAME_BY_TYPE = {
  form: "form",
  settings: "standard",
  record: "standard",
  overview: "wide",
  register: "wide",
  dashboard: "wide",
  connection: "wide",
  split: "wide",
} as const satisfies Record<PageType, "form" | "standard" | "wide">;

/** The content width from which a record's facts stand beside it, as `record-page.css` sets it; under it they follow. */
const FACT_COLUMNS_REM = 50;

/** Record tabs are control height (`sm`) at a fine pointer from 640 px; touch and narrow keep the Astryx default. */
const TAB_CONTROL_SIZE_MEDIA_QUERY = "(pointer: fine) and (width >= 40rem)";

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
  /**
   * A record's own text that is part of its data (a processing purpose, a privacy request's description), drawn as the first line of a record page's content. No page draws a description under its
   * title (product owner, 16 Dec 2026), so this is ignored on every other page type.
   */
  summary?: string;
  /** The summary only names the record ("IA-1 · Revision 2"), so it stays in quiet ink above the panel that leads. */
  isSummaryQuiet?: boolean;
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
   * Record-level or connection-level `Facts`. On a record or connection page they fill the Properties panel beside
   * (or, in a narrow column, above) the content, the same on every tab; with `factsOnTab`, or on another page type,
   * they open the content above the regions.
   */
  facts?: ReactNode;
  /** On phones, group actions at their natural width and put Properties after the main content. */
  compactOnPhone?: boolean;
  /** A phone action row at the end of the content, in flow even when pinned. */
  phoneActions?: ReactNode;
  /**
   * The `facts` belong to the current tab only (a record that shows them on one of its tabs): they open that tab's
   * content under the tab row, so the tab row never moves when the reader changes tab.
   */
  factsOnTab?: boolean;
  /**
   * Draws the title, its state, the actions and the way back in an embedded page too. For a record whose name and
   * actions the page around it does not show; without it an embedded page keeps only the state.
   */
  keepsHeaderEmbedded?: boolean;
  /**
   * The facts stand beside the content as one plain narrow column, each label beside its value, with no surface and no
   * heading of their own, and stay in view while the content scrolls.
   */
  plainFacts?: boolean;
  /**
   * The labels of the one to three `plainFacts` that matter first (who owns the record, when it is due, a fact that is
   * late or missing). Where the facts have no room beside the content they stand under the title as pills with the
   * record's state, and the other facts open there behind "N more". Without it the facts follow the content.
   * A connection's first fact, the account it reads, always stands before them.
   */
  leadFacts?: readonly string[];
  /** Shows the pills above the tabs of an embedded page too, which has no title: for facts the work on it depends on, such as whether a long form's draft is saved. */
  keepsLeadFacts?: boolean;
  /** Page-level `Banner` rendered above `facts` and regions without drawing a divider beneath itself. */
  notice?: ReactNode;
  /** Drawers and dialogs owned by the screen, rendered outside the region divider stack. */
  overlays?: ReactNode;
  /** Suppresses the `LayoutHeader` slot while a dedicated record skeleton is shown. */
  hideHeader?: boolean;
  /** `PageSkeleton` only: the page will stand under area tabs its host has not drawn yet, so it takes their frame now. */
  awaitsAreaTabs?: boolean;
  /**
   * `PageSkeleton` only: the header (and a record's summary line) drawn while the page's title is not known yet, in
   * the place `PageHeader` (and `summary`) will take, with the tabs, toolbar and Properties panel around it as usual.
   * A record always uses it (its title is the record's own); another page type uses it only without a title.
   */
  pending?: { header: ReactNode; summary?: ReactNode };
  /** Marks the content area busy while refreshing. */
  isBusy?: boolean;
  /** Landmark role for standalone pages outside `AppShell`; omit inside `AppShell` which owns `<main>`. */
  contentRole?: "main";
  /** Optional DOM id attached to the page frame wrapper (e.g. `#engagement-detail`, `#finding-detail`). */
  id?: string;
  children?: ReactNode;
};

/** Standalone pages have their own landmarks and navigation, but use the same three frames. */
type StandaloneProps =
  | { type: "entry"; id?: string; banner?: ReactNode; children: ReactNode }
  | { type: "setup"; children: ReactNode }
  | { type: "portal"; design?: string; children: ReactNode };

export function Page(props: PageProps | StandaloneProps) {
  let page: ReactNode;
  switch (props.type) {
    case "entry":
      page = (
        <Layout
          height="fill"
          className="oc-page-width-form"
          contentWidth={CENTERED_COLUMN}
          header={props.banner}
          content={(
            <LayoutContent role="main" padding={6} id={props.id} tabIndex={props.id ? -1 : undefined}>
              <VStack gap={6} className="oc-sign-in-content">{props.children}</VStack>
            </LayoutContent>
          )}
        />
      );
      break;
    case "setup":
      page = <main className="oc-ob-form oc-page-width-form">{props.children}</main>;
      break;
    case "portal":
      page = <div className="oc-portal oc-page-width-standard" data-design={props.design}>{props.children}</div>;
      break;
    default:
      return <WorkspacePage {...props} />;
  }
  return <InsidePageContext.Provider value={true}>{page}</InsidePageContext.Provider>;
}

/**
 * The one page frame for every screen in Open Compliance (LAYOUT-SPEC §1, §2, §3 and §6).
 *
 * Responsive contract (LAYOUT-SPEC §6):
 * - Navigation: >=1024 sidebar | <1024 the same sidebar in a sheet from the start edge (`AppShell mobileNav.breakpoint="lg"`)
 * - Page header pinning: >=40rem wide and >=40rem tall pinned | <40rem wide or <40rem tall scrolls with content (`useIsAutoHeightViewport` in `Page`, `SplitView`, `SelectionToolbarSlot`, `SelectionToolbarFrame`)
 * - Page header actions: >=640 on title row | <640 register bar or stacked header (`useIsNarrow` in `PageHeader`)
 * - Register table: >=1024 columns | 640-1023 columns | <640 stacked rows (`useIsNarrow` in `RegisterTable`)
 * - Centre the header, tabs and content as one column in the space remaining beside the rail and any peek.
 * - Record header pinning: pins breadcrumb, title, actions and tabs; the record summary and the content scroll
 * - Facts, TileGrid, SettingsGroup: reflow automatically (`MetadataList columns="multi"`, `Grid columns={{minWidth, max}}`)
 * - Split reading pane: >=1024 side by side resizable (`useResizable`) while the split holds both 320 px pane floors | otherwise stacked with Divider, or detail in place of the list (`useIsCompact` and the measured split width in `SplitView`)
 * - Peek and FormDrawer: >=640 400 / wide | <640 full width (`experimental.isFullWidthOnMobile`)
 */
function WorkspacePage({
  type,
  title,
  mark,
  status,
  summary,
  isSummaryQuiet = false,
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
  compactOnPhone = type === "connection",
  phoneActions,
  factsOnTab = false,
  keepsHeaderEmbedded = false,
  plainFacts: hasPlainFacts = false,
  leadFacts,
  keepsLeadFacts = false,
  notice,
  overlays,
  hideHeader = false,
  awaitsAreaTabs = false,
  pending,
  isBusy,
  contentRole,
  id,
  children,
}: PageProps) {
  const shell = useShellPageContext();
  const host = usePageHostContext();
  const insidePage = useIsInsidePage();
  const topBarTrailSlot = useContext(TopBarTrailSlotContext);
  const activeHost = insidePage ? undefined : host;
  const effectiveType = activeHost?.pageType ?? type;
  const isAutoHeightViewport = useIsAutoHeightViewport();
  const isAutoHeight = isAutoHeightViewport && contentRole !== "main";
  const isRecord = type === "record";
  const propertiesHeadingId = useId();
  const [scrollEl, setScrollEl] = useState<HTMLDivElement | null>(null);
  const [bodyEl, setBodyEl] = useState<HTMLElement | null>(null);
  const [isScrolled, setIsScrolled] = useState(false);
  const [areaTabsContainer, setAreaTabsContainer] = useState<HTMLDivElement | null>(null);
  const [tabsContainer, setTabsContainer] = useState<HTMLDivElement | null>(null);
  const narrow = useIsNarrow();
  const tabControlSize: TabListSize | undefined = useMediaQuery(TAB_CONTROL_SIZE_MEDIA_QUERY) ? "sm" : undefined;
  // The places a part of the content may fill (`PageSlot`): each is drawn only while something claims it.
  const [slotClaims, setSlotClaims] = useState<Record<PageSlotName, number>>({ status: 0, notice: 0, facts: 0 });
  // An empty register's own create button stands in for the header's (product owner, 23 Dec 2026).
  const [createClaims, setCreateClaims] = useState(0);
  const claimCreateAction = useCallback(() => {
    setCreateClaims((claims) => claims + 1);
    return () => setCreateClaims((claims) => claims - 1);
  }, []);
  const [statusSlot, setStatusSlot] = useState<HTMLElement | null>(null);
  const [noticeSlot, setNoticeSlot] = useState<HTMLElement | null>(null);
  const [factsSlot, setFactsSlot] = useState<HTMLElement | null>(null);
  const claimSlot = useCallback((name: PageSlotName) => {
    setSlotClaims((claims) => ({ ...claims, [name]: claims[name] + 1 }));
    return () => setSlotClaims((claims) => ({ ...claims, [name]: claims[name] - 1 }));
  }, []);
  const isConnector = type === "connection" && mark?.kind === "connector";
  // Every connector's page stands its facts beside its results, in each of its states.
  const plainFacts = hasPlainFacts || isConnector;
  const slots = useMemo<PageSlotsValue>(
    () => ({ claim: claimSlot, claimCreateAction, targets: { status: statusSlot, notice: noticeSlot, facts: factsSlot } }),
    [claimSlot, claimCreateAction, statusSlot, noticeSlot, factsSlot],
  );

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

  const resolvedAreaTabs = activeHost?.areaTabs ?? undefined;

  const resolvedTabs =
    tabs
    && isValidElement<TabListProps>(tabs)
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
  const isTabListRow = isValidElement<TabListProps>(resolvedTabs) && resolvedTabs.type === TabList;
  const pageTabs = narrow && isTabListRow ? <PhoneTabList list={resolvedTabs} /> : resolvedTabs;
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
  const hasExplicitActions = primaryAction !== undefined || secondaryActions !== undefined || actions !== undefined;
  const resolvedActions = hasExplicitActions ? actions : (isRecord ? undefined : shell?.header?.actions);
  // The shell's own page hands its breadcrumb trail to the shell's top row; a page in a dialog, a pane or another page,
  // and a page outside the shell, keeps it above its title.
  const embedded = shell?.embedded && !insidePage;
  const isHeaderless = embedded && !keepsHeaderEmbedded;
  const trailTarget = insidePage || embedded || activeHost?.titleSize === "section" ? undefined : topBarTrailSlot;
  // The way back: to where the user came from after a link from another area; otherwise, in the shell's top row, to the
  // page's parent (a record's register, a connector's Connectors list), so a page below the top level always has one.
  const parent = trailTarget !== undefined
    ? trailParent({
      areaBreadcrumbs: activeHost?.areaBreadcrumbs,
      screenBreadcrumbs: breadcrumbs,
      hasAreaTabs: Boolean(resolvedAreaTabs),
      title: resolvedTitle,
    })
    : undefined;
  const resolvedArrivalBack =
    arrivalBack !== undefined
      ? arrivalBack
      : activeHost?.arrivalBack
        ? <ArrivalBackLink {...activeHost.arrivalBack} />
        : parent
          ? <ArrivalBackLink label={parent.label} href={parent.href} onNavigateBack={parent.onNavigateBack} isLabelHidden={!narrow} />
          : undefined;
  const resolvedBreadcrumbs = (
    <WayfindingBreadcrumbs
      areaBreadcrumbs={activeHost?.areaBreadcrumbs}
      screenBreadcrumbs={breadcrumbs}
      hasAreaTabs={Boolean(resolvedAreaTabs)}
      title={resolvedTitle}
    />
  );

  const pendingHeader = pending && (isRecord || resolvedTitle === undefined) ? pending.header : undefined;
  const hasTools = Boolean(toolbar || resolvedAreaTabs || resolvedTabs);
  const showHeader = !hideHeader && (resolvedTitle !== undefined || pendingHeader !== undefined || (embedded && hasTools));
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
    showHeader && !isHeaderless,
    aliasedHeadingId,
  );
  // A record's facts live in the Properties panel (product owner, 16 Dec 2026): beside the content while the page
  // column is at least 50rem wide, above it below that, the same on every tab. `factsOnTab` keeps them on one tab.
  // Connection pages (a connector's own page) share the record template, Properties panel included. Settings panes
  // and any page hosted in a dialog keep their unframed sections (no frames inside a dialog).
  const isDetailPage = (isRecord || type === "connection") && activeHost?.titleSize !== "section";
  const pageFacts = facts ?? (slotClaims.facts > 0 ? <div ref={setFactsSlot} className="oc-portal-slot" /> : undefined);
  const asideFacts = showHeader && (isRecord || type === "connection") && !factsOnTab && pageFacts ? pageFacts : undefined;
  // Keep the connector title and content aligned before and after setup adds Properties.
  const useRecordColumns = Boolean(asideFacts) || isConnector;
  // Every page under area tabs has the same frame, so the title and tabs stay put from tab to tab. Settings fields
  // keep their readable width inside it (`page.css`).
  const isUnderAreaTabs = Boolean(resolvedAreaTabs) || awaitsAreaTabs;
  const frame = isUnderAreaTabs || useRecordColumns ? "wide" : FRAME_BY_TYPE[effectiveType];
  const recordSummary = showHeader && isRecord && pendingHeader !== undefined && pending?.summary ? (
    <div className="oc-record-summary">{pending.summary}</div>
  ) : showHeader && isRecord && summary ? (
    <Text color="secondary" className={isSummaryQuiet ? "oc-record-summary oc-record-summary-quiet" : "oc-record-summary"}>{summary}</Text>
  ) : null;
  // Without a Properties panel (`factsOnTab`, or a page type that has none) the facts open the content.
  const contentFacts = asideFacts ? undefined : pageFacts;
  const recordIntro = recordSummary && contentFacts ? (
    <VStack gap={4}>
      {recordSummary}
      {contentFacts}
    </VStack>
  ) : (recordSummary ?? contentFacts);

  const headerClassName = [
    "oc-layout-header",
    isFullBleedTabs ? "oc-page-header-bleed" : undefined,
    isScrolled && !isConnector ? "oc-layout-header-scrolled" : undefined,
  ].filter(Boolean).join(" ");

  const hasLeadFacts = plainFacts && Boolean(leadFacts);
  const [areFactsStacked, setAreFactsStacked] = useState(false);
  useLayoutEffect(() => {
    if (!hasLeadFacts || !bodyEl) return undefined;
    const measure = () => {
      const rem = Number.parseFloat(window.getComputedStyle(document.documentElement).fontSize);
      setAreFactsStacked(bodyEl.clientWidth < FACT_COLUMNS_REM * rem);
    };
    measure();
    const observer = new ResizeObserver(measure);
    observer.observe(bodyEl);
    return () => observer.disconnect();
  }, [bodyEl, hasLeadFacts]);
  // An embedded page has no title to put them under; the facts its work depends on stand above its tabs all the same.
  const hasLeadPlace = !isHeaderless || (keepsLeadFacts && hasTools);
  const pillLabels = (narrow || areFactsStacked) && plainFacts && hasLeadPlace && pageFacts ? leadFacts : undefined;
  const pills = (state?: ReactNode) => pillLabels && (
    <LeadFactsContext.Provider value={{ labels: pillLabels, status: state, keepsFirst: isConnector }}>{pageFacts}</LeadFactsContext.Provider>
  );
  // On a phone the header draws them itself, with the state among them, between the title and its actions.
  const headerPills = pillLabels && narrow && isRecord && !isHeaderless && !pendingHeader ? pills : undefined;

  const headerRef = useRef<HTMLDivElement>(null);
  const headerStatus = status ?? (slotClaims.status > 0 ? <span ref={setStatusSlot} className="oc-portal-slot" /> : undefined);
  // An embedded page leaves its title to the page around it, which does not know the record's state.
  const embeddedStatus = isHeaderless && !pendingHeader ? headerStatus : undefined;
  const mobileRegister = narrow && isAutoHeight && effectiveType === "register" && type === "register"
    && trailTarget !== undefined && !resolvedArrivalBack && !resolvedMark && !status && !slotClaims.status
    && showHeader && !pendingHeader && !phoneActions;
  const registerTabs = mobileRegister && pageTabs ? <PhoneRegisterTabs>{pageTabs}</PhoneRegisterTabs> : pageTabs;
  const [registerBar, setRegisterBar] = useState<HTMLDivElement | null>(null);
  useLayoutEffect(() => {
    const frame = registerBar?.closest<HTMLElement>(".oc-page-layout");
    if (!frame || !registerBar) return;
    const measure = () => frame.style.setProperty("--oc-register-clearance", `${registerBar.offsetHeight}px`);
    measure();
    const observer = new ResizeObserver(measure);
    observer.observe(registerBar);
    return () => {
      observer.disconnect();
      frame.style.removeProperty("--oc-register-clearance");
    };
  }, [registerBar]);
  const headerSlot = showHeader && (!isHeaderless || hasTools || embeddedStatus) ? (
    <TrailTargetProvider target={trailTarget}>
    <LayoutHeader
      padding={6}
      paddingBlockEnd={3}
      className={headerClassName}
      data-oc-scrolled={isScrolled ? "true" : undefined}
    >
      <VStack ref={headerRef} gap={mobileRegister || (narrow && resolvedAreaTabs) ? 2 : 4}>
        {!isHeaderless && (pendingHeader ?? (resolvedTitle !== undefined && <PageHeader
          isRecord={isRecord}
          compactActions={compactOnPhone}
          registerActions={mobileRegister ? registerBar : undefined}
          title={resolvedTitle}
          mark={resolvedMark}
          status={headerStatus}
          factPills={headerPills}
          arrivalBack={resolvedArrivalBack}
          breadcrumbs={resolvedBreadcrumbs}
          primaryAction={createClaims > 0 ? undefined : primaryAction}
          secondaryActions={secondaryActions}
          actions={resolvedActions}
          headingId={resolvedHeadingId}
          headingRef={headingRef}
          titleSize={narrow ? "page" : activeHost?.titleSize}
          areaRefs={areaRefs}
        />))}
        {embeddedStatus && <HStack>{embeddedStatus}</HStack>}
        {!headerPills && pills()}
        {resolvedAreaTabs && resolvedTabs ? (
          <VStack gap={2}>
            <div ref={setAreaTabsContainer} className="oc-page-tabs">{resolvedAreaTabs}</div>
            <div ref={setTabsContainer} className={tabsWrapperClass}>{registerTabs}</div>
          </VStack>
        ) : resolvedAreaTabs ? (
          <div ref={setAreaTabsContainer} className="oc-page-tabs">{resolvedAreaTabs}</div>
        ) : resolvedTabs ? (
          <div ref={setTabsContainer} className={tabsWrapperClass}>{registerTabs}</div>
        ) : null}
        {toolbar}
      </VStack>
      {!embedded && <HeaderShortcuts header={headerRef} actions={registerBar} />}
    </LayoutHeader>
    </TrailTargetProvider>
  ) : undefined;

  const bodyClassName = isAutoHeight ? "oc-page-body-narrow" : undefined;
  const hasCompactHeaderHandoff = showHeader && hasTools;
  const contentClassName = hasCompactHeaderHandoff
    ? "oc-page-content-compact-top"
    : showHeader
      ? "oc-page-content-after-header"
      : undefined;

  const propertiesLast = plainFacts || (narrow && compactOnPhone);
  const properties = asideFacts && !pillLabels ? (
    <aside key="properties" className="oc-record-properties" aria-labelledby={propertiesHeadingId}>
      <Text as="h2" type="label" weight="medium" display="block" id={propertiesHeadingId}>{t("shell.properties")}</Text>
      <RecordPropertiesContext.Provider value="peek">{asideFacts}</RecordPropertiesContext.Provider>
    </aside>
  ) : null;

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
        {/* Beside the page's own notice, never in place of it: an example page that reports a failed refresh still says it is example data. */}
        {slotClaims.notice > 0 && <div ref={setNoticeSlot} className="oc-portal-slot" />}
        <VStack gap={6} className="oc-page-regions">
          {recordIntro}
          {useRecordColumns ? (
            <div className="oc-record-columns" data-properties={plainFacts ? "plain" : "peek"}>
              {!propertiesLast && properties}
              <div className="oc-record-main">
                {tabPanel ? <TabPanel id={tabPanel.id} aria-labelledby={tabPanel.labelledBy}>{children}</TabPanel> : children}
              </div>
              {propertiesLast && properties}
            </div>
          ) : tabPanel ? <TabPanel id={tabPanel.id} aria-labelledby={tabPanel.labelledBy}>{children}</TabPanel> : children}
        </VStack>
        {mobileRegister && <div className="oc-register-actions oc-page-header" ref={setRegisterBar} />}
        {narrow && phoneActions && (
          <div className="oc-phone-actions">
            <Actions align="end">{phoneActions}</Actions>
          </div>
        )}
      </VStack>
    </LayoutContent>
  );

  const layout = (
    <Layout
      height={isAutoHeight ? "auto" : "fill"}
      contentWidth={CENTERED_COLUMN}
      // The page type names the frame's section style (`page.css`): a connection page's regions are cards, as a record's.
      className={[
        "oc-page-layout",
        `oc-page-type-${effectiveType}`,
        `oc-page-width-${frame}`,
        isUnderAreaTabs ? "oc-page-layout-area" : undefined,
        effectiveType === "dashboard" ? "oc-page-layout-dashboard" : undefined,
        isDetailPage && showHeader ? "oc-detail-page" : undefined,
      ].filter(Boolean).join(" ")}
      header={headerSlot}
      content={contentSlot}
    />
  );

  const wrapped = isRecord && showHeader && pendingHeader === undefined ? (
    <div
      id={id}
      role="region"
      aria-labelledby={isHeaderless ? undefined : resolvedHeadingId}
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
        <PageSlotsContext.Provider value={slots}>
          <SlottedLeadFactsContext.Provider value={pillLabels && { labels: pillLabels, keepsFirst: isConnector }}>
            <RowColumnsScope>
              <EmptyStateHeadingLevel.Provider value={2}>{wrapped}</EmptyStateHeadingLevel.Provider>
            </RowColumnsScope>
          </SlottedLeadFactsContext.Provider>
          {overlays}
        </PageSlotsContext.Provider>
      </HeaderAreasContext.Provider>
    </InsidePageContext.Provider>
  );
}
