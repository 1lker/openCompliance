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
        {tabs}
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
