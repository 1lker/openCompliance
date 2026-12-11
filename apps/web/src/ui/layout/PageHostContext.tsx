import { createContext, useContext, useMemo, type MouseEvent, type ReactNode } from "react";
import type { MarkRef } from "../marks/manifest";
import type { PageType } from "./Page";

export type BreadcrumbSegment = {
  label: string;
  href?: string;
};

export type ArrivalBackLinkData = {
  label: string;
  href: string;
  onNavigateBack: (event: MouseEvent) => void;
};

export type PageHostOverrides = {
  /** Overrides `Page`'s `type` prop (e.g. `"settings"` when hosting existing register screens under Settings). */
  pageType?: PageType;
  /** Overrides `Page` header title when the hosted screen uses a legacy title (e.g. "Import" for Migrations, "Workspace" for Setup check, "Activity log" for Activity). */
  title?: string;
  /** Fallback `Page` header title used only when neither `title` override nor the hosted screen's own `title` prop is set (e.g. during loading/error states). */
  fallbackTitle?: string;
  /** Overrides `Page` header mark (`null` suppresses inherited shell mark). */
  mark?: MarkRef | null;
  /** Fallback `Page` header mark used only when neither `mark` override nor the hosted screen's own `mark` prop is set. */
  fallbackMark?: MarkRef;
  /** Overrides `Page` header description when hosted inside Settings or a combined area. */
  description?: string;
  /** Area-down breadcrumb prefix segments (e.g. `[{ label: "Program" }, { label: "Controls", href: "/controls" }]`). */
  areaBreadcrumbs?: readonly BreadcrumbSegment[];
  /** Optional current-section suffix appended after the screen's own breadcrumbs (e.g. ISO section label or engagement section label). */
  breadcrumbSuffix?: string;
  /** Area-level tab bar (Connectors, Privacy, Audits, Framework tabs) rendered in `LayoutHeader`. */
  areaTabs?: ReactNode;
  /** Below-1024 section picker (`Selector`) supplied by `InnerNavLayout`, rendered below `PageHeader` inside `Page`'s header. */
  sectionPicker?: ReactNode;
  /** True while a desktop `InnerNavLayout` sidebar panel is mounted beside the hosted `Page`. */
  hasInnerNav?: boolean;
  /** True while the hosted content sits in a side-by-side `SplitView` pane narrower than 640 px (`NARROW_BREAKPOINT_PX`). */
  isNarrowPane?: boolean;
  /** Optional leading content rendered in `Page`'s region stack BEFORE top `facts` and `children`. */
  leadingContent?: ReactNode;
  /** Cross-area arrival back link metadata supplied by the workspace shell. */
  arrivalBack?: ArrivalBackLinkData;
};

export type PageHostProviderProps = PageHostOverrides & {
  children: ReactNode;
};

const PageHostContext = createContext<PageHostOverrides | undefined>(undefined);

/**
 * Provides area-level host chrome to a hosted `<Page>` (breadcrumbs, area tabs, section picker,
 * arrival back link, page type/header overrides, and leading content). Nested providers merge
 * cleanly: explicitly supplied fields override parent values while omitted fields inherit.
 */
export function PageHostProvider({
  pageType,
  title,
  fallbackTitle,
  mark,
  fallbackMark,
  description,
  areaBreadcrumbs,
  breadcrumbSuffix,
  areaTabs,
  sectionPicker,
  hasInnerNav,
  isNarrowPane,
  leadingContent,
  arrivalBack,
  children,
}: PageHostProviderProps) {
  const parent = useContext(PageHostContext);

  const value = useMemo<PageHostOverrides>(
    () => ({
      pageType: pageType !== undefined ? pageType : parent?.pageType,
      title: title !== undefined ? title : parent?.title,
      fallbackTitle: fallbackTitle !== undefined ? fallbackTitle : parent?.fallbackTitle,
      mark: mark !== undefined ? mark : parent?.mark,
      fallbackMark: fallbackMark !== undefined ? fallbackMark : parent?.fallbackMark,
      description: description !== undefined ? description : parent?.description,
      areaBreadcrumbs: areaBreadcrumbs !== undefined ? areaBreadcrumbs : parent?.areaBreadcrumbs,
      breadcrumbSuffix: breadcrumbSuffix !== undefined ? breadcrumbSuffix : parent?.breadcrumbSuffix,
      areaTabs: areaTabs !== undefined ? areaTabs : parent?.areaTabs,
      sectionPicker: sectionPicker !== undefined ? sectionPicker : parent?.sectionPicker,
      hasInnerNav: hasInnerNav !== undefined ? hasInnerNav : parent?.hasInnerNav,
      isNarrowPane: isNarrowPane !== undefined ? isNarrowPane : parent?.isNarrowPane,
      leadingContent: leadingContent !== undefined ? leadingContent : parent?.leadingContent,
      arrivalBack: arrivalBack !== undefined ? arrivalBack : parent?.arrivalBack,
    }),
    [
      parent,
      pageType,
      title,
      fallbackTitle,
      mark,
      fallbackMark,
      description,
      areaBreadcrumbs,
      breadcrumbSuffix,
      areaTabs,
      sectionPicker,
      hasInnerNav,
      isNarrowPane,
      leadingContent,
      arrivalBack,
    ],
  );

  return <PageHostContext.Provider value={value}>{children}</PageHostContext.Provider>;
}

export function usePageHostContext(): PageHostOverrides | undefined {
  return useContext(PageHostContext);
}
