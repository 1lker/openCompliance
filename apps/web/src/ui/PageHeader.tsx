import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { MoreMenu, type MoreMenuProps } from "@astryxdesign/core/MoreMenu";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { createContext, useContext, useId, useMemo, useState, type ReactNode, type Ref } from "react";
import { createPortal } from "react-dom";
import { Mark } from "./marks/Mark";
import type { MarkRef } from "./marks/manifest";
import "./ui.css";

type PageHeaderProps = {
  title: string;
  /** The connector or framework the view is about; its mark sits before the title, level with the title's first line. */
  mark?: MarkRef;
  /** Status shown beside the title, such as a connector's connection health (DESIGN.md pattern 18). */
  status?: ReactNode;
  description?: string;
  primaryAction?: ReactNode;
  secondaryActions?: ReactNode;
  /** Optional ID for the level-1 heading; when omitted inside `PageWithHeader`, one is generated. */
  headingId?: string;
  /** A record view passes a ref so opening the record can move focus to its heading. */
  headingRef?: Ref<HTMLHeadingElement>;
};

/**
 * The one header every view opens with: the title, an optional one-line
 * description, and the view's actions. A view has one primary action; everything
 * else is a secondary action or sits in a MoreMenu. At 1024 px and wider the
 * actions share the heading's row at the end; below that they stack at full width.
 */
export function PageHeader({
  title,
  mark,
  status,
  description,
  primaryAction,
  secondaryActions,
  headingId,
  headingRef,
  areaRefs,
}: PageHeaderProps & {
  /** The elements screens fill through `PageHeaderStatus`, `PageHeaderDescription` and `PageHeaderActions`; `PageWithHeader` passes them. */
  areaRefs?: { status: Ref<HTMLDivElement>; description: Ref<HTMLDivElement>; actions: Ref<HTMLDivElement> };
}) {
  const heading = <Heading level={1} id={headingId} ref={headingRef} tabIndex={headingRef ? -1 : undefined}>{title}</Heading>;
  const markedTitle = mark ? <Mark {...mark} size="lg">{heading}</Mark> : heading;
  return (
    <header className="oc-page-header">
      <VStack gap={1} className="oc-page-header-text">
        <HStack gap={3} vAlign="center" wrap="wrap" className="oc-page-header-title-row">
          {markedTitle}
          {status}
          {areaRefs && <div ref={areaRefs.status} className="oc-page-header-status-area" />}
        </HStack>
        {description && <Text type="body" color="secondary" className="oc-page-header-description">{description}</Text>}
        {areaRefs && <div ref={areaRefs.description} className="oc-page-header-description-area" />}
      </VStack>
      {(primaryAction || secondaryActions) && (
        <HStack gap={2} vAlign="center" wrap="wrap" className="oc-page-header-actions">
          {primaryAction && <span className="oc-page-header-primary">{primaryAction}</span>}
          {secondaryActions}
        </HStack>
      )}
      {areaRefs && <div ref={areaRefs.actions} className="oc-page-header-actions oc-page-header-action-area" />}
    </header>
  );
}

type HeaderAreas = {
  headingId: string | undefined;
  status: HTMLElement | null;
  description: HTMLElement | null;
  actions: HTMLElement | null;
};

/** Undefined outside a `PageWithHeader`; holds null areas inside one until its header has drawn them. */
const HeaderAreasContext = createContext<HeaderAreas | undefined>(undefined);
const noAreas: HeaderAreas = { headingId: undefined, status: null, description: null, actions: null };

/**
 * A view: its one `PageHeader`, then its content. A screen anywhere in the content puts the view's
 * status, description and actions in the header with `PageHeaderStatus`, `PageHeaderDescription`
 * and `PageHeaderActions`, so every view's header reads and lines up the same. Without `header` the
 * content draws its own `PageHeader`, as a record does with its own title.
 */
export function PageWithHeader({ header, children }: { header?: PageHeaderProps; children: ReactNode }) {
  const generatedHeadingId = useId();
  const [status, setStatus] = useState<HTMLDivElement | null>(null);
  const [description, setDescription] = useState<HTMLDivElement | null>(null);
  const [actions, setActions] = useState<HTMLDivElement | null>(null);
  const hasHeader = header !== undefined;
  const headingId = hasHeader ? (header.headingId ?? generatedHeadingId) : undefined;
  const areas = useMemo(
    () => (hasHeader ? { headingId, status, description, actions } : noAreas),
    [hasHeader, headingId, status, description, actions],
  );
  return (
    <HeaderAreasContext.Provider value={areas}>
      {header && (
        <PageHeader
          {...header}
          headingId={headingId}
          areaRefs={{ status: setStatus, description: setDescription, actions: setActions }}
        />
      )}
      {children}
    </HeaderAreasContext.Provider>
  );
}

type HeaderAreaSlot = "status" | "description" | "actions";

function HeaderArea({ area, children }: { area: HeaderAreaSlot; children: ReactNode }) {
  const areas = useContext(HeaderAreasContext);
  if (!areas) return <>{children}</>;
  const element = areas[area];
  return element ? createPortal(children, element) : null;
}

/** The id of the `<h1>` rendered by the enclosing `PageWithHeader`, for `aria-labelledby` (e.g. `NotSetUp`). */
export function usePageHeadingId(): string | undefined {
  return useContext(HeaderAreasContext)?.headingId;
}

/** Draws a view's status (such as a connector's health) beside the title of its page header. */
export function PageHeaderStatus({ children }: { children: ReactNode }) {
  return <HeaderArea area="status">{children}</HeaderArea>;
}

/** Draws a view's one-line description under the title of its page header, wherever the screen renders it. */
export function PageHeaderDescription({ children }: { children: string }) {
  return <HeaderArea area="description"><Text type="body" color="secondary" className="oc-page-header-description">{children}</Text></HeaderArea>;
}

/** Draws a view's actions in the action area of its page header, wherever the screen renders it. */
export function PageHeaderActions({ children }: { children: ReactNode }) {
  return <HeaderArea area="actions">{children}</HeaderArea>;
}

/**
 * A view's `MoreMenu` among its page header actions (DESIGN.md pattern 18: the links that leave the page). It comes last,
 * and keeps its own size where the stacked actions fill the row.
 */
export function PageHeaderMenu(props: MoreMenuProps) {
  return <span className="oc-page-header-menu"><MoreMenu size="lg" alignment="end" {...props} /></span>;
}
