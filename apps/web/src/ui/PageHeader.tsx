import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { MoreMenu, type MoreMenuProps } from "@astryxdesign/core/MoreMenu";
import { StackItem } from "@astryxdesign/core/Stack";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { createContext, useContext, useId, useMemo, useState, type ReactNode, type Ref } from "react";
import { createPortal } from "react-dom";
import { useIsNarrow } from "./breakpoints";
import { Actions } from "./layout/Actions";
import { Mark } from "./marks/Mark";
import type { MarkRef } from "./marks/manifest";
import "./ui.css";

export type PageHeaderProps = {
  title: string;
  /** The connector or framework the view is about; its mark sits before the title, level with the title's first line. */
  mark?: MarkRef;
  /** Status shown beside the title, such as a connector's connection health (DESIGN.md pattern 18). */
  status?: ReactNode;
  description?: string;
  /** Breadcrumbs row shown above the title on record and connection pages (LAYOUT-SPEC §2, §3). */
  breadcrumbs?: ReactNode;
  primaryAction?: ReactNode;
  secondaryActions?: ReactNode;
  /** Combined actions slot (alternative to primaryAction / secondaryActions). */
  actions?: ReactNode;
  /** Optional ID for the level-1 heading; when omitted inside `Page` or `PageWithHeader`, one is generated. */
  headingId?: string;
  /** A record view passes a ref so opening the record can move focus to its heading. */
  headingRef?: Ref<HTMLHeadingElement>;
};

type HeaderAreaRefs = {
  status: Ref<HTMLDivElement>;
  description: Ref<HTMLDivElement>;
  actions: Ref<HTMLDivElement>;
};

/**
 * The one header every view opens with (LAYOUT-SPEC §1, §2, §3 and §6):
 * `VStack gap={1}` holding the title row (`HStack gap={2} hAlign="between" wrap`) and body-size secondary description,
 * with an optional `Breadcrumbs` row above. Actions sit on the title row at 640 px and up and stack full-width below 640 px
 * via `useMediaQuery` (`useIsNarrow`).
 */
export function PageHeader({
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
  areaRefs,
}: PageHeaderProps & {
  /** The elements screens fill through `PageHeaderStatus`, `PageHeaderDescription` and `PageHeaderActions`. */
  areaRefs?: HeaderAreaRefs;
}) {
  const narrow = useIsNarrow();
  const heading = (
    <Heading level={1} id={headingId} ref={headingRef} tabIndex={headingRef ? -1 : undefined}>
      {title}
    </Heading>
  );
  const markedTitle = mark ? <Mark {...mark} size="lg">{heading}</Mark> : heading;

  const hasDirectActions = Boolean(primaryAction || secondaryActions || actions);
  const actionsContent = (hasDirectActions || areaRefs) ? (
    <div className="oc-header-actions">
      <Actions align={narrow ? "start" : "end"} stretchBelow="narrow">
        {primaryAction}
        {secondaryActions}
        {actions}
        {areaRefs && <div ref={areaRefs.actions} className="oc-portal-slot" />}
      </Actions>
    </div>
  ) : null;

  const titleBlock = (
    <VStack gap={1}>
      <HStack gap={2} vAlign="center" wrap="wrap">
        {markedTitle}
        {status}
        {areaRefs && <div ref={areaRefs.status} className="oc-portal-slot" />}
      </HStack>
      {description && <Text color="secondary">{description}</Text>}
      {areaRefs && <div ref={areaRefs.description} className="oc-portal-slot" />}
    </VStack>
  );

  return (
    <VStack as="header" gap={narrow ? 3 : 2}>
      {breadcrumbs}
      {narrow ? (
        <VStack gap={3}>
          {titleBlock}
          {actionsContent}
        </VStack>
      ) : (
        <HStack gap={4} justify="between" vAlign="start" wrap="nowrap">
          <StackItem size="fill" className="oc-header-title">{titleBlock}</StackItem>
          {actionsContent}
        </HStack>
      )}
    </VStack>
  );
}

type HeaderAreas = {
  headingId: string | undefined;
  status: HTMLElement | null;
  description: HTMLElement | null;
  actions: HTMLElement | null;
};

/** Undefined outside a `Page` or `PageWithHeader`; holds null areas inside one until its header has drawn them. */
const HeaderAreasContext = createContext<HeaderAreas | undefined>(undefined);
const noAreas: HeaderAreas = { headingId: undefined, status: null, description: null, actions: null };

export function useHeaderAreasController(providedHeadingId?: string, active = true) {
  const generatedHeadingId = useId();
  const [status, setStatus] = useState<HTMLDivElement | null>(null);
  const [description, setDescription] = useState<HTMLDivElement | null>(null);
  const [actions, setActions] = useState<HTMLDivElement | null>(null);
  const headingId = active ? (providedHeadingId ?? generatedHeadingId) : undefined;
  const areas = useMemo(
    () => (active ? { headingId, status, description, actions } : noAreas),
    [active, headingId, status, description, actions],
  );
  const areaRefs = useMemo<HeaderAreaRefs>(
    () => ({ status: setStatus, description: setDescription, actions: setActions }),
    [],
  );
  return { headingId, areas, areaRefs };
}

export { HeaderAreasContext };

/**
 * Legacy compatibility wrapper while screens migrate to `Page` (LAYOUT-SPEC §3).
 * Deleted once every screen mounts `Page` directly.
 */
export function PageWithHeader({ header, children }: { header?: PageHeaderProps; children: ReactNode }) {
  const { headingId, areas, areaRefs } = useHeaderAreasController(header?.headingId, header !== undefined);
  return (
    <HeaderAreasContext.Provider value={areas}>
      {header && <PageHeader {...header} headingId={headingId} areaRefs={areaRefs} />}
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

/** The id of the `<h1>` rendered by the enclosing `Page` or `PageWithHeader`, for `aria-labelledby` (e.g. `NotSetUp`). */
export function usePageHeadingId(): string | undefined {
  return useContext(HeaderAreasContext)?.headingId;
}

/** Draws a view's status (such as a connector's health) beside the title of its page header. */
export function PageHeaderStatus({ children }: { children: ReactNode }) {
  return <HeaderArea area="status">{children}</HeaderArea>;
}

/** Draws a view's one-line description under the title of its page header, wherever the screen renders it. */
export function PageHeaderDescription({ children }: { children: string }) {
  return <HeaderArea area="description"><Text color="secondary">{children}</Text></HeaderArea>;
}

/** Draws a view's actions in the action area of its page header, wherever the screen renders it. */
export function PageHeaderActions({ children }: { children: ReactNode }) {
  return <HeaderArea area="actions">{children}</HeaderArea>;
}

/**
 * A view's `MoreMenu` among its page header actions (LAYOUT-SPEC §3 and §5):
 * default (`md`) control size so every control in the header row shares one height.
 */
export function PageHeaderMenu(props: MoreMenuProps) {
  return <span className="oc-action-fixed"><MoreMenu alignment="end" {...props} /></span>;
}
