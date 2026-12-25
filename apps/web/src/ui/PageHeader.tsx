import { look } from "./layout/PropertiesLook";
import { Tooltip } from "@astryxdesign/core/Tooltip";
import { Icon } from "@astryxdesign/core/Icon";
import { IconButton } from "@astryxdesign/core/IconButton";
import { useClipboard } from "@astryxdesign/core/hooks";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { StackItem } from "@astryxdesign/core/Stack";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import {
  Children,
  Fragment,
  cloneElement,
  createContext,
  isValidElement,
  useContext,
  useId,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type CSSProperties,
  type ReactNode,
  type Ref,
} from "react";
import { createPortal } from "react-dom";
import { useTranslation } from "react-i18next";
import { useActionToast } from "./feedback";
import { useIsNarrow } from "./breakpoints";
import { listKeyLabel, listShortcuts } from "./shortcuts";
import { useHasKeyboardList } from "./layout/useListKeyboard";
import { Actions } from "./layout/Actions";
import { TopBarBack, TopBarTrail } from "./layout/TopBarTrail";
import { Mark } from "./marks/Mark";
import type { MarkRef } from "./marks/manifest";
import { shareMenus } from "./commandActions";
import { arrangeActions, foldIntoMenu, type ActionNode } from "./pageHeaderActions";
import "./ui.css";

export { PageHeaderMenu } from "./pageHeaderActions";

export type PageHeaderProps = {
  title: string;
  /** The connector or framework the view is about; its mark sits before the title, level with the title's first line. */
  mark?: MarkRef;
  /** Status shown beside the title, such as a connector's connection health (DESIGN.md pattern 18). */
  status?: ReactNode;
  /** Cross-area arrival back link shown above breadcrumbs when arriving from another area (IAN-601). */
  arrivalBack?: ReactNode;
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
  /** `"section"` draws the `<h1>` at the pane-title step (20 / 28 semibold, `ui.css`), for a page hosted in a pane (the Settings dialog). */
  titleSize?: "page" | "section";
};

type HeaderAreaRefs = {
  actions: Ref<HTMLDivElement>;
};

/**
 * The actions sit level with the first line of the title: a box as tall as that line, their own height centred in it.
 * `ui.css` sets the page title's line (`--oc-page-title-leading`) on `.oc-page-header`. The actions take the app's one
 * control size, `md` (32 px at a fine pointer, the touch target on touch and below 640 px; DESIGN.md §4.8 "Control
 * sizes"), the same as the filter row under the title, so a header sets no size of its own.
 */
const FIRST_LINE = {
  blockSize: "var(--oc-page-title-leading, calc(var(--text-heading-1-size) * var(--text-heading-1-leading)))",
} as CSSProperties;
/** The same for a pane title (`titleSize="section"`), whose line `ui.css` sets as `--oc-pane-title-leading`. */
const SECTION_FIRST_LINE = {
  blockSize: "var(--oc-pane-title-leading, calc(var(--text-label-size) * var(--text-label-leading)))",
} as CSSProperties;

/** The header's action nodes in reading order; fragments and unlabelled `Actions` rows are opened up, `null` and `false` dropped. */
function collectActionNodes(node: ReactNode, slot: ActionNode["slot"], keyPrefix: string, into: ActionNode[]) {
  for (const child of Children.toArray(node)) {
    const key = `${keyPrefix}${isValidElement(child) ? String(child.key) : ""}`;
    if (
      isValidElement<{ children?: ReactNode; "aria-label"?: string }>(child)
      && (child.type === Fragment || (child.type === Actions && child.props["aria-label"] === undefined))
    ) {
      collectActionNodes(child.props.children, slot, `${key}/`, into);
    } else if (isValidElement(child)) {
      into.push({ node: cloneElement(child, { key }), slot });
    } else {
      into.push({ node: <Fragment key={key}>{child}</Fragment>, slot });
    }
  }
}

/**
 * The one header every view opens with (page-header.md; LAYOUT-SPEC §1, §2, §3 and §6): the page title (28 / 34
 * semibold, 24 / 30 below 640 px, `ui.css`; the same on every page type), and on its row, at the right, one primary, at
 * most one secondary and one "..." holding the rest.
 * From 640 px the row reads, left to right: title, secondary, "...", primary, all level with the title.
 * Below 640 px the title, the "..." and a lone primary share the first line, and the actions wrap under a title that
 * does not leave them room; a primary with other buttons has the line under the title with them, full width.
 */
export function PageHeader({
  title,
  mark,
  status,
  arrivalBack,
  breadcrumbs,
  primaryAction,
  secondaryActions,
  actions,
  headingId,
  headingRef,
  titleSize = "page",
  areaRefs,
  isRecord = false,
  compactActions = false,
  registerActions,
}: PageHeaderProps & {
  /** The element screens fill through `PageHeaderActions`. */
  areaRefs?: HeaderAreaRefs;
  isRecord?: boolean;
  compactActions?: boolean;
  /** The bar below a phone register's list, which holds its actions while one of them has a label. */
  registerActions?: HTMLDivElement | null;
}) {
  const narrow = useIsNarrow();
  const { t } = useTranslation("controls-frameworks");
  const hasList = useHasKeyboardList();
  const heading = titleSize === "section" ? (
    <Text
      as="h1"
      type="label"
      display="block"
      id={headingId}
      ref={headingRef as Ref<HTMLElement> | undefined}
      tabIndex={headingRef ? -1 : undefined}
      className="oc-header-heading oc-header-heading-section"
    >
      {title}
    </Text>
  ) : (
    <Heading
      level={1}
      weight="semibold"
      id={headingId}
      ref={headingRef}
      tabIndex={headingRef ? -1 : undefined}
      className="oc-header-heading"
    >
      {title}
    </Heading>
  );
  const titleLine = titleSize === "section" ? SECTION_FIRST_LINE : FIRST_LINE;
  const titleWithHint = (
    // The heading takes focus only from the app, when a page opens. That must not cover the page with the shortcuts, which the
    // command menu lists for the keyboard.
    <Tooltip placement="below" focusTrigger="never" isEnabled={hasList && titleSize === "page"} content={
      <VStack gap={1}>
        {listShortcuts.map(({ action, keys, label }) => (
          <span key={action} className="oc-shortcut-label">
            {t(label)}
            {keys.map((key) => <kbd key={key}>{listKeyLabel(key, t("listSpace"))}</kbd>)}
          </span>
        ))}
      </VStack>
    }>
      {heading}
    </Tooltip>
  );
  const markedTitle = mark ? <Mark {...mark} size="lg">{titleWithHint}</Mark> : titleWithHint;

  const nodes: ActionNode[] = [];
  collectActionNodes(primaryAction, "primary", "p", nodes);
  collectActionNodes(secondaryActions, "secondary", "s", nodes);
  collectActionNodes(actions, "actions", "a", nodes);
  const menuTrigger = useRef<HTMLButtonElement | null>(null);
  // A record with just Copy link keeps the icon on the title line.
  const compact = narrow && compactActions && (!isRecord || nodes.length > 0);
  const stack = narrow && !compact;
  const arranged = arrangeActions(nodes, stack, title, menuTrigger, isRecord);
  const copyLink = useRecordLink();
  const recordRow = stack && isRecord && arranged.titlePrimary?.props["data-record-action-row"] === "true" && arranged.menu;
  const menu = compact && arranged.menu ? cloneElement(arranged.menu, { variant: "ghost" }) : arranged.menu;
  // A narrow title line's touch targets hang over the line as everywhere (`ui.css`); the box grows only with a taller
  // control, a label that wraps onto more lines or large text, so it never spills over what follows.
  const firstLine = arranged.titlePrimary
    ? ({ minBlockSize: titleLine.blockSize, "--oc-header-title-line": titleLine.blockSize } as CSSProperties)
    : titleLine;
  const slot = areaRefs ? <div ref={areaRefs.actions} className="oc-portal-slot" /> : null;
  const mobileRegister = registerActions !== undefined;
  const [registerHost] = useState(() => {
    const host = document.createElement("div");
    host.className = "oc-portal-slot";
    return host;
  });
  const isMenuOnly = useIsMenuOnly(registerHost) && mobileRegister;
  const [titleEnd, setTitleEnd] = useState<HTMLElement | null>(null);
  const registerPlace = isMenuOnly ? titleEnd : registerActions;
  // The element moves, not its content, so an open form or menu of a view keeps its state.
  useLayoutEffect(() => {
    registerPlace?.append(registerHost);
  }, [registerPlace, registerHost]);
  useLayoutEffect(() => () => registerHost.remove(), [registerHost]);
  const hasActions = isRecord || nodes.length > 0 || areaRefs !== undefined;

  const [statusHost, setStatusHost] = useState<HTMLElement | null>(null);
  useLayoutEffect(() => {
    if (look === "now" || !narrow || !isRecord || !(status || arranged.statusSelect)) return undefined;
    const find = () => { const h = document.getElementById("oc-props-status"); h?.parentElement?.removeAttribute("hidden"); setStatusHost(h); };
    find(); const id = setInterval(find, 200); return () => clearInterval(id);
  });
  const phoneActions = compact && !isRecord;
  const titleRow = (
    <HStack gap={2} vAlign="center" wrap="wrap" className="oc-header-title-row">
      {markedTitle}
      {!recordRow && !statusHost && status}
      {!recordRow && !statusHost && arranged.statusSelect}
      {statusHost && createPortal(<>{status}{arranged.statusSelect}</>, statusHost)}
    </HStack>
  );
  const actionsBesideTitle = (
    <HStack
      gap={narrow ? 2 : 4}
      justify="between"
      vAlign="start"
      wrap={!isMenuOnly && (compact || arranged.titlePrimary || !narrow) ? "wrap" : "nowrap"}
      className="oc-page-header-row"
      data-compact-actions={compact || undefined}
      data-phone-actions={phoneActions || undefined}
      data-title-primary={arranged.titlePrimary ? "true" : undefined}
      data-wide={narrow ? undefined : "true"}
    >
      <StackItem size="fill" className="oc-header-title-slot">
        {phoneActions && !mobileRegister && menu ? (
          <HStack gap={2} vAlign="center" justify="between">{titleRow}{menu}</HStack>
        ) : titleRow}
      </StackItem>
      {look !== "now" && isRecord && narrow && <div id="oc-props-slot" style={{ flex: "1 0 100%", order: 1 }} />}
      {isMenuOnly && <HStack ref={setTitleEnd} vAlign="center" style={titleLine} className="oc-header-actions" />}
      {hasActions && !mobileRegister && !recordRow && (
        <HStack vAlign="center" className="oc-header-actions" style={compact ? undefined : firstLine}>
          <Actions align="end">
            {phoneActions && arranged.primary}
            {stack ? null : arranged.lead}
            {stack ? null : arranged.secondaries}
            {isRecord && <CopyRecordLink {...copyLink} />}
            {!phoneActions && menu}
            {slot}
            {!phoneActions && (stack ? arranged.titlePrimary : arranged.primary)}
          </Actions>
        </HStack>
      )}
    </HStack>
  );
  const titleBlock = <div className="oc-header-title">{actionsBesideTitle}</div>;

  const row = stack && !mobileRegister ? (
    <VStack gap={2} className="oc-page-header-row">
      {titleBlock}
      {recordRow && (
        <HStack gap={2} vAlign="center">
          {!statusHost && <StackItem size="fill">{arranged.statusSelect ?? status}</StackItem>}
          {cloneElement(recordRow, { items: [{ label: copyLink.label, onClick: copyLink.onClick }, ...recordRow.props.items] })}
          {slot}
          {arranged.titlePrimary}
        </HStack>
      )}
      {(arranged.lead.length > 0 || arranged.secondaries.length > 0 || arranged.primary.length > 0) && (
        <HStack gap={2} vAlign="center" wrap="wrap">
          {arranged.lead.map((node, index) => (
            <StackItem key={`lead-${index}`} size="fill" className="oc-header-line-item"><HStack gap={2} wrap="wrap">{node}</HStack></StackItem>
          ))}
          {arranged.secondaries.map((node, index) => <StackItem key={`secondary-${index}`} size="fill" className="oc-header-line-item">{node}</StackItem>)}
          {arranged.primary.map((node, index) => <StackItem key={`primary-${index}`} size="fill" className="oc-header-line-item">{node}</StackItem>)}
        </HStack>
      )}
    </VStack>
  ) : titleBlock;

  // The page's own header sits inside the main region, so it is not the app's banner landmark (axe
  // landmark-banner-is-top-level): role "none" keeps the element without a second, nested banner.
  return (
    <VStack as="header" role="none" gap={2} className="oc-page-header" data-record={isRecord || undefined}>
      <TopBarBack>{arrivalBack}</TopBarBack>
      <TopBarTrail>{breadcrumbs}</TopBarTrail>
      {row}
      {mobileRegister && createPortal(
        <Actions align="end" stretchBelow={isMenuOnly ? undefined : "narrow"}>
          {arranged.lead}
          {arranged.secondaries}
          {menu}
          {slot}
          {arranged.titlePrimary}
          {arranged.primary}
        </Actions>,
        registerHost,
      )}
    </VStack>
  );
}

/** Whether the "..." is the only action in `host`; a button with a label and a link both count as another one. */
function useIsMenuOnly(host: HTMLElement) {
  const [isMenuOnly, setIsMenuOnly] = useState(false);
  useLayoutEffect(() => {
    const read = () => {
      const controls = [...host.querySelectorAll("button, a[href]")].filter((control) => !control.closest('[popover], [role="menu"], dialog'));
      setIsMenuOnly(controls.length > 0 && controls.every((control) => control.matches('.oc-action-fixed [aria-haspopup="menu"]')));
    };
    read();
    const observer = new MutationObserver(read);
    observer.observe(host, { childList: true, subtree: true });
    return () => observer.disconnect();
  }, [host]);
  return isMenuOnly;
}

function useRecordLink() {
  const { t } = useTranslation("shell-home");
  const toast = useActionToast();
  const { copy, isCopied } = useClipboard({ announce: t("shell.linkCopied") });
  const label = t("shell.copyLink");
  const onClick = async () => {
    const { origin, pathname, search } = window.location;
    if (!await copy(origin + pathname + search)) toast.failed(t("shell.copyLinkFailed"));
  };
  return { label, onClick, isCopied, tooltip: isCopied ? t("shell.linkCopied") : label };
}

function CopyRecordLink({ label, isCopied, tooltip, onClick }: ReturnType<typeof useRecordLink>) {
  return (
    <span className="oc-action-fixed">
      <IconButton
        label={label}
        tooltip={tooltip}
        icon={<Icon icon={isCopied ? "check" : "copy"} />}
        variant="ghost"
        data-command-icon="copy"
        onClick={onClick}
      />
    </span>
  );
}

type HeaderAreas = {
  headingId: string | undefined;
  /** Caller-supplied `headingId` superseded by the shell's stable `headingId`, so children resolve to the live `<h1>`. */
  aliasedHeadingId?: string;
  actions: HTMLElement | null;
};

/** Undefined outside a `Page` or `PageWithHeader`; holds null areas inside one until its header has drawn them. */
const HeaderAreasContext = createContext<HeaderAreas | undefined>(undefined);
const noAreas: HeaderAreas = { headingId: undefined, actions: null };

export function useHeaderAreasController(
  providedHeadingId?: string,
  active = true,
  aliasedHeadingId?: string,
) {
  const generatedHeadingId = useId();
  const [actions, setActions] = useState<HTMLDivElement | null>(null);
  const headingId = active ? (providedHeadingId ?? generatedHeadingId) : undefined;
  const resolvedAlias = active && aliasedHeadingId && aliasedHeadingId !== headingId ? aliasedHeadingId : undefined;
  const areas = useMemo(
    () => (active ? { headingId, aliasedHeadingId: resolvedAlias, actions } : noAreas),
    [active, headingId, resolvedAlias, actions],
  );
  const areaRefs = useMemo<HeaderAreaRefs>(
    () => ({ actions: setActions }),
    [],
  );
  return { headingId, areas, areaRefs };
}

export { HeaderAreasContext };

/** The id of the `<h1>` rendered by the enclosing `Page` or `PageWithHeader`, for `aria-labelledby` (e.g. `NotSetUp`). */
export function usePageHeadingId(): string | undefined {
  return useContext(HeaderAreasContext)?.headingId;
}

/**
 * Resolves a `labelledBy` id inside a `Page`: when the enclosing `Page` kept the shell's stable
 * `<h1>` id in place of a screen-local `headingId`, returns the live `<h1>` id so `aria-labelledby`
 * stays bound to the rendered heading.
 */
export function useResolvedPageHeadingId(labelledBy?: string): string | undefined {
  const areas = useContext(HeaderAreasContext);
  if (!labelledBy) return undefined;
  if (areas?.headingId && areas.aliasedHeadingId === labelledBy) {
    return areas.headingId;
  }
  return labelledBy;
}

/** Draws a view's actions in the action area of its page header, wherever the screen renders it. */
export function PageHeaderActions({ children }: { children: ReactNode }) {
  const areas = useContext(HeaderAreasContext);
  const narrow = useIsNarrow();
  const menuTrigger = useRef<HTMLButtonElement | null>(null);
  // Under 640 px the buttons join the "..." they sit beside, as the header's own actions do (`arrangeActions`).
  const shown = narrow ? foldIntoMenu(children, menuTrigger) : shareMenus(children);
  if (!areas) return <>{shown}</>;
  return areas.actions ? createPortal(shown, areas.actions) : null;
}
