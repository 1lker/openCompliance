import { useTranslation } from "react-i18next";
import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Text } from "@astryxdesign/core/Text";
import { Children, cloneElement, Fragment, isValidElement, type MouseEvent, type ReactNode } from "react";
import "../ui.css";
import { isPlainLinkClick } from "../plainLinkClick";
import { usePageHostContext, type BreadcrumbSegment } from "./PageHostContext";

export type WayfindingBreadcrumbsProps = {
  /** Accessible name for the `<Breadcrumbs>` landmark when not supplied by `screenBreadcrumbs`. */
  label?: string;
  areaBreadcrumbs?: readonly BreadcrumbSegment[];
  screenBreadcrumbs?: ReactNode;
  /** True when the page renders sibling area tabs directly below its title (top-level tabbed area). */
  hasAreaTabs?: boolean;
  /** The page's `<h1>`. The trail ends at the last ancestor, never with a crumb that repeats it. */
  title?: string;
};

type BreadcrumbsElementProps = {
  label?: string;
  className?: string;
  children?: ReactNode;
};

/** The class the page header's quiet wayfinding line styles (`inner-nav.css`): secondary ink, `›` between crumbs. */
const WAYFINDING_CLASS = "oc-breadcrumbs";

type BreadcrumbItemElementProps = {
  href?: string;
  onClick?: (event: MouseEvent) => void;
  menu?: unknown;
  isCurrent?: boolean;
  children?: ReactNode;
};

/** An ancestor without a link (an area name) reads as regular-weight secondary text, not as a current page. */
function unlinkedLabel(label: ReactNode): ReactNode {
  return (
    <Text as="span" type="inherit" color="secondary" weight="normal">
      {label}
    </Text>
  );
}

function normalizeLabel(text: string): string {
  return text.trim().toLowerCase();
}

function normalizeHref(href: string): string {
  const trimmed = href.trim();
  return trimmed.length > 1 ? trimmed.replace(/\/+$/, "") : trimmed;
}

function extractPlainText(node: ReactNode): string {
  if (typeof node === "string" || typeof node === "number") return String(node);
  if (Array.isArray(node)) return node.map(extractPlainText).join("");
  if (isValidElement<{ children?: ReactNode }>(node)) {
    return extractPlainText(node.props.children);
  }
  return "";
}

/** The crumb that names the page itself: marked current, or a last crumb that links nowhere. */
function isCurrentPageItem(item: ReactNode): boolean {
  if (!isValidElement<BreadcrumbItemElementProps>(item) || item.type !== BreadcrumbItem) return false;
  const { isCurrent, href, onClick, menu } = item.props;
  if (isCurrent !== undefined) return isCurrent;
  return !href && !onClick && !menu;
}

function isNavigableItem(item: ReactNode): boolean {
  if (!isValidElement<BreadcrumbItemElementProps>(item) || item.type !== BreadcrumbItem) return false;
  const { href, onClick, menu } = item.props;
  return Boolean(href || onClick || menu);
}

/**
 * Drops the last crumbs while they repeat the page's `<h1>` and link nowhere, so the trail never ends with the title
 * under it. A crumb that links is a way back up (a list the page belongs to, a requirement list named like its
 * framework), so it stays even when its text is the title's.
 */
function trimTitleRepeats<T>(
  trail: T[],
  title: string | undefined,
  labelOf: (item: T) => string,
  links: (item: T) => boolean,
): T[] {
  const heading = title ? normalizeLabel(title) : "";
  const trimmed = [...trail];
  while (heading && trimmed.length > 0) {
    const last = trimmed[trimmed.length - 1]!;
    if (links(last) || normalizeLabel(labelOf(last)) !== heading) break;
    trimmed.pop();
  }
  return trimmed;
}

function flattenBreadcrumbChildren(children: ReactNode): ReactNode[] {
  const items: ReactNode[] = [];
  Children.forEach(children, (child) => {
    if (child === null || child === undefined || typeof child === "boolean" || child === "") return;
    if (isValidElement<{ children?: ReactNode }>(child) && child.type === Fragment) {
      items.push(...flattenBreadcrumbChildren(child.props.children));
    } else {
      items.push(child);
    }
  });
  return items;
}

/**
 * Area-down wayfinding breadcrumbs, ancestors only (breadcrumb spec, DESIGN.md "Where am I"):
 * - The current page is the `<h1>` under the trail, so it is never a crumb: the trail drops its current item (marked
 *   `isCurrent`, or a last crumb that links nowhere) and then any last crumbs that repeat
 *   `title` and link nowhere. A crumb that links always stays, so the trail keeps every way back the screen gives.
 *   What is left is the way back up, every item rendered with `isCurrent={false}` so no ancestor is announced as the
 *   current page.
 * - When a screen supplies its own `<Breadcrumbs>`, preserves its exact landmark `label` and deduplicates overlapping
 *   prefix segments from `areaBreadcrumbs`.
 * - When a screen supplies no breadcrumbs, renders `areaBreadcrumbs` under `<Breadcrumbs label={label}>` (default
 *   `"Page location"`).
 * - Renders nothing on a top-level page (single-segment trails, area tabs) or when no ancestor links anywhere; linkless
 *   ancestors (an area name) read as regular-weight secondary text.
 */
export function WayfindingBreadcrumbs(props: WayfindingBreadcrumbsProps): ReactNode {
  const { t } = useTranslation("shell-home");
  const areaHrefs = usePageHostContext()?.areaHrefs;
  return buildTrail(props, props.label ?? t("shell.location"), areaHrefs).node;
}

export type TrailParent = {
  label: string;
  href: string;
  /** The ancestor crumb's own click handler, so both ways to the parent leave the page alike. A modified click opens a tab. */
  onNavigateBack?: (event: MouseEvent) => void;
};

/**
 * The page's parent: the nearest ancestor of its trail that has a page of its own (a record's register, a connector's
 * Connectors list). `undefined` on a top-level page, which has no trail. The shell's top row offers it as the way back
 * when the user did not arrive from another area.
 */
export function trailParent(props: WayfindingBreadcrumbsProps): TrailParent | undefined {
  return buildTrail(props, "").parent;
}

const NO_TRAIL: { node: ReactNode; parent?: TrailParent } = { node: null };

function buildTrail(
  { areaBreadcrumbs, screenBreadcrumbs, hasAreaTabs = false, title }: WayfindingBreadcrumbsProps,
  label: string,
  areaHrefs?: Readonly<Record<string, string>>,
): { node: ReactNode; parent?: TrailParent } {
  // An area's name (an ancestor with no page of its own) leads to the area's first page.
  const areaHrefOf = (text: string): string | undefined => areaHrefs?.[normalizeLabel(text)];
  if (isValidElement<BreadcrumbsElementProps>(screenBreadcrumbs) && screenBreadcrumbs.type === Breadcrumbs) {
    const screenItems = flattenBreadcrumbChildren(screenBreadcrumbs.props.children);
    const firstItem = screenItems[0];
    const firstScreenLabel = firstItem !== undefined ? normalizeLabel(extractPlainText(firstItem)) : "";
    const firstScreenHref =
      isValidElement<BreadcrumbItemElementProps>(firstItem) && typeof firstItem.props.href === "string"
        ? normalizeHref(firstItem.props.href)
        : "";

    let prefixSegments: readonly BreadcrumbSegment[] = [];
    if (areaBreadcrumbs && areaBreadcrumbs.length > 0) {
      const matchIndex = areaBreadcrumbs.findIndex((seg) => {
        if (firstScreenLabel && normalizeLabel(seg.label) === firstScreenLabel) return true;
        if (firstScreenHref && seg.href && normalizeHref(seg.href) === firstScreenHref) return true;
        return false;
      });
      prefixSegments = matchIndex >= 0 ? areaBreadcrumbs.slice(0, matchIndex) : areaBreadcrumbs;
    }

    if (prefixSegments.length + screenItems.length < 2) {
      return NO_TRAIL;
    }

    const prefixItems = prefixSegments.map((segment, index) => (
      <BreadcrumbItem key={`area-${index}-${segment.label}`} href={segment.href}>
        {segment.label}
      </BreadcrumbItem>
    ));

    const combinedItems: ReactNode[] = [...prefixItems, ...screenItems];

    const trail = combinedItems.length > 0 && isCurrentPageItem(combinedItems[combinedItems.length - 1])
      ? combinedItems.slice(0, -1)
      : combinedItems;
    const ancestors = trimTitleRepeats(trail, title, extractPlainText, isNavigableItem);
    if (!ancestors.some(isNavigableItem)) return NO_TRAIL;

    const normalizedItems = ancestors.map((item) => {
      if (!isValidElement<BreadcrumbItemElementProps>(item) || item.type !== BreadcrumbItem) {
        return item;
      }
      const { children } = item.props;
      if (isNavigableItem(item)) return cloneElement(item, { isCurrent: false }, children);
      const areaHref = areaHrefOf(extractPlainText(item));
      return areaHref
        ? cloneElement(item, { isCurrent: false, href: areaHref }, children)
        : cloneElement(item, { isCurrent: false }, unlinkedLabel(children));
    });

    let parent: TrailParent | undefined;
    for (const item of ancestors) {
      if (isValidElement<BreadcrumbItemElementProps>(item) && typeof item.props.href === "string" && item.props.href) {
        const { href, onClick } = item.props;
        parent = {
          label: extractPlainText(item),
          href,
          onNavigateBack: onClick && ((event) => {
            if (isPlainLinkClick(event)) onClick(event);
          }),
        };
      }
    }

    const ownClass = screenBreadcrumbs.props.className;
    return {
      node: cloneElement(
        screenBreadcrumbs,
        {
          ...(screenBreadcrumbs.props.label ? {} : { label }),
          className: ownClass ? `${WAYFINDING_CLASS} ${ownClass}` : WAYFINDING_CLASS,
        },
        ...normalizedItems,
      ),
      parent,
    };
  }

  if (screenBreadcrumbs !== null && screenBreadcrumbs !== undefined && screenBreadcrumbs !== false) {
    return { node: <>{screenBreadcrumbs}</> };
  }

  const segments: BreadcrumbSegment[] = areaBreadcrumbs ? [...areaBreadcrumbs] : [];

  // R3: No breadcrumb on a top-level page or top-level section page (audits sections included);
  // breadcrumbs appear only on pages below one (a record, a connector page, or a settings section
  // with a navigable ancestor).
  const hasNavigableAncestor = segments.slice(0, -1).some((segment) => Boolean(segment.href));
  if (segments.length < 2 || !hasNavigableAncestor) return NO_TRAIL;
  if (hasAreaTabs && segments.length < 3) return NO_TRAIL;

  // The last segment is the page itself, which the `<h1>` names.
  const ancestors = trimTitleRepeats(
    segments.slice(0, -1),
    title,
    (segment) => segment.label,
    (segment) => Boolean(segment.href),
  );

  const parentSegment = [...ancestors].reverse().find((segment) => Boolean(segment.href));
  return {
    node: (
      <Breadcrumbs label={label} className={WAYFINDING_CLASS}>
        {ancestors.map((segment, index) => {
          const href = segment.href ?? areaHrefOf(segment.label);
          return (
            <BreadcrumbItem key={`${index}-${segment.label}`} href={href} isCurrent={false}>
              {href ? segment.label : unlinkedLabel(segment.label)}
            </BreadcrumbItem>
          );
        })}
      </Breadcrumbs>
    ),
    parent: parentSegment?.href ? { label: parentSegment.label, href: parentSegment.href } : undefined,
  };
}
