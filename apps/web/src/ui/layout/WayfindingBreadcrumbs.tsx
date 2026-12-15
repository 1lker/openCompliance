import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Text } from "@astryxdesign/core/Text";
import { Children, cloneElement, Fragment, isValidElement, type ReactElement, type ReactNode } from "react";
import "../ui.css";
import type { BreadcrumbSegment } from "./PageHostContext";

export type WayfindingBreadcrumbsProps = {
  /** Accessible name for the `<Breadcrumbs>` landmark when not supplied by `screenBreadcrumbs`. */
  label?: string;
  areaBreadcrumbs?: readonly BreadcrumbSegment[];
  screenBreadcrumbs?: ReactNode;
  breadcrumbSuffix?: string;
  /** True when the page renders sibling area tabs directly below its title (top-level tabbed area). */
  hasAreaTabs?: boolean;
  /** The page's `<h1>`. The trail ends at the last ancestor, never with a crumb that repeats it. */
  title?: string;
};

type BreadcrumbsElementProps = {
  label?: string;
  children?: ReactNode;
};

type BreadcrumbItemElementProps = {
  href?: string;
  onClick?: unknown;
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
 *   `isCurrent`, the `breadcrumbSuffix`, or a last crumb that links nowhere) and then any last crumbs that repeat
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
export function WayfindingBreadcrumbs({
  label = "Page location",
  areaBreadcrumbs,
  screenBreadcrumbs,
  breadcrumbSuffix,
  hasAreaTabs = false,
  title,
}: WayfindingBreadcrumbsProps): ReactNode {
  const trimmedSuffix = breadcrumbSuffix?.trim() ?? "";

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

    const lastItem = screenItems[screenItems.length - 1];
    const lastScreenLabel = lastItem !== undefined ? normalizeLabel(extractPlainText(lastItem)) : "";
    const appendSuffix =
      trimmedSuffix.length > 0 && normalizeLabel(trimmedSuffix) !== lastScreenLabel;

    if (prefixSegments.length + screenItems.length + (appendSuffix ? 1 : 0) < 2) {
      return null;
    }

    const prefixItems = prefixSegments.map((segment, index) => (
      <BreadcrumbItem key={`area-${index}-${segment.label}`} href={segment.href}>
        {segment.label}
      </BreadcrumbItem>
    ));

    const updatedScreenItems = [...screenItems];
    if (appendSuffix && updatedScreenItems.length > 0) {
      const lastIndex = updatedScreenItems.length - 1;
      const tail = updatedScreenItems[lastIndex];
      if (isValidElement<BreadcrumbItemElementProps>(tail)) {
        const matchedAreaSegment =
          !tail.props.href && lastScreenLabel
            ? areaBreadcrumbs?.find((seg) => normalizeLabel(seg.label) === lastScreenLabel && Boolean(seg.href))
            : undefined;
        const patch: Partial<BreadcrumbItemElementProps> = { isCurrent: false };
        if (matchedAreaSegment?.href) {
          patch.href = matchedAreaSegment.href;
        }
        updatedScreenItems[lastIndex] = cloneElement(
          tail as ReactElement<BreadcrumbItemElementProps>,
          patch,
        );
      }
    }

    const suffixItem = appendSuffix ? (
      <BreadcrumbItem key={`suffix-${trimmedSuffix}`} isCurrent>
        {trimmedSuffix}
      </BreadcrumbItem>
    ) : null;

    const combinedItems: ReactNode[] = [
      ...prefixItems,
      ...updatedScreenItems,
      ...(suffixItem ? [suffixItem] : []),
    ];

    const trail = combinedItems.length > 0 && isCurrentPageItem(combinedItems[combinedItems.length - 1])
      ? combinedItems.slice(0, -1)
      : combinedItems;
    const ancestors = trimTitleRepeats(trail, title, extractPlainText, isNavigableItem);
    if (!ancestors.some(isNavigableItem)) return null;

    const normalizedItems = ancestors.map((item) => {
      if (!isValidElement<BreadcrumbItemElementProps>(item) || item.type !== BreadcrumbItem) {
        return item;
      }
      const { children } = item.props;
      return cloneElement(item, { isCurrent: false }, isNavigableItem(item) ? children : unlinkedLabel(children));
    });

    return cloneElement(
      screenBreadcrumbs,
      screenBreadcrumbs.props.label ? undefined : { label },
      ...normalizedItems,
    );
  }

  if (screenBreadcrumbs !== null && screenBreadcrumbs !== undefined && screenBreadcrumbs !== false) {
    return <>{screenBreadcrumbs}</>;
  }

  const segments: BreadcrumbSegment[] = areaBreadcrumbs ? [...areaBreadcrumbs] : [];
  if (trimmedSuffix.length > 0) {
    const lastSegment = segments[segments.length - 1];
    if (!lastSegment || normalizeLabel(lastSegment.label) !== normalizeLabel(trimmedSuffix)) {
      segments.push({ label: trimmedSuffix });
    }
  }

  // R3: No breadcrumb on a top-level page or top-level section page (audits sections included);
  // breadcrumbs appear only on pages below one (a record, a connector page, or a settings section
  // with a navigable ancestor).
  const hasNavigableAncestor = segments.slice(0, -1).some((segment) => Boolean(segment.href));
  if (segments.length < 2 || !hasNavigableAncestor) return null;
  if (hasAreaTabs && trimmedSuffix.length === 0 && segments.length < 3) return null;

  // The last segment is the page itself, which the `<h1>` names.
  const ancestors = trimTitleRepeats(
    segments.slice(0, -1),
    title,
    (segment) => segment.label,
    (segment) => Boolean(segment.href),
  );

  return (
    <Breadcrumbs label={label}>
      {ancestors.map((segment, index) => (
        <BreadcrumbItem key={`${index}-${segment.label}`} href={segment.href} isCurrent={false}>
          {segment.href ? segment.label : unlinkedLabel(segment.label)}
        </BreadcrumbItem>
      ))}
    </Breadcrumbs>
  );
}
