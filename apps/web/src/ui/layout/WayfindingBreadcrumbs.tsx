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

function renderSegmentLabel(segment: BreadcrumbSegment, isLast: boolean): ReactNode {
  if (!isLast && !segment.href) {
    return (
      <Text as="span" type="inherit" color="secondary" weight="normal">
        {segment.label}
      </Text>
    );
  }
  return segment.label;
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
 * Area-down wayfinding breadcrumbs:
 * - When a screen supplies its own `<Breadcrumbs>`, preserves its exact landmark `label`,
 *   deduplicates overlapping prefix segments from `areaBreadcrumbs`, and appends an optional
 *   non-duplicate `breadcrumbSuffix`.
 * - When a screen supplies no breadcrumbs, renders `areaBreadcrumbs` (+ optional `breadcrumbSuffix`)
 *   under `<Breadcrumbs label={label}>` (default `"Page location"`).
 * - Suppresses single-segment trails (`< 2` items) and renders linkless ancestor segments in
 *   regular-weight secondary text so only the current leaf uses primary semibold ink.
 */
export function WayfindingBreadcrumbs({
  label = "Page location",
  areaBreadcrumbs,
  screenBreadcrumbs,
  breadcrumbSuffix,
  hasAreaTabs = false,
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

    const normalizedItems = combinedItems.map((item, index) => {
      const isLast = index === combinedItems.length - 1;
      if (!isValidElement<BreadcrumbItemElementProps>(item) || item.type !== BreadcrumbItem) {
        return item;
      }
      const { href, onClick, menu, isCurrent, children } = item.props;
      if (!isLast && !isCurrent && !href && !onClick && !menu) {
        return cloneElement(
          item,
          undefined,
          <Text as="span" type="inherit" color="secondary" weight="normal">
            {children}
          </Text>,
        );
      }
      return item;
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

  return (
    <Breadcrumbs label={label}>
      {segments.map((segment, index) => {
        const isLast = index === segments.length - 1;
        return (
          <BreadcrumbItem
            key={`${index}-${segment.label}`}
            href={isLast ? undefined : segment.href}
            isCurrent={isLast || undefined}
          >
            {renderSegmentLabel(segment, isLast)}
          </BreadcrumbItem>
        );
      })}
    </Breadcrumbs>
  );
}
