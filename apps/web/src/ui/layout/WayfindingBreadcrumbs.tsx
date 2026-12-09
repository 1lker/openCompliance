import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Children, cloneElement, Fragment, isValidElement, type ReactElement, type ReactNode } from "react";
import type { BreadcrumbSegment } from "./PageHostContext";

export type WayfindingBreadcrumbsProps = {
  areaBreadcrumbs?: readonly BreadcrumbSegment[];
  screenBreadcrumbs?: ReactNode;
  breadcrumbSuffix?: string;
};

type BreadcrumbsElementProps = {
  label?: string;
  children?: ReactNode;
};

type BreadcrumbItemElementProps = {
  href?: string;
  isCurrent?: boolean;
  children?: ReactNode;
};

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
 * Area-down wayfinding breadcrumbs (IAN-601, SPEC §6.1.3):
 * - When a screen supplies its own `<Breadcrumbs>`, preserves its exact landmark `label`,
 *   deduplicates overlapping prefix segments from `areaBreadcrumbs`, and appends an optional
 *   non-duplicate `breadcrumbSuffix`.
 * - When a screen supplies no breadcrumbs, renders `areaBreadcrumbs` (+ optional `breadcrumbSuffix`)
 *   under `<Breadcrumbs label="Page location">`.
 * - Renders nothing when no segments apply (e.g. root views `Home` and `My work`).
 */
export function WayfindingBreadcrumbs({
  areaBreadcrumbs,
  screenBreadcrumbs,
  breadcrumbSuffix,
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

    if (prefixSegments.length === 0 && !appendSuffix) {
      return screenBreadcrumbs;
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

    return cloneElement(
      screenBreadcrumbs,
      undefined,
      ...prefixItems,
      ...updatedScreenItems,
      ...(suffixItem ? [suffixItem] : []),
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

  if (segments.length === 0) return null;

  return (
    <Breadcrumbs label="Page location">
      {segments.map((segment, index) => {
        const isLast = index === segments.length - 1;
        return (
          <BreadcrumbItem
            key={`${index}-${segment.label}`}
            href={isLast ? undefined : segment.href}
            isCurrent={isLast || undefined}
          >
            {segment.label}
          </BreadcrumbItem>
        );
      })}
    </Breadcrumbs>
  );
}
