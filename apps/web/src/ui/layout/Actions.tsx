import { HStack } from "@astryxdesign/core/HStack";
import { useCallback, useLayoutEffect, useState, type ReactNode, type Ref } from "react";
import { useIsCompact, useIsNarrow } from "../breakpoints";
import "../ui.css";
import "./actions.css";

const COMPACT_ACTION_SELECTOR = '[aria-haspopup="menu"], [role="radiogroup"]';
const INLINE_WITH_COMPACT_ATTR = "data-oc-inline-with-compact";
const SHARE_ROW_ATTR = "data-oc-share-row";

function collectEffectiveActionItems(container: Element): Element[] {
  const items: Element[] = [];
  for (const child of Array.from(container.children)) {
    if (
      child.classList.contains("oc-portal-slot")
      || child.classList.contains("workspace-app")
      || child.classList.contains("oc-origin-scope")
    ) {
      items.push(...collectEffectiveActionItems(child));
    } else {
      items.push(child);
    }
  }
  return items;
}

function isHiddenActionItem(el: Element): boolean {
  if (el.hasAttribute("hidden") || el.hasAttribute("popover")) return true;
  if (el.matches('[role="menu"], [role="listbox"], [role="tooltip"], dialog')) return true;
  return window.getComputedStyle(el).display === "none";
}

function isCompactActionItem(el: Element): boolean {
  return (
    el.classList.contains("oc-action-fixed")
    || el.matches(COMPACT_ACTION_SELECTOR)
    || el.querySelector(COMPACT_ACTION_SELECTOR) !== null
  );
}

function syncActionRow(row: Element) {
  const visibleItems: { el: Element; kind: "compact" | "stretchable" }[] = [];

  for (const item of collectEffectiveActionItems(row)) {
    if (isHiddenActionItem(item)) {
      if (item.hasAttribute(SHARE_ROW_ATTR)) {
        item.removeAttribute(SHARE_ROW_ATTR);
      }
      continue;
    }
    if (item.classList.contains("oc-actions")) {
      syncActionRow(item);
      continue;
    }
    visibleItems.push({
      el: item,
      kind: isCompactActionItem(item) ? "compact" : "stretchable",
    });
  }

  let compactCount = 0;
  let stretchableCount = 0;
  for (const item of visibleItems) {
    if (item.kind === "compact") compactCount += 1;
    else stretchableCount += 1;
  }

  // Keep `[one button] + [MoreMenu / SegmentedControl]` on one row via the row attribute, and when
  // two or more buttons sit with a compact menu trigger, pair the adjacent button with the trigger
  // so it is never stranded alone on its own row below 640 px.
  if (compactCount > 0 && stretchableCount === 1) {
    if (row.getAttribute(INLINE_WITH_COMPACT_ATTR) !== "true") {
      row.setAttribute(INLINE_WITH_COMPACT_ATTR, "true");
    }
  } else if (row.hasAttribute(INLINE_WITH_COMPACT_ATTR)) {
    row.removeAttribute(INLINE_WITH_COMPACT_ATTR);
  }

  const pairedItems = new Set<Element>();
  if (compactCount > 0 && stretchableCount >= 2) {
    for (let index = 0; index < visibleItems.length; index += 1) {
      if (visibleItems[index]!.kind !== "compact") continue;
      const prev = visibleItems[index - 1];
      const next = visibleItems[index + 1];
      if (prev?.kind === "stretchable" && !pairedItems.has(prev.el)) {
        pairedItems.add(prev.el);
      } else if (next?.kind === "stretchable" && !pairedItems.has(next.el)) {
        pairedItems.add(next.el);
      }
    }
  }

  for (const { el } of visibleItems) {
    if (pairedItems.has(el)) {
      if (el.getAttribute(SHARE_ROW_ATTR) !== "true") {
        el.setAttribute(SHARE_ROW_ATTR, "true");
      }
    } else if (el.hasAttribute(SHARE_ROW_ATTR)) {
      el.removeAttribute(SHARE_ROW_ATTR);
    }
  }
}

function clearActionRowState(root: Element) {
  root.removeAttribute(INLINE_WITH_COMPACT_ATTR);
  for (const nested of root.querySelectorAll(`.oc-actions[${INLINE_WITH_COMPACT_ATTR}]`)) {
    nested.removeAttribute(INLINE_WITH_COMPACT_ATTR);
  }
  for (const paired of root.querySelectorAll(`[${SHARE_ROW_ATTR}]`)) {
    paired.removeAttribute(SHARE_ROW_ATTR);
  }
}

function assignRef<T>(ref: Ref<T> | undefined, value: T | null) {
  if (!ref) return;
  if (typeof ref === "function") {
    ref(value);
  } else {
    ref.current = value;
  }
}

export type ActionsProps = {
  /** Horizontal alignment. Use `"end"` in drawer and dialog footers. */
  align?: "start" | "end" | "between";
  /** When set, stretches action buttons across the row below the named breakpoint. */
  stretchBelow?: "narrow" | "compact";
  /** Share the phone row, or the whole row at every width in a compact dialog. */
  sharePair?: boolean | "always";
  /**
   * For a start-aligned row that opens with a ghost button under text: pulls the row left by the ghost button's
   * inline padding, so its label lines up with the text above while its hover fill stays whole.
   */
  isFlush?: boolean;
  /** Accessible label when the action row is a named group. */
  "aria-label"?: string;
  /** Optional ref to the action row element. */
  ref?: Ref<HTMLElement>;
  children?: ReactNode;
};

/**
 * Buttons in one row (LAYOUT-SPEC §1 and §3): `HStack gap={2} wrap="wrap"`,
 * end-aligned in drawer and dialog footers ([B:DrawerForm], [T:detail-page:242]).
 */
export function Actions({
  align = "start",
  stretchBelow,
  sharePair = false,
  isFlush = false,
  "aria-label": ariaLabel,
  ref,
  children,
}: ActionsProps) {
  const narrow = useIsNarrow();
  const compact = useIsCompact();
  const stretched = (stretchBelow === "narrow" && narrow) || (stretchBelow === "compact" && compact);
  const [rowEl, setRowEl] = useState<HTMLElement | null>(null);

  const setContainerRef = useCallback((node: HTMLElement | null) => {
    setRowEl(node);
    assignRef(ref, node);
  }, [ref]);

  useLayoutEffect(() => {
    if (!rowEl || !stretched) return;

    syncActionRow(rowEl);
    const observer = typeof MutationObserver !== "undefined"
      ? new MutationObserver(() => syncActionRow(rowEl))
      : null;
    observer?.observe(rowEl, {
      childList: true,
      subtree: true,
      attributes: true,
      attributeFilter: ["aria-haspopup", "role", "class", "hidden", "popover", "style"],
    });

    return () => {
      observer?.disconnect();
      if (!rowEl.parentElement?.closest(".oc-actions-stretched")) {
        clearActionRowState(rowEl);
      }
    };
  }, [rowEl, stretched]);

  return (
    <HStack
      ref={setContainerRef}
      gap={sharePair === "always" && !narrow ? 4 : 2}
      wrap="wrap"
      vAlign="center"
      justify={align}
      aria-label={ariaLabel}
      data-oc-pair={sharePair === "always" || (sharePair && narrow) || undefined}
      className={["oc-actions", stretched && "oc-actions-stretched", isFlush && "oc-actions-flush"].filter(Boolean).join(" ")}
    >
      {children}
    </HStack>
  );
}
