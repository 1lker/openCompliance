import { useTranslation } from "react-i18next";
import { DropdownMenuGroup, useDropdownMenuContext } from "@astryxdesign/core/DropdownMenu";
import { Icon } from "@astryxdesign/core/Icon";
import { Text } from "@astryxdesign/core/Text";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { useId, useRef, useState, type KeyboardEvent } from "react";
import { AccentSwatch } from "./layout";
import "./ui.css";

/**
 * Shared maximum height (px) for the Appearance menu so all modes and accents fit without
 * Astryx's 300 px default menu cap clipping drilled-in mobile views; the viewport still bounds it.
 */
export const APPEARANCE_MENU_MAX_HEIGHT = 520;

export type AppearanceAccentOption = {
  value: string;
  label: string;
  color: string;
};

type PointerFocusOptions = FocusOptions & { focusVisible?: boolean };

/**
 * Compact 4x2 accent swatch grid inside the Appearance menu.
 * Keeps standard `role="menuitemradio"` items in DOM order so Astryx's menu Up/Down navigation,
 * typeahead, single-focus hover highlight, press handling and screen-reader announcements work
 * unchanged while Left/Right Arrow move across each row (wrapping at the row's trailing edge to
 * match the menu's wrap behaviour, and letting Left Arrow from the first column bubble to close
 * the submenu).
 */
export function AppearanceAccentGrid({
  options,
  value,
  onChange,
}: {
  options: readonly AppearanceAccentOption[];
  value: string;
  onChange: (value: string) => void;
}) {
  const { t } = useTranslation("shell-home");
  const headingId = useId();
  const gridRef = useRef<HTMLDivElement>(null);
  const menuCtx = useDropdownMenuContext();
  const [highlighted, setHighlighted] = useState<string | null>(null);
  const activeOption =
    options.find((option) => option.value === highlighted)
    ?? options.find((option) => option.value === value)
    ?? options[0];

  function handleGridKeyDown(event: KeyboardEvent<HTMLDivElement>) {
    if (event.ctrlKey || event.metaKey || event.altKey) return;
    if (event.key !== "ArrowRight" && event.key !== "ArrowLeft") return;

    const grid = gridRef.current;
    if (!grid) return;

    const active = event.target instanceof HTMLElement
      ? event.target.closest<HTMLElement>('[role="menuitemradio"]')
      : null;
    if (!active || !grid.contains(active)) return;

    const activeRect = active.getBoundingClientRect();
    if (activeRect.height <= 0) return;
    const activeMidY = (activeRect.top + activeRect.bottom) / 2;
    const rowSwatches = Array.from(grid.querySelectorAll<HTMLElement>('[role="menuitemradio"]')).filter((swatch) => {
      const rect = swatch.getBoundingClientRect();
      return rect.height > 0 && rect.top <= activeMidY && rect.bottom >= activeMidY;
    });

    const colIndex = rowSwatches.indexOf(active);
    if (colIndex === -1 || rowSwatches.length <= 1) return;

    const isRtl = typeof window !== "undefined" && window.getComputedStyle(grid).direction === "rtl";
    const isForward = event.key === (isRtl ? "ArrowLeft" : "ArrowRight");

    if (!isForward) {
      // Let the submenu handle Left Arrow (Right in RTL) from the first column so it closes cleanly.
      if (colIndex === 0) return;
      const previous = rowSwatches[colIndex - 1];
      if (!previous) return;
      event.preventDefault();
      event.stopPropagation();
      previous.focus();
      return;
    }

    const next = rowSwatches[(colIndex + 1) % rowSwatches.length];
    if (!next) return;
    event.preventDefault();
    event.stopPropagation();
    next.focus();
  }

  return (
    <DropdownMenuGroup aria-labelledby={headingId}>
      <div className="oc-appearance-accent-header">
        <Text as="span" id={headingId} type="supporting" color="secondary">
          {t("theme.accent")}
        </Text>
        {activeOption && (
          <Text as="span" type="supporting" color="secondary" aria-hidden="true">
            {activeOption.label}
          </Text>
        )}
      </div>
      <div
        ref={gridRef}
        role="group"
        aria-label={t("theme.accent")}
        className="oc-appearance-swatch-grid"
        onKeyDown={handleGridKeyDown}
      >
        {options.map((option) => {
          const isChecked = option.value === value;
          return (
            <div
              key={option.value}
              role="menuitemradio"
              aria-checked={isChecked}
              tabIndex={-1}
              className="oc-appearance-swatch-option"
              onClick={() => {
                onChange(option.value);
                menuCtx?.closeMenu();
              }}
              onFocus={() => setHighlighted(option.value)}
              onBlur={() => setHighlighted((current) => (current === option.value ? null : current))}
              onPointerMove={(event) => {
                if (event.pointerType !== "mouse") return;
                const target = event.currentTarget;
                if (target === target.ownerDocument.activeElement) return;
                const focusOptions: PointerFocusOptions = { preventScroll: true, focusVisible: false };
                target.focus(focusOptions);
              }}
            >
              <span className="oc-appearance-swatch-dot" aria-hidden="true">
                <AccentSwatch color={option.color} />
                {isChecked && (
                  <Icon
                    icon="check"
                    size="xsm"
                    className="oc-appearance-swatch-check"
                    aria-hidden="true"
                  />
                )}
              </span>
              <VisuallyHidden>{option.label}</VisuallyHidden>
            </div>
          );
        })}
      </div>
    </DropdownMenuGroup>
  );
}
