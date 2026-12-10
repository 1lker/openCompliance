import { DropdownMenuGroup, useDropdownMenuContext } from "@astryxdesign/core/DropdownMenu";
import { Icon } from "@astryxdesign/core/Icon";
import { Text } from "@astryxdesign/core/Text";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { useId, useState } from "react";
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
 * Keeps standard `role="menuitemradio"` items in DOM order so Astryx's menu keyboard navigation,
 * typeahead, single-focus hover highlight, press handling and screen-reader announcements work
 * unchanged while fitting all modes and all eight accents without clipping at every viewport size.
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
  const headingId = useId();
  const menuCtx = useDropdownMenuContext();
  const [highlighted, setHighlighted] = useState<string | null>(null);
  const activeOption =
    options.find((option) => option.value === highlighted)
    ?? options.find((option) => option.value === value)
    ?? options[0];

  return (
    <DropdownMenuGroup aria-labelledby={headingId}>
      <div className="oc-appearance-accent-header">
        <Text as="span" id={headingId} type="supporting" color="secondary">
          Accent
        </Text>
        {activeOption && (
          <Text as="span" type="supporting" color="secondary" aria-hidden="true">
            {activeOption.label}
          </Text>
        )}
      </div>
      <div
        role="group"
        aria-label="Accent"
        className="oc-appearance-swatch-grid"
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
