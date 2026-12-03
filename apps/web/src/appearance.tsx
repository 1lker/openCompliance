import {
  DropdownMenu,
  DropdownMenuDivider,
  DropdownMenuGroup,
  DropdownMenuRadioGroup,
  DropdownMenuRadioItem,
} from "@astryxdesign/core/DropdownMenu";
import { defineTheme } from "@astryxdesign/core/theme";
import { neutralPalettes } from "@astryxdesign/theme-neutral";
import { neutralTheme } from "@astryxdesign/theme-neutral/built";
import { useEffect, useState } from "react";

const storageKey = "open-compliance.appearance";
const legacyStorageKey = "portable-compliance.appearance";
const modeLabels = { light: "Light", dark: "Dark", system: "System" } as const;
const accents = {
  monochrome: { label: "Monochrome", palette: neutralPalettes.neutral },
  blue: { label: "Blue", palette: neutralPalettes.blue },
  violet: { label: "Violet", palette: neutralPalettes.purple },
  teal: { label: "Teal", palette: neutralPalettes.teal },
  cyan: { label: "Cyan", palette: neutralPalettes.cyan },
  pink: { label: "Pink", palette: neutralPalettes.pink },
  orange: { label: "Orange", palette: neutralPalettes.orange },
  amber: { label: "Amber", palette: neutralPalettes.yellow },
} as const;
type Mode = keyof typeof modeLabels;
type Accent = keyof typeof accents;

type Appearance = { mode: Mode; accent: Accent };

const defaultAppearance: Appearance = { mode: "light", accent: "monochrome" };

function isMode(value: unknown): value is Mode {
  return typeof value === "string" && Object.hasOwn(modeLabels, value);
}

function isAccent(value: unknown): value is Accent {
  return typeof value === "string" && Object.hasOwn(accents, value);
}

function syncDocumentMode(mode: Mode) {
  if (typeof document === "undefined") return;
  if (mode === "system") {
    document.documentElement.removeAttribute("data-theme");
  } else {
    document.documentElement.setAttribute("data-theme", mode);
  }
}

function readAppearance(): Appearance {
  try {
    const saved = JSON.parse(
      window.localStorage.getItem(storageKey)
        ?? window.localStorage.getItem(legacyStorageKey)
        ?? "null",
    ) as Partial<Appearance> | null;
    const appearance: Appearance = {
      mode: isMode(saved?.mode) ? saved.mode : defaultAppearance.mode,
      accent: isAccent(saved?.accent) ? saved.accent : defaultAppearance.accent,
    };
    syncDocumentMode(appearance.mode);
    return appearance;
  } catch {
    syncDocumentMode(defaultAppearance.mode);
    return defaultAppearance;
  }
}

function accentTheme(name: string, palette: (typeof accents)[Accent]["palette"]) {
  const accent: [string, string] = [palette.light["40"], palette.dark["75"]];

  return defineTheme({
    name,
    extends: neutralTheme,
    tokens: {
      "--color-accent": accent,
      "--color-accent-muted": [palette.light["90"], palette.dark["25"]],
      "--color-text-accent": accent,
      "--color-icon-accent": accent,
    },
  });
}

const themes = new Map(Object.entries(accents).map(([value, { palette }]) => [
  value,
  value === "monochrome" ? neutralTheme : accentTheme(`open-compliance-${value}`, palette),
]));

export function useAppearance() {
  const [appearance, setAppearance] = useState(readAppearance);

  useEffect(() => {
    syncDocumentMode(appearance.mode);
    try {
      window.localStorage.setItem(storageKey, JSON.stringify(appearance));
    } catch {
      // Browser storage can be unavailable. The current session still remembers its choice.
    }
  }, [appearance]);

  useEffect(() => {
    function onStorage(event: StorageEvent) {
      if (event.key !== null && event.key !== storageKey && event.key !== legacyStorageKey) return;
      const next = readAppearance();
      setAppearance((current) =>
        current.mode === next.mode && current.accent === next.accent ? current : next,
      );
    }
    window.addEventListener("storage", onStorage);
    return () => window.removeEventListener("storage", onStorage);
  }, []);

  return {
    appearance,
    setAppearance,
    theme: themes.get(appearance.accent) ?? neutralTheme,
  };
}

function AppearanceGlyph() {
  return (
    <svg
      width="16"
      height="16"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.75"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      <circle cx="12" cy="12" r="9" />
      <path d="M12 3a9 9 0 0 1 0 18Z" fill="currentColor" stroke="none" />
    </svg>
  );
}

export function AppearanceMenu({
  appearance,
  onChange,
  alignment = "end",
  placement,
  className,
  showIcon = false,
  isIconOnly = false,
}: {
  appearance: Appearance;
  onChange: (appearance: Appearance) => void;
  alignment?: "start" | "center" | "end";
  placement?: "above" | "below" | "start" | "end";
  className?: string;
  showIcon?: boolean;
  isIconOnly?: boolean;
}) {
  return (
    <DropdownMenu
      button={{
        label: "Appearance",
        variant: "ghost",
        size: "sm",
        className,
        isIconOnly,
        icon: showIcon || isIconOnly ? <AppearanceGlyph /> : undefined,
        tooltip: isIconOnly ? "Appearance" : undefined,
      }}
      alignment={alignment}
      placement={placement}
    >
      <DropdownMenuGroup title="Theme">
        <DropdownMenuRadioGroup
          label="Theme"
          value={appearance.mode}
          onChange={(mode) => {
            if (isMode(mode)) onChange({ ...appearance, mode });
          }}
        >
          {Object.entries(modeLabels).map(([value, label]) => (
            <DropdownMenuRadioItem key={value} value={value} label={label} />
          ))}
        </DropdownMenuRadioGroup>
      </DropdownMenuGroup>
      <DropdownMenuDivider />
      <DropdownMenuGroup title="Accent">
        <DropdownMenuRadioGroup
          label="Accent"
          value={appearance.accent}
          onChange={(accent) => {
            if (isAccent(accent)) onChange({ ...appearance, accent });
          }}
        >
          {Object.entries(accents).map(([value, { label, palette }]) => (
            <DropdownMenuRadioItem
              key={value}
              value={value}
              label={label}
              icon={
                <span aria-hidden="true" className="accent-swatch"
                  style={{ backgroundColor: `light-dark(${palette.light["40"]}, ${palette.dark["75"]})` }} />
              }
            />
          ))}
        </DropdownMenuRadioGroup>
      </DropdownMenuGroup>
    </DropdownMenu>
  );
}
