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
const modeLabels = { light: "Light", dark: "Dark", system: "System" } as const;
const accentLabels = { monochrome: "Monochrome", blue: "Blue", violet: "Violet" } as const;
type Mode = keyof typeof modeLabels;
type Accent = keyof typeof accentLabels;

type Appearance = { mode: Mode; accent: Accent };

const defaultAppearance: Appearance = { mode: "light", accent: "monochrome" };

function isMode(value: unknown): value is Mode {
  return typeof value === "string" && Object.hasOwn(modeLabels, value);
}

function isAccent(value: unknown): value is Accent {
  return typeof value === "string" && Object.hasOwn(accentLabels, value);
}

function readAppearance(): Appearance {
  try {
    const saved = JSON.parse(
      window.localStorage.getItem(storageKey)
        ?? window.localStorage.getItem("portable-compliance.appearance")
        ?? "null",
    ) as Partial<Appearance> | null;
    return {
      mode: isMode(saved?.mode) ? saved.mode : defaultAppearance.mode,
      accent: isAccent(saved?.accent) ? saved.accent : defaultAppearance.accent,
    };
  } catch {
    return defaultAppearance;
  }
}

function accentTheme(name: string, palette: typeof neutralPalettes.blue | typeof neutralPalettes.purple) {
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

const themes = {
  monochrome: neutralTheme,
  blue: accentTheme("portable-blue", neutralPalettes.blue),
  violet: accentTheme("portable-violet", neutralPalettes.purple),
};

export function useAppearance() {
  const [appearance, setAppearance] = useState(readAppearance);

  useEffect(() => {
    try {
      window.localStorage.setItem(storageKey, JSON.stringify(appearance));
    } catch {
      // Browser storage can be unavailable. The current session still remembers its choice.
    }
  }, [appearance]);

  return {
    appearance,
    setAppearance,
    theme: themes[appearance.accent],
  };
}

export function AppearanceMenu({
  appearance,
  onChange,
}: {
  appearance: Appearance;
  onChange: (appearance: Appearance) => void;
}) {
  return (
    <DropdownMenu button={{ label: "Appearance", variant: "ghost", size: "sm" }} alignment="end">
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
          {Object.entries(accentLabels).map(([value, label]) => (
            <DropdownMenuRadioItem key={value} value={value} label={label} />
          ))}
        </DropdownMenuRadioGroup>
      </DropdownMenuGroup>
    </DropdownMenu>
  );
}
