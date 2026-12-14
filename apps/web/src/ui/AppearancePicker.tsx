import { Icon } from "@astryxdesign/core/Icon";
import { Text } from "@astryxdesign/core/Text";
import { useRef, useSyncExternalStore, type CSSProperties, type KeyboardEvent, type ReactNode } from "react";
import { InfoDialog } from "./overlay/Dialogs";
import { PeekBlock } from "./overlay/PeekBlock";
import "./appearance-picker.css";

/**
 * The Appearance dialog (preview): the account menu's Appearance choices drawn as cards with a small picture of the
 * app in each theme, as the reference's Settings > Appearance does. Mode and accent apply at once, with the theme
 * reveal; the extra presets are pictures only, so the product owner can judge them before any is built.
 */

export type PickerChoice = { value: string; label: string };
export type AccentChoice = PickerChoice & { color: string };
export type ThemePreset = {
  id: string;
  label: string;
  /** What sets it apart, in a few words. */
  note: string;
  fontFamily: string;
  /** Corner radius of the preview's controls and frame, as a CSS length. */
  radius: string;
  accent: string;
};

let dialogOpen = false;
const listeners = new Set<() => void>();
function setDialogOpen(next: boolean) {
  dialogOpen = next;
  for (const listener of listeners) listener();
}
export function openAppearanceDialog() {
  setDialogOpen(true);
}
export function useAppearanceDialogOpen(): [boolean, () => void] {
  const open = useSyncExternalStore(
    (listener) => {
      listeners.add(listener);
      return () => listeners.delete(listener);
    },
    () => dialogOpen,
  );
  return [open, () => setDialogOpen(false)];
}

/** A small picture of a workspace page: rail, title, a button and three rows, in the colours it is given. */
function Thumb({ scheme, accent, preset }: { scheme: "light" | "dark" | "system"; accent?: string; preset?: ThemePreset }) {
  const vars = {
    ...(accent ? { "--oc-thumb-accent": accent } : {}),
    ...(preset ? { "--oc-thumb-accent": preset.accent, "--oc-thumb-radius": preset.radius, "--oc-thumb-font": preset.fontFamily } : {}),
  } as CSSProperties;
  return (
    <span className="oc-thumb" data-scheme={scheme} style={vars} aria-hidden="true">
      <span className="oc-thumb-half">
        <span className="oc-thumb-rail"><i /><i /><i /><i /></span>
        <span className="oc-thumb-page">
          <span className="oc-thumb-title">{preset ? "Aa" : ""}</span>
          <span className="oc-thumb-button" />
          <span className="oc-thumb-row" /><span className="oc-thumb-row" /><span className="oc-thumb-row" />
        </span>
      </span>
      {scheme === "system" && (
        <span className="oc-thumb-half oc-thumb-half-dark">
          <span className="oc-thumb-rail"><i /><i /><i /><i /></span>
          <span className="oc-thumb-page">
            <span className="oc-thumb-title" />
            <span className="oc-thumb-button" />
            <span className="oc-thumb-row" /><span className="oc-thumb-row" /><span className="oc-thumb-row" />
          </span>
        </span>
      )}
    </span>
  );
}

/** One row of choice cards: a radio group with arrow keys, each card a radio button with its picture and label. */
function CardGroup<T extends PickerChoice>({
  label,
  choices,
  value,
  onChange,
  size,
  render,
}: {
  label: string;
  choices: readonly T[];
  value: string;
  onChange: (value: string) => void;
  size: "md" | "sm";
  render: (choice: T) => ReactNode;
}) {
  const groupRef = useRef<HTMLDivElement>(null);
  function onKeyDown(event: KeyboardEvent<HTMLDivElement>) {
    const step = event.key === "ArrowRight" || event.key === "ArrowDown" ? 1 : event.key === "ArrowLeft" || event.key === "ArrowUp" ? -1 : 0;
    if (step === 0) return;
    event.preventDefault();
    const index = choices.findIndex((choice) => choice.value === value);
    const next = choices[(index + step + choices.length) % choices.length]!;
    onChange(next.value);
    window.requestAnimationFrame(() => groupRef.current?.querySelector<HTMLElement>(`[data-value="${next.value}"]`)?.focus());
  }
  return (
    <div ref={groupRef} role="radiogroup" aria-label={label} className="oc-choice-cards" data-size={size} onKeyDown={onKeyDown}>
      {choices.map((choice) => {
        const checked = choice.value === value;
        return (
          <button
            key={choice.value}
            type="button"
            role="radio"
            aria-checked={checked}
            tabIndex={checked ? 0 : -1}
            data-value={choice.value}
            className="oc-choice-card"
            onClick={() => onChange(choice.value)}
          >
            {render(choice)}
            <span className="oc-choice-card-label">
              <Text as="span" type={size === "sm" ? "supporting" : "label"}>{choice.label}</Text>
              {checked && <Icon icon="check" size="sm" />}
            </span>
          </button>
        );
      })}
    </div>
  );
}

export function AppearanceDialog({
  isOpen,
  onClose,
  modes,
  mode,
  onModeChange,
  accents,
  accent,
  onAccentChange,
  presets,
}: {
  isOpen: boolean;
  onClose: () => void;
  modes: readonly PickerChoice[];
  mode: string;
  onModeChange: (mode: string) => void;
  accents: readonly AccentChoice[];
  accent: string;
  onAccentChange: (accent: string) => void;
  presets: readonly ThemePreset[];
}) {
  const accentColor = accents.find((choice) => choice.value === accent)?.color;
  return (
    <InfoDialog isOpen={isOpen} onClose={onClose} title="Appearance" subtitle="Only you see this choice, on this device.">
      <PeekBlock title="Mode">
        <CardGroup
          label="Mode"
          size="md"
          choices={modes}
          value={mode}
          onChange={onModeChange}
          render={(choice) => <Thumb scheme={choice.value as "light" | "dark" | "system"} accent={accentColor} />}
        />
      </PeekBlock>
      <PeekBlock title="Accent">
        <CardGroup
          label="Accent"
          size="sm"
          choices={accents}
          value={accent}
          onChange={onAccentChange}
          render={(choice) => <Thumb scheme={mode === "dark" ? "dark" : "light"} accent={choice.color} />}
        />
      </PeekBlock>
      <PeekBlock title="Theme presets">
        <Text color="secondary">Not built yet. Each one would change the typeface and corners as well as the colour.</Text>
        <div className="oc-choice-cards" data-size="md" role="list" aria-label="Theme presets">
          {presets.map((preset) => (
            <span key={preset.id} role="listitem" className="oc-choice-card" data-static="true">
              <Thumb scheme={mode === "dark" ? "dark" : "light"} preset={preset} />
              <span className="oc-choice-card-label oc-choice-card-label-stacked">
                <Text as="span" type="label">{preset.label}</Text>
                <Text as="span" type="supporting" color="secondary">{preset.note}</Text>
              </span>
            </span>
          ))}
        </div>
      </PeekBlock>
    </InfoDialog>
  );
}
