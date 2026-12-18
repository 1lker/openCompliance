import { useTranslation } from "react-i18next";
import { Icon } from "@astryxdesign/core/Icon";
import { Text } from "@astryxdesign/core/Text";
import { useRef, useSyncExternalStore, type CSSProperties, type KeyboardEvent, type ReactNode } from "react";
import { InfoDialog } from "./overlay/Dialogs";
import { PeekBlock } from "./overlay/PeekBlock";
import "./appearance-picker.css";

/**
 * The Appearance dialog: the account menu's Appearance choices drawn as cards with a small picture of the app in each
 * theme. Mode and accent apply at once, with the theme reveal.
 */

export type PickerChoice = { value: string; label: string };
export type AccentChoice = PickerChoice & { color: string };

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
function Thumb({ scheme, accent }: { scheme: "light" | "dark" | "system"; accent?: string }) {
  const vars = (accent ? { "--oc-thumb-accent": accent } : {}) as CSSProperties;
  return (
    <span className="oc-thumb" data-scheme={scheme} style={vars} aria-hidden="true">
      <span className="oc-thumb-half">
        <span className="oc-thumb-rail"><i /><i /><i /><i /></span>
        <span className="oc-thumb-page">
          <span className="oc-thumb-title" />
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
}: {
  isOpen: boolean;
  onClose: () => void;
  modes: readonly PickerChoice[];
  mode: string;
  onModeChange: (mode: string) => void;
  accents: readonly AccentChoice[];
  accent: string;
  onAccentChange: (accent: string) => void;
}) {
  const { t } = useTranslation("shell-home");
  const accentColor = accents.find((choice) => choice.value === accent)?.color;
  return (
    <InfoDialog isOpen={isOpen} onClose={onClose} title={t("shell.appearance")} subtitle={t("theme.private")}>
      <PeekBlock title={t("theme.mode")}>
        <CardGroup
          label={t("theme.mode")}
          size="md"
          choices={modes}
          value={mode}
          onChange={onModeChange}
          render={(choice) => <Thumb scheme={choice.value as "light" | "dark" | "system"} accent={accentColor} />}
        />
      </PeekBlock>
      <PeekBlock title={t("theme.accent")}>
        <CardGroup
          label={t("theme.accent")}
          size="sm"
          choices={accents}
          value={accent}
          onChange={onAccentChange}
          render={(choice) => <Thumb scheme={mode === "dark" ? "dark" : "light"} accent={choice.color} />}
        />
      </PeekBlock>
    </InfoDialog>
  );
}
