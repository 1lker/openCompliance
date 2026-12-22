import { useTranslation } from "react-i18next";
import { useSyncExternalStore, type CSSProperties } from "react";
import { ChoiceCards } from "./forms/ChoiceCards";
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
        <ChoiceCards
          label={t("theme.mode")}
          size="md"
          choices={modes}
          value={mode}
          onChange={onModeChange}
          render={(choice) => <Thumb scheme={choice.value as "light" | "dark" | "system"} accent={accentColor} />}
        />
      </PeekBlock>
      <PeekBlock title={t("theme.accent")}>
        <ChoiceCards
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
