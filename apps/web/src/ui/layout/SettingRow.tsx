import { Switch } from "@astryxdesign/core/Switch";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { Children, type ReactNode } from "react";
import "./page.css";

export type SettingRowProps = {
  /** What the setting is ("Name", "Daily digest"). */
  label: ReactNode;
  /** One short line under the label: what the setting does, or its state. */
  description?: ReactNode;
  /** The setting's value as plain text, or the one control that changes it, at the row's end on the label's line. */
  value?: ReactNode;
  /** Keep a short selector intact and let it move below the label when both cannot fit. */
  keepValueWhole?: boolean;
};

/**
 * One setting (layouts.md §3, the Astryx settings-dialog template's row): the label with an optional one-line
 * description at the start, and the value or its control at the end of the label's line. A row with no description
 * centres its value on the label, so a button beside the value does not sit lower than the label. Below 640 px the
 * value moves under the text. Rows live in a `SettingRows`, which draws them as one bordered group.
 */
export function SettingRow({ label, description, value, keepValueWhole }: SettingRowProps) {
  return (
    <li
      className="oc-setting-row"
      data-described={description ? "true" : undefined}
      style={keepValueWhole ? { flexWrap: "wrap", rowGap: "var(--spacing-2)" } : undefined}
    >
      <VStack
        gap={0.5}
        className="oc-setting-row-text"
        style={keepValueWhole ? { flexBasis: "min-content", minInlineSize: "min(100%, 12rem)" } : undefined}
      >
        <Text type="label">{label}</Text>
        {description && <Text type="supporting" color="secondary" className="oc-setting-row-description">{description}</Text>}
      </VStack>
      {value !== undefined && value !== null && value !== false && (
        <div className="oc-setting-row-value">{value}</div>
      )}
    </li>
  );
}

/**
 * A list of `SettingRow`s, one hairline between each, with the list's own accessible name. `controls="paired"` is
 * for rows whose value is a `SettingControlPair`: every row's two controls then sit in the same two fixed columns.
 */
export function SettingRows({ "aria-label": ariaLabel, controls, highlighted, children }: {
  "aria-label": string;
  controls?: "paired";
  highlighted?: boolean;
  children?: ReactNode;
}) {
  const rows = Children.toArray(children);
  if (rows.length === 0) return null;
  return (
    <ul
      className="oc-setting-rows"
      style={highlighted ? { borderColor: "color-mix(in srgb, var(--color-accent) 60%, var(--color-border))" } : undefined}
      data-controls={controls}
      aria-label={ariaLabel}
    >
      {rows}
    </ul>
  );
}

/**
 * Two controls for one setting (a switch with its label, then a menu), in fixed columns so they line up from row to
 * row in a `SettingRows controls="paired"` list whatever the row's text. When the list is narrow they stack in one
 * column of the same width.
 */
export function SettingControlPair({ first, second }: { first: ReactNode; second: ReactNode }) {
  return (
    <div className="oc-setting-control-pair">
      <div className="oc-setting-control-pair-first">{first}</div>
      <div className="oc-setting-control-pair-second">{second}</div>
    </div>
  );
}

/** A single switch uses the same frame and text as the rest of workspace settings. */
export function ToggleCard({ title, description, checked, disabled, onChange }: {
  title: string;
  description: string;
  checked: boolean;
  disabled?: boolean;
  onChange: (checked: boolean) => void;
}) {
  return (
    <SettingRows aria-label={title} highlighted={checked}>
      <li className="oc-setting-row">
        <Switch
          label={title}
          description={description}
          labelPosition="start"
          labelSpacing="spread"
          width="100%"
          value={checked}
          isDisabled={disabled}
          onChange={onChange}
        />
      </li>
    </SettingRows>
  );
}
