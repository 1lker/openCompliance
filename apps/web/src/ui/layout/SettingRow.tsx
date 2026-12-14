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
};

/**
 * One setting (layouts.md §3, the Astryx settings-dialog template's row): the label with an optional one-line
 * description at the start, and the value or its control at the end of the label's line. A row with no description
 * centres its value on the label, so a button beside the value does not sit lower than the label. Below 640 px the
 * value moves under the text.
 */
export function SettingRow({ label, description, value }: SettingRowProps) {
  return (
    <li className="oc-setting-row" data-described={description ? "true" : undefined}>
      <VStack gap={0.5} className="oc-setting-row-text">
        <Text type="label">{label}</Text>
        {description && <Text type="supporting" color="secondary">{description}</Text>}
      </VStack>
      {value !== undefined && value !== null && value !== false && (
        <div className="oc-setting-row-value">{value}</div>
      )}
    </li>
  );
}

/** A list of `SettingRow`s, one hairline between each, with the list's own accessible name. */
export function SettingRows({ "aria-label": ariaLabel, children }: { "aria-label": string; children?: ReactNode }) {
  const rows = Children.toArray(children);
  if (rows.length === 0) return null;
  return (
    <ul className="oc-setting-rows" aria-label={ariaLabel}>
      {rows}
    </ul>
  );
}
