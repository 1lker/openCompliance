import { Collapsible } from "@astryxdesign/core/Collapsible";
import { HStack } from "@astryxdesign/core/HStack";
import { Switch } from "@astryxdesign/core/Switch";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { Children, type ReactNode } from "react";
import { DescriptionTip } from "../DescriptionTip";
import { formatCount } from "../format";
import "./page.css";

export type SettingRowProps = {
  /** What the setting is ("Name", "Daily digest"). */
  label: ReactNode;
  /** One short line under the label with the setting's state (who changed it, when, what failed). */
  description?: ReactNode;
  /** What the setting does, behind an (i) after the label: help never sits under the label (DESIGN.md). */
  labelTooltip?: string;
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
export function SettingRow({ label, description, labelTooltip, value, keepValueWhole }: SettingRowProps) {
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
        {labelTooltip && typeof label === "string"
          ? (
            <span className="oc-setting-row-title">
              <Text type="label">{label}</Text>
              <DescriptionTip title={label} description={labelTooltip} />
            </span>
          )
          : <Text type="label">{label}</Text>}
        {labelTooltip && typeof label !== "string" && (
          <Text type="supporting" color="secondary" className="oc-setting-row-description">{labelTooltip}</Text>
        )}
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
export function SettingRows({ "aria-label": ariaLabel, controls, children }: {
  "aria-label": string;
  controls?: "paired";
  children?: ReactNode;
}) {
  const rows = Children.toArray(children);
  if (rows.length === 0) return null;
  return (
    <ul
      className="oc-setting-rows"
      data-controls={controls}
      aria-label={ariaLabel}
    >
      {rows}
    </ul>
  );
}

/**
 * The settings of a `SettingRows` list that all say the same, folded behind one row at its end: what they say and how
 * many they are. A setting that differs never goes in.
 */
export function SettingFold({ label, count, isOpen, onOpenChange, children }: {
  label: string;
  count: number;
  isOpen: boolean;
  onOpenChange: (isOpen: boolean) => void;
  children?: ReactNode;
}) {
  return (
    <li className="oc-setting-fold">
      <Collapsible isOpen={isOpen} onOpenChange={onOpenChange} trigger={(
        <HStack as="span" gap={2} vAlign="center">
          <Text type="label">{label}</Text>
          <Text type="supporting" color="secondary" hasTabularNumbers>{formatCount(count)}</Text>
        </HStack>
      )}>
        <ul className="oc-setting-fold-rows" aria-label={label}>{children}</ul>
      </Collapsible>
    </li>
  );
}

/**
 * Two controls for one setting (a switch with its label, then a menu), in fixed columns so they line up from row to
 * row in a `SettingRows controls="paired"` list whatever the row's text. When the list is narrow they stack in one
 * column of the same width. A `middle` control (a second switch) gets a column of its own and shares the first one's
 * line when they stack.
 */
export function SettingControlPair({ first, middle, second }: { first: ReactNode; middle?: ReactNode; second: ReactNode }) {
  return (
    <div className="oc-setting-control-pair" data-controls={middle ? 3 : undefined}>
      <div className="oc-setting-control-pair-first">{first}</div>
      {middle && <div className="oc-setting-control-pair-middle">{middle}</div>}
      <div className="oc-setting-control-pair-second">{second}</div>
    </div>
  );
}

type ToggleProps = {
  title: string;
  description?: string;
  /** The description is a state or a caution (why the switch is off or locked): it stays under the title. */
  isDescriptionShown?: boolean;
  /** The setting's state in a few words, under the title; the description stays behind its (i). */
  note?: string;
  checked: boolean;
  disabled?: boolean;
  onChange: (checked: boolean) => void;
};

/**
 * One switch as a row of a `ToggleRows` list: its name and one supporting sentence at the start, the switch at the
 * end. The switch itself shows the state, so the row never changes its frame or fill with it.
 */
export function ToggleRow({ title, description, isDescriptionShown, note, checked, disabled, onChange }: ToggleProps) {
  return (
    <li className="oc-setting-row">
      <Switch
        label={title}
        {...isDescriptionShown ? { description } : { labelTooltip: description, description: note }}
        labelPosition="start"
        labelSpacing="spread"
        width="100%"
        value={checked}
        isDisabled={disabled}
        onChange={onChange}
      />
    </li>
  );
}

/**
 * Several switches of one subject (a page's visibility settings) as one framed list with a hairline between them,
 * the way workspace settings groups its rows: never one framed box per switch.
 */
export function ToggleRows({ "aria-label": ariaLabel, children }: { "aria-label": string; children?: ReactNode }) {
  return <SettingRows aria-label={ariaLabel}>{children}</SettingRows>;
}

/** A switch that stands alone, in the same frame and text as the rest of workspace settings. */
export function ToggleCard(props: ToggleProps) {
  return (
    <ToggleRows aria-label={props.title}>
      <ToggleRow {...props} />
    </ToggleRows>
  );
}
