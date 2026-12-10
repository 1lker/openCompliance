import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import type { DropdownMenuOption } from "@astryxdesign/core/DropdownMenu";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useState } from "react";
import {
  MAX_WHOLE_NUMBER,
  originText,
  valueText,
  type ParameterValue,
  type SettingChange,
  type SettingState,
  type TestSetting,
} from "../test-catalog/settings";
import { DateText } from "../ui/DateText";
import { Actions, InlineRow, Region, RegisterTable, TightStack } from "../ui/layout";
import { FormDialog } from "../ui/overlay/Dialogs";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { Person } from "../ui/Person";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { REQUIRED_APPROVALS_KEY } from "./transport";
import type { GitlabSettingEntry } from "./useGitlabConnection";

const MAX_GITLAB_APPROVALS = 100;
const DAYS_RULE = `Enter a whole number of days from 0 to ${MAX_WHOLE_NUMBER}.`;

function parseWhole(text: string, min: number, max: number): number | null {
  const trimmed = text.trim();
  if (!/^[0-9]+$/.test(trimmed)) return null;
  const value = Number(trimmed);
  return value >= min && value <= max ? value : null;
}

/** Shows `"Not set yet"` whenever an emergency-change or approval setting has no operator value (never a default). */
export function settingDisplayValue(state: SettingState): string {
  switch (state.state) {
    case "unset":
      return "Not set yet";
    case "none":
      return "None";
    case "operator":
    case "default":
      return valueText(state.value);
  }
}

function SettingOrigin({ setting }: { setting: TestSetting }) {
  const { current, setBy, setAt } = setting;
  if (current.state === "unset") {
    return (
      <Text color="secondary">
        No default: set explicitly before checks can rely on this value.
      </Text>
    );
  }
  const origin = originText(current);
  if ((current.state !== "operator" && current.state !== "none") || !setBy) {
    return <Text type="supporting" color="secondary">{origin}</Text>;
  }
  return (
    <InlineRow>
      <Text type="supporting" color="secondary">{origin} ·</Text>
      <Person person={setBy} inline secondary={setAt ? <DateText value={setAt} /> : undefined} />
    </InlineRow>
  );
}

function GitlabSettingDialogInner({
  entry,
  busy,
  error,
  onSave,
  onClose,
}: {
  entry: GitlabSettingEntry;
  busy: boolean;
  error: string;
  onSave: (ruleId: string, key: string, change: SettingChange, label: string) => void;
  onClose: () => void;
}) {
  const { setting } = entry;
  const currentValue = setting.current.state === "operator" || setting.current.state === "default"
    ? setting.current.value
    : null;

  const [labelText, setLabelText] = useState(currentValue?.kind === "label" ? currentValue.label : "");
  const [daysText, setDaysText] = useState(currentValue?.kind === "days" ? String(currentValue.days) : "");
  const [minText, setMinText] = useState(currentValue?.kind === "range" ? String(currentValue.min) : "");
  const [maxText, setMaxText] = useState(currentValue?.kind === "range" ? String(currentValue.max) : "");

  const isRequiredApprovals = setting.key === REQUIRED_APPROVALS_KEY;
  const rangeMinBound = isRequiredApprovals ? 1 : 0;
  const rangeMaxBound = isRequiredApprovals ? MAX_GITLAB_APPROVALS : MAX_WHOLE_NUMBER;
  const rangeRule = `Whole numbers from ${rangeMinBound} to ${rangeMaxBound}, with fewest no more than most.`;

  let parsedValue: ParameterValue | null = null;
  let disabledReason: string | undefined;

  if (setting.kind === "label") {
    const trimmed = labelText.trim();
    if (trimmed.length === 0) disabledReason = "Enter a label.";
    else parsedValue = { kind: "label", label: trimmed };
  } else if (setting.kind === "days") {
    const days = parseWhole(daysText, 0, MAX_WHOLE_NUMBER);
    if (days === null) disabledReason = DAYS_RULE;
    else parsedValue = { kind: "days", days };
  } else if (setting.kind === "range") {
    const min = parseWhole(minText, rangeMinBound, rangeMaxBound);
    const max = parseWhole(maxText, rangeMinBound, rangeMaxBound);
    if (min === null || max === null || min > max) disabledReason = rangeRule;
    else parsedValue = { kind: "range", min, max };
  }

  function submit() {
    if (!parsedValue || busy) return;
    onSave(entry.ruleId, setting.key, { state: "operator", value: parsedValue }, setting.label);
  }

  return (
    <FormDialog
      isOpen
      onClose={onClose}
      title={`Change ${setting.label.toLowerCase()}`}
      subtitle={setting.description}
      onSubmit={submit}
      submitLabel="Save setting"
      isSubmitting={busy}
      isSubmitDisabled={parsedValue === null}
      disabledReason={disabledReason}
      error={error || undefined}
    >
      {setting.kind === "label" && (
        <TextInput
          label="Label"
          type="text"
          description="Exact GitLab merge request label name (matched case-insensitively during evaluation)."
          value={labelText}
          onChange={setLabelText}
          isDisabled={busy}
        />
      )}
      {setting.kind === "days" && (
        <TextInput
          label="Days"
          type="text"
          inputMode="numeric"
          description={DAYS_RULE}
          value={daysText}
          onChange={setDaysText}
          isDisabled={busy}
        />
      )}
      {setting.kind === "range" && (
        <>
          <TextInput
            label="Fewest"
            type="text"
            inputMode="numeric"
            value={minText}
            onChange={setMinText}
            isDisabled={busy}
          />
          <TextInput
            label="Most"
            type="text"
            inputMode="numeric"
            description={rangeRule}
            value={maxText}
            onChange={setMaxText}
            isDisabled={busy}
          />
        </>
      )}
      <Text color="secondary">
        The next collection run evaluates with the new value; earlier check records keep theirs.
      </Text>
    </FormDialog>
  );
}

/** Single-fact dialog to set or update one GitLab test setting (DESIGN-GATE check 3). */
export function GitlabSettingDialog({
  entry,
  busy,
  error,
  onSave,
  onClose,
}: {
  entry: GitlabSettingEntry | null;
  busy: boolean;
  error: string;
  onSave: (ruleId: string, key: string, change: SettingChange, label: string) => void;
  onClose: () => void;
}) {
  return (
    <OverlayPresence value={entry}>
      {(activeEntry) => (
        <GitlabSettingDialogInner
          key={`${activeEntry.ruleId}:${activeEntry.setting.key}`}
          entry={activeEntry}
          busy={busy}
          error={error}
          onSave={onSave}
          onClose={onClose}
        />
      )}
    </OverlayPresence>
  );
}

type SettingRow = GitlabSettingEntry & { rowId: string };

export function GitlabEmergencySettingsRegion({
  canReadTests,
  canChangeSettings,
  loading,
  error,
  entries,
  busy,
  onEdit,
  onClear,
  onRetry,
}: {
  canReadTests: boolean;
  canChangeSettings: boolean;
  loading: boolean;
  error: boolean;
  entries: readonly GitlabSettingEntry[];
  busy: boolean;
  onEdit: (entry: GitlabSettingEntry) => void;
  onClear: (entry: GitlabSettingEntry) => void;
  onRetry: () => void;
}) {
  const rows: SettingRow[] = entries.map((entry) => ({
    ...entry,
    rowId: `${entry.ruleId}:${entry.setting.key}`,
  }));

  function menuItems(row: SettingRow): DropdownMenuOption[] {
    const options: DropdownMenuOption[] = [{
      label: `Change ${row.setting.label.toLowerCase()}`,
      isDisabled: busy,
      onClick: () => onEdit(row),
    }];
    if (row.setting.current.state === "operator" || row.setting.current.state === "none") {
      options.push({
        label: "Clear setting",
        isDisabled: busy,
        onClick: () => onClear(row),
      });
    }
    return options;
  }

  const aboutCell = (row: SettingRow) => (
    <TightStack>
      <Text weight="semibold">{row.setting.label}</Text>
      <Text color="secondary">{row.setting.description}</Text>
    </TightStack>
  );

  const valueCell = (row: SettingRow) => (
    <TightStack>
      <Text>{settingDisplayValue(row.setting.current)}</Text>
      <SettingOrigin setting={row.setting} />
    </TightStack>
  );

  const menuCell = (row: SettingRow) => (
    <MoreMenu
      label={`Actions for ${row.setting.label.toLowerCase()}`}
      alignment="end"
      items={menuItems(row)}
    />
  );

  const actionsColumn: TableColumn<SettingRow> = {
    key: "actions",
    header: "Actions",
    width: pixel(96),
    align: "end",
    renderCell: (row) => <Actions align="end">{menuCell(row)}</Actions>,
  };

  const narrowColumns: TableColumn<SettingRow>[] = [
    {
      key: "setting",
      header: "Setting",
      width: proportional(1, { minWidth: 0 }),
      renderCell: (row) => (
        <TightStack>
          {aboutCell(row)}
          {valueCell(row)}
        </TightStack>
      ),
    },
    ...(canChangeSettings ? [actionsColumn] : []),
  ];

  const columns: TableColumn<SettingRow>[] = [
    { key: "setting", header: "Setting", width: proportional(1.6, { minWidth: 0 }), renderCell: aboutCell },
    { key: "value", header: "Value", width: proportional(1.4, { minWidth: 0 }), renderCell: valueCell },
    ...(canChangeSettings ? [actionsColumn] : []),
  ];

  return (
    <Region
      title="Emergency-change settings"
      description={canChangeSettings
        ? "Emergency merge request and production-branch approval parameters. Unset parameters stay not set yet and never use a default."
        : "Emergency merge request and production-branch approval parameters. Only a member with test-settings permission can change them."}
    >
      {!canReadTests ? (
        <Text color="secondary">
          Test settings are available to members with test-catalog access.
        </Text>
      ) : loading && rows.length === 0 ? (
        <RegionSkeleton label="Loading emergency-change settings" rows={3} />
      ) : error && rows.length === 0 ? (
        <Banner
          status="error"
          role="alert"
          title="Emergency-change settings could not be loaded"
          description="Try again, or review each setting on its test page."
          endContent={<Button label="Retry" onClick={onRetry} />}
        />
      ) : (
        <RegisterTable
          kind="records"
          aria-label="Emergency-change settings"
          data={rows}
          idKey="rowId"
          verticalAlign="top"
          columns={columns}
          narrowColumns={narrowColumns}
        />
      )}
    </Region>
  );
}
