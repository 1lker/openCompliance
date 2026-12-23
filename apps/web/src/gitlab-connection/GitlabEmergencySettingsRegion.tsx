import { connectorText } from "../connectors/connectorText";
import { useTranslation } from "react-i18next";
import type { DropdownMenuOption } from "@astryxdesign/core/DropdownMenu";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useState } from "react";
import {
  labelInPhrase,
  MAX_WHOLE_NUMBER,
  originText,
  valueText,
  type ParameterValue,
  type SettingChange,
  type SettingState,
  type TestSetting,
} from "../test-catalog/settings";
import { DateText } from "../ui/DateText";
import { Actions, InlineRow, PageFailure, Region, RegisterTable, TightStack } from "../ui/layout";
import { FormDialog } from "../ui/overlay/Dialogs";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { Person } from "../ui/Person";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { REQUIRED_APPROVALS_KEY } from "./transport";
import type { GitlabSettingEntry } from "./useGitlabConnection";
import { type MissingInput, useMissingInput } from "../ui/forms/useMissingInput";

const MAX_GITLAB_APPROVALS = 100;
const daysRuleText = () => connectorText("providers.gitlab.enterAWholeNumberOfDaysFrom0", { v0: MAX_WHOLE_NUMBER });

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
      return connectorText("providers.common.notSetYet");
    case "none":
      return connectorText("providers.common.none");
    case "operator":
    case "default":
      return valueText(state.value);
  }
}

function SettingOrigin({ setting }: { setting: TestSetting }) {
  const { t } = useTranslation("evidence-connectors");
  const { current, setBy, setAt } = setting;
  if (current.state === "unset") {
    return (
      <Text color="secondary">
        {t("providers.gitlab.noDefaultSetExplicitlyBeforeChecksCanRely")}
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
  const { t } = useTranslation("evidence-connectors");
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
  const rangeRule = t("providers.gitlab.wholeNumbersFromToWithFewestNoMore", { v0: rangeMinBound, v1: rangeMaxBound });

  let parsedValue: ParameterValue | null = null;
  let missing: MissingInput<"label" | "days" | "min" | "max"> | null = null;

  if (setting.kind === "label") {
    const trimmed = labelText.trim();
    if (trimmed.length === 0) missing = ["label", t("providers.gitlab.enterALabel")];
    else parsedValue = { kind: "label", label: trimmed };
  } else if (setting.kind === "days") {
    const days = parseWhole(daysText, 0, MAX_WHOLE_NUMBER);
    if (days === null) missing = ["days", daysRuleText()];
    else parsedValue = { kind: "days", days };
  } else if (setting.kind === "range") {
    const min = parseWhole(minText, rangeMinBound, rangeMaxBound);
    const max = parseWhole(maxText, rangeMinBound, rangeMaxBound);
    if (min === null || max === null || min > max) missing = [min === null ? "min" : "max", rangeRule];
    else parsedValue = { kind: "range", min, max };
  }

  function submit() {
    if (!parsedValue || busy) return;
    onSave(entry.ruleId, setting.key, { state: "operator", value: parsedValue }, setting.label);
  }

  const { showMissing, missingStatus } = useMissingInput(missing);
  return (
    <FormDialog
      isOpen
      onClose={onClose}
      title={t("providers.common.change", { v0: labelInPhrase(setting.label) })}
      subtitle={setting.description}
      onSubmit={submit}
      submitLabel={t("providers.common.saveSetting")}
      isSubmitting={busy}
      onMissing={showMissing}
      error={error || undefined}
    >
      {setting.kind === "label" && (
        <TextInput
          label={t("providers.common.label")} status={missingStatus("label")}
          type="text"
          labelTooltip={t("providers.gitlab.exactGitLabMergeRequestLabelNameMatchedCase")}
          value={labelText}
          onChange={setLabelText}
          isDisabled={busy}
        />
      )}
      {setting.kind === "days" && (
        <TextInput
          label={t("providers.common.days")} status={missingStatus("days")}
          type="text"
          inputMode="numeric"
          labelTooltip={daysRuleText()}
          value={daysText}
          onChange={setDaysText}
          isDisabled={busy}
        />
      )}
      {setting.kind === "range" && (
        <>
          <TextInput
            label={t("providers.gitlab.fewest")} status={missingStatus("min")}
            type="text"
            inputMode="numeric"
            value={minText}
            onChange={setMinText}
            isDisabled={busy}
          />
          <TextInput
            label={t("providers.gitlab.most")} status={missingStatus("max")}
            type="text"
            inputMode="numeric"
            labelTooltip={rangeRule}
            value={maxText}
            onChange={setMaxText}
            isDisabled={busy}
          />
        </>
      )}
      <Text color="secondary">
        {t("providers.gitlab.theNextCollectionRunEvaluatesWithTheNew")}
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
  const { t } = useTranslation("evidence-connectors");
  const rows: SettingRow[] = entries.map((entry) => ({
    ...entry,
    rowId: `${entry.ruleId}:${entry.setting.key}`,
  }));

  function menuItems(row: SettingRow): DropdownMenuOption[] {
    const options: DropdownMenuOption[] = [{
      label: t("providers.common.change", { v0: labelInPhrase(row.setting.label) }),
      isDisabled: busy,
      onClick: () => onEdit(row),
    }];
    if (row.setting.current.state === "operator" || row.setting.current.state === "none") {
      options.push({
        label: t("providers.common.clearSetting"),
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
      label={t("providers.common.actionsFor", { v0: labelInPhrase(row.setting.label) })}
      alignment="end"
      items={menuItems(row)}
    />
  );

  const actionsColumn: TableColumn<SettingRow> = {
    key: "actions",
    header: t("providers.common.actions"),
    width: pixel(96),
    align: "end",
    renderCell: (row) => <Actions align="end">{menuCell(row)}</Actions>,
  };

  const narrowColumns: TableColumn<SettingRow>[] = [
    {
      key: "setting",
      header: t("providers.common.setting"),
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
    { key: "setting", header: t("providers.common.setting"), width: proportional(1.6, { minWidth: 0 }), renderCell: aboutCell },
    { key: "value", header: t("providers.common.value"), width: proportional(1.4, { minWidth: 0 }), renderCell: valueCell },
    ...(canChangeSettings ? [actionsColumn] : []),
  ];

  return (
    <Region
      isDescriptionShown
      title={t("providers.common.emergencyChangeSettings2")}
      description={canChangeSettings
        ? t("providers.gitlab.emergencyMergeRequestAndProductionBranchApprovalParameters")
        : t("providers.gitlab.emergencyMergeRequestAndProductionBranchApprovalParameters2")}
    >
      {!canReadTests ? (
        <Text color="secondary">
          {t("providers.gitlab.testSettingsAreAvailableToMembersWithTest")}
        </Text>
      ) : loading && rows.length === 0 ? (
        <RegionSkeleton label={t("providers.common.loadingEmergencyChangeSettings")} rows={3} />
      ) : error && rows.length === 0 ? (
        <PageFailure
          kind="load"
          title={t("providers.common.emergencyChangeSettingsCouldNotBeLoaded")}
          description={t("providers.gitlab.tryAgainOrReviewEachSettingOnIts")}
          onRetry={onRetry}
        />
      ) : (
        <RegisterTable
          kind="records"
          aria-label={t("providers.common.emergencyChangeSettings2")}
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
