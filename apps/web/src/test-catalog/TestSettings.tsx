import { formatInlineCount, translate } from "../i18n/securityOperations";
import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { CheckboxList, CheckboxListItem } from "@astryxdesign/core/CheckboxList";
import type { DropdownMenuOption } from "@astryxdesign/core/DropdownMenu";
import { FieldStatus } from "@astryxdesign/core/FieldStatus";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Selector } from "@astryxdesign/core/Selector";
import { pixel, proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../shared/access";
import { ApiError, isAuthError, isNotFoundError } from "../shared/apiError";
import { RecordChangedError } from "../shared/savedChanges";
import { withRequestTimeout } from "../shared/timeouts";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import {
  ContentStack, InlineFact, InlineFacts, InlineRow, MachineText, Region, RegisterTable, RowHoverActions, TableRowButton, TightStack,
} from "../ui/layout";
import { FormDialog } from "../ui/overlay/Dialogs";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { Person } from "../ui/Person";
import { meets, sectionRequirements } from "../workspace-session/capabilities";
import CountSettingField, { parseCountValue } from "./CountSettingField";
import {
  invalidSettingError, MAX_HOURS, MAX_WHOLE_NUMBER, originText, parseSupportDateOverride, settingErrorText, stateValueText,
  type ParameterBounds, type ParameterValue, type SettingChange, type TestSetting,
} from "./settings";
import { saveSetting, settingOnceTold } from "./saveSetting";
import {
  initialOverrideRows, SupportDateOverridesEditor, validateOverrideRows,
  type SupportDateOverrideRow,
} from "./SupportDateOverridesEditor";
import { useMissingInput } from "../ui/forms/useMissingInput";
import { stopUnlessDeferred } from "../ui/overlay/formAuthGuard";

/** The id of a setting's description, which its Change button names with `aria-describedby`. */
function settingDescriptionId(setting: TestSetting): string {
  return `test-setting-${setting.key.replace(/[^A-Za-z0-9_-]/g, "-")}-description`;
}

/** Whether the member may change a test's settings. Reviewers and other members read them only. */
export function changesSettings(access: WorkspaceAccess): boolean {
  return meets(access, sectionRequirements.changeTestSettings.requires);
}

/**
 * Adapts a sentence-cased setting label for mid-sentence use ("Change …"), lowercasing a plain
 * capitalized first word while preserving acronyms (`OS`, `SSM`, `S3`, `KMS`) and product names.
 */
function labelInPhrase(label: string): string {
  return label.replace(/^([A-Z])([a-z-]+(?:\s|$))/, (_, first: string, rest: string) => `${first.toLowerCase()}${rest}`);
}

function daysBounds(bounds?: ParameterBounds | null): { min: number; max: number } {
  const min = bounds?.min ?? 0;
  const max = bounds?.max != null ? Math.min(bounds.max, MAX_WHOLE_NUMBER) : MAX_WHOLE_NUMBER;
  return { min, max };
}

function daysRule(bounds?: ParameterBounds | null): string {
  const { min, max } = daysBounds(bounds);
  return translate("tests.daysRule", { min: formatInlineCount(min), max: formatInlineCount(max) });
}

function hoursBounds(bounds?: ParameterBounds | null): { min: number; max?: number } {
  return {
    min: bounds?.min ?? 1,
    ...(bounds?.max != null ? { max: bounds.max } : {}),
  };
}

function hoursRule(bounds?: ParameterBounds | null): string {
  const { min, max } = hoursBounds(bounds);
  if (max !== undefined) {
    return translate("tests.hoursRule", { min: formatInlineCount(min), max: formatInlineCount(max) });
  }
  return translate("tests.minimumHours", { min: formatInlineCount(min) });
}

function rangeRule(bounds?: ParameterBounds | null): string {
  const { min, max } = daysBounds(bounds);
  return translate("tests.rangeRule", { min: formatInlineCount(min), max: formatInlineCount(max) });
}

function parseWhole(text: string, min: number, max?: number): number | null {
  const trimmed = text.trim();
  if (!/^[0-9]+$/.test(trimmed)) return null;
  const value = Number(trimmed);
  if (!Number.isSafeInteger(value) || value < min) return null;
  if (max !== undefined && value > max) return null;
  return value;
}

/** How a list's field asks for its names: one per line, and what one name is when the setting says. */
function namesRule(setting: TestSetting): string {
  const hint = setting.nameHint.trim();
  return hint ? translate("tests.onePerLineHint", { hint }) : translate("tests.onePerLine");
}

type SettingForm = {
  days: string;
  count: string;
  hours: string;
  booleanValue: string;
  choice: string;
  multiChoice: string[];
  overrides: SupportDateOverrideRow[];
  names: string;
  min: string;
  max: string;
  label: string;
};

type TextField = "days" | "count" | "hours" | "booleanValue" | "choice" | "names" | "min" | "max" | "label";

/** The form's initial state for a setting, starting from what is set now (empty/unselected when unset). */
function initial(setting: TestSetting): SettingForm {
  const value = setting.current.state === "operator" || setting.current.state === "default" ? setting.current.value : null;
  const rawBool = setting.control === "boolean" && value?.kind === "label" ? value.label.trim().toLowerCase() : "";
  const booleanValue = rawBool === "true" || rawBool === "false" ? rawBool : "";
  const rawChoice = setting.control === "choice" && value?.kind === "label" ? value.label.trim() : "";
  const choice = rawChoice && setting.options
    ? setting.options.find((option) => option.toLowerCase() === rawChoice.toLowerCase()) ?? ""
    : "";
  const multiChoice = setting.control === "multi_choice" && value?.kind === "names" && setting.options
    ? setting.options.filter((option) =>
      value.names.some((name) => name.trim().toLowerCase() === option.toLowerCase()))
    : [];
  return {
    days: value?.kind === "days" ? String(value.days) : "",
    count: value?.kind === "count" ? String(value.count) : "",
    hours: setting.control === "hours" && value?.kind === "label" ? value.label.trim() : "",
    booleanValue,
    choice,
    multiChoice,
    overrides: setting.control === "support_date_overrides" ? initialOverrideRows(setting) : [],
    names: value?.kind === "names" ? value.names.join("\n") : "",
    min: value?.kind === "range" ? String(value.min) : "",
    max: value?.kind === "range" ? String(value.max) : "",
    label: value?.kind === "label" ? value.label : "",
  };
}

/**
 * The value the form holds; otherwise the reason it cannot be saved, or null where the field itself shows that
 * reason or nothing is chosen yet.
 */
function formValue(setting: TestSetting, form: SettingForm): ParameterValue | string | null {
  switch (setting.control) {
    case "days": {
      const { min, max } = daysBounds(setting.bounds);
      const days = parseWhole(form.days, min, max);
      return days === null ? daysRule(setting.bounds) : { kind: "days", days };
    }
    case "count": {
      const count = parseCountValue(form.count);
      return count === null ? null : { kind: "count", count };
    }
    case "hours": {
      const { min, max } = hoursBounds(setting.bounds);
      const hours = parseWhole(form.hours, min, max ?? MAX_HOURS);
      return hours === null ? hoursRule(setting.bounds) : { kind: "label", label: String(hours) };
    }
    case "boolean": {
      if (form.booleanValue !== "true" && form.booleanValue !== "false") {
        return translate("tests.chooseBoolean");
      }
      return { kind: "label", label: form.booleanValue };
    }
    case "choice": {
      const options = setting.options ?? [];
      if (!form.choice || !options.includes(form.choice)) {
        return translate("tests.requireChoice");
      }
      return { kind: "label", label: form.choice };
    }
    case "multi_choice": {
      const options = setting.options ?? [];
      const names = form.multiChoice.filter((name) => options.includes(name));
      return names.length === 0
        ? translate("tests.requireSelections")
        : { kind: "names", names };
    }
    case "support_date_overrides":
      return validateOverrideRows(form.overrides);
    case "names": {
      const names = form.names.split(/[\n,]/).map((name) => name.trim()).filter((name) => name.length > 0);
      return names.length === 0 ? translate("tests.requireNames") : { kind: "names", names };
    }
    case "range": {
      const { min: minBound, max: maxBound } = daysBounds(setting.bounds);
      const min = parseWhole(form.min, minBound, maxBound);
      const max = parseWhole(form.max, minBound, maxBound);
      return min === null || max === null || min > max ? rangeRule(setting.bounds) : { kind: "range", min, max };
    }
    case "label": {
      const label = form.label.trim();
      return label.length === 0 ? translate("tests.enterSetting", { label: labelInPhrase(setting.label) }) : { kind: "label", label };
    }
  }
}

/** The one fact of a setting, changed in a dialog (DESIGN.md 1.6, single facts). */
function SettingDialog({ setting, busy, error, fieldError, onClearFieldError, onSave, onConfirmNone, onClose }: {
  setting: TestSetting;
  busy: boolean;
  error: string;
  fieldError: string;
  onClearFieldError: () => void;
  onSave: (value: ParameterValue) => void;
  /** Records that a list has no names; absent for a setting that is no list, or that already says so. */
  onConfirmNone?: () => void;
  onClose: () => void;
}) {
  const { t } = useTranslation("security-operations");
  const [form, setForm] = useState<SettingForm>(() => initial(setting));
  const value = formValue(setting, form);
  const close = () => { if (!busy) onClose(); };
  const editText = (field: TextField) => (text: string) => {
    onClearFieldError();
    setForm((previous) => ({ ...previous, [field]: text }));
  };

  function submit() {
    if (value !== null && typeof value !== "string" && !busy) onSave(value);
  }

  const { showMissing, missingStatus } = useMissingInput(typeof value === "string" ? ["value", value]
    : value === null ? ["value", t("tests.invalidCount")] : null);
  const fieldStatus = fieldError ? { type: "error" as const, message: fieldError } : missingStatus("value");
  return (
    <FormDialog
      isOpen
      onClose={close}
      title={t("tests.changeSetting", { label: labelInPhrase(setting.label) })}
      subtitle={setting.description}
      onSubmit={submit}
      submitLabel={t("tests.saveSetting")}
      isSubmitting={busy}
      secondaryActions={onConfirmNone && (
        <Button label={t("tests.confirmNone")} variant="secondary" isDisabled={busy} onClick={onConfirmNone} />
      )}
      onMissing={showMissing}
      error={error || undefined}
    >
      {setting.control === "days" && (
        <TextInput
          label={t("tests.days")}
          type="text"
          inputMode="numeric"
          labelTooltip={daysRule(setting.bounds)}
          value={form.days}
          onChange={editText("days")}
          isDisabled={busy}
          status={fieldStatus}
        />
      )}
      {setting.control === "count" && (
        <CountSettingField value={form.count} onChange={editText("count")} status={fieldStatus} isDisabled={busy} />
      )}
      {setting.control === "hours" && (
        <TextInput
          label={t("tests.hours")}
          type="text"
          inputMode="numeric"
          labelTooltip={hoursRule(setting.bounds)}
          value={form.hours}
          onChange={editText("hours")}
          isDisabled={busy}
          status={fieldStatus}
        />
      )}
      {setting.control === "boolean" && (
        <RadioList
          label={setting.label}
          value={form.booleanValue}
          onChange={editText("booleanValue")}
          isDisabled={busy}
          status={fieldStatus}
        >
          <RadioListItem value="true" label={t("tests.trueValue")} />
          <RadioListItem value="false" label={t("tests.falseValue")} />
        </RadioList>
      )}
      {setting.control === "choice" && (
        <Selector
          label={setting.label}
          placeholder={t("tests.chooseOption")}
          options={(setting.options ?? []).map((option) => ({ value: option, label: option }))}
          value={form.choice || undefined}
          onChange={editText("choice")}
          isDisabled={busy}
          status={fieldStatus}
        />
      )}
      {setting.control === "multi_choice" && (
        <CheckboxList
          label={setting.label}
          description={t("tests.selectOptions")}
          value={form.multiChoice}
          onChange={(multiChoice) => {
            onClearFieldError();
            setForm((previous) => ({ ...previous, multiChoice }));
          }}
          isDisabled={busy}
          status={fieldStatus}
        >
          {(setting.options ?? []).map((option) => (
            <CheckboxListItem key={option} value={option} label={option} />
          ))}
        </CheckboxList>
      )}
      {setting.control === "support_date_overrides" && (
        <SupportDateOverridesEditor
          rows={form.overrides}
          nameHint={setting.nameHint}
          busy={busy}
          fieldError={fieldStatus?.message}
          onChange={(updater) => {
            onClearFieldError();
            setForm((previous) => ({ ...previous, overrides: updater(previous.overrides) }));
          }}
        />
      )}
      {setting.control === "names" && (
        <TextArea
          label={setting.label}
          labelTooltip={namesRule(setting)}
          value={form.names}
          onChange={editText("names")}
          isDisabled={busy}
          status={fieldStatus}
        />
      )}
      {setting.control === "range" && (
        <>
          <TextInput
            label={t("tests.minimum")}
            type="text"
            inputMode="numeric"
            value={form.min}
            onChange={editText("min")}
            isDisabled={busy}
            status={fieldStatus ? { type: "error" } : undefined}
          />
          <TextInput
            label={t("tests.maximum")}
            type="text"
            inputMode="numeric"
            labelTooltip={rangeRule(setting.bounds)}
            value={form.max}
            onChange={editText("max")}
            isDisabled={busy}
            status={fieldStatus}
          />
        </>
      )}
      {setting.control === "label" && (
        <TextInput
          label={setting.label}
          type="text"
          labelTooltip={setting.nameHint.trim() || undefined}
          value={form.label}
          onChange={editText("label")}
          isDisabled={busy}
          status={fieldStatus}
        />
      )}
      <Text color="secondary">{t("tests.nextRun")}</Text>
    </FormDialog>
  );
}

/** Support-date overrides formatted with monospace identifiers and product-formatted dates (never raw ISO strings). */
function SupportDateOverridesValue({ names }: { names: readonly string[] }) {
  const { t } = useTranslation("security-operations");
  if (names.length === 0) return <Text>{t("tests.none")}</Text>;
  return (
    <TightStack>
      {names.map((entry, index) => {
        const parsed = parseSupportDateOverride(entry);
        if (!parsed) return <MachineText key={`${entry}-${index}`}>{entry}</MachineText>;
        return (
          <InlineFacts key={`${parsed.identifier}-${parsed.date}-${index}`} tone="body">
            <InlineFact><MachineText as="span">{parsed.identifier}</MachineText></InlineFact>
            <InlineFact><DateText value={parsed.date} /></InlineFact>
          </InlineFacts>
        );
      })}
    </TightStack>
  );
}

/** What a section says once when any of its settings is unset. */
/** Where the value comes from, on one supporting line: for an operator's value, who set it and when. An unset value says nothing here; the section explains it once. */
function Origin({ setting }: { setting: TestSetting }) {
  const { current, setBy, setAt } = setting;
  if (current.state === "unset") return null;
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

/**
 * The Settings section of a test's page: each parameter the test judges with, its value and where
 * the value comes from. A member holding `test_settings` changes one by opening its row, and returns it
 * to the default or clears it from the row's menu; every other member reads them.
 */
export function TestSettingsSection({ access, ruleId, settings, onChanged, onAccessChange }: {
  access: WorkspaceAccess;
  ruleId: string;
  settings: TestSetting[];
  onChanged: (settings: TestSetting[]) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("security-operations");
  const toast = useActionToast();
  const changes = changesSettings(access);
  const [editing, setEditing] = useState<TestSetting | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | { detail: string }>("");
  const [fieldError, setFieldError] = useState("");
  const [parameterErrors, setParameterErrors] = useState<Record<string, string>>({});
  /** The one change in flight. Leaving the section, or another test or session, cancels it. */
  const writing = useRef<AbortController | null>(null);
  const clearFailuresRef = useRef(toast.clearFailures);
  clearFailuresRef.current = toast.clearFailures;
  const scope = sessionScopeKey(access).join("\n");

  useEffect(() => {
    clearFailuresRef.current();
    setEditing(null);
    setError("");
    setFieldError("");
    setParameterErrors((previous) => (Object.keys(previous).length === 0 ? previous : {}));
    return () => {
      writing.current?.abort();
      writing.current = null;
      setBusy(false);
    };
  }, [ruleId, scope]);

  function clearParameterError(key: string) {
    setParameterErrors((previous) => {
      if (!(key in previous)) return previous;
      const next = { ...previous };
      delete next[key];
      return next;
    });
  }

  async function apply(setting: TestSetting, change: SettingChange, done: string) {
    if (writing.current) return;
    const request = new AbortController();
    writing.current = request;
    setBusy(true);
    setError("");
    setFieldError("");
    clearParameterError(setting.key);
    try {
      const next = await saveSetting(access, ruleId, setting, change, withRequestTimeout(request.signal));
      if (request.signal.aborted) return;
      onChanged(next);
      setEditing(null);
      setError("");
      setFieldError("");
      clearParameterError(setting.key);
      toast.done(done);
    } catch (failure) {
      if (request.signal.aborted) return;
      if (isAuthError(failure)) {
        onAccessChange(failure);
        stopUnlessDeferred(() => {
          setEditing(null);
          setError("");
          setFieldError("");
        });
        return;
      }
      const invalid = invalidSettingError(failure);
      if (invalid) {
        if (editing && invalid.parameter === editing.key) {
          setFieldError(invalid.detail);
        } else if (settings.some((item) => item.key === invalid.parameter)) {
          if (editing) {
            setEditing(null);
            setError("");
            setFieldError("");
          }
          setParameterErrors((previous) => ({ ...previous, [invalid.parameter]: invalid.detail }));
        } else if (editing) {
          setError({ detail: invalid.detail });
        } else {
          toast.failed(settingErrorText(invalid.detail));
        }
        return;
      }
      if (isNotFoundError(failure)) {
        const message = "tests.settingMissing";
        if (editing) setError(message);
        else toast.failed(translate(message));
        return;
      }
      if (failure instanceof ApiError && failure.status === 409) {
        const message = "tests.settingChanged";
        if (editing) setError(message);
        else toast.failed(translate(message), { retry: () => void apply(setting, change, done) });
        return;
      }
      if (failure instanceof RecordChangedError) {
        const saved = failure.saved as TestSetting;
        onChanged(settings.map((item) => (item.key === saved.key ? saved : item)));
        const message = "tests.settingChanged";
        if (editing && change.state === "operator") {
          setEditing(settingOnceTold(setting, change, saved));
          setError(message);
        } else {
          // The row shows the list as it is now; replacing all of it is decided again from there.
          setEditing(null);
          toast.failed(translate(message));
        }
        return;
      }
      const message = failure instanceof ApiError && failure.status === 400
        ? "tests.invalidValue"
        : "tests.saveError";
      if (editing) setError(message);
      else toast.failed(translate(message), { retry: () => void apply(setting, change, done) });
    } finally {
      if (writing.current === request) {
        writing.current = null;
        setBusy(false);
      }
    }
  }

  function openChange(setting: TestSetting) {
    toast.clearFailures();
    setError("");
    setFieldError("");
    clearParameterError(setting.key);
    setEditing(setting);
  }

  function canConfirmNone(setting: TestSetting) {
    return setting.kind === "names" && setting.current.state !== "none";
  }

  function confirmNone(setting: TestSetting) {
    void apply(setting, { state: "none" }, translate("tests.setToNone", { label: setting.label }));
  }

  /** What the row's menu holds beyond the row itself, which opens the change dialog. */
  function items(setting: TestSetting): DropdownMenuOption[] {
    const options: DropdownMenuOption[] = [];
    if (canConfirmNone(setting)) {
      options.push({
        label: translate("tests.confirmNone"),
        isDisabled: busy,
        onClick: () => confirmNone(setting),
      });
    }
    if (setting.current.state === "operator" || setting.current.state === "none") {
      options.push({
        label: setting.default ? translate("tests.useDefault") : translate("tests.clearSetting"),
        isDisabled: busy,
        onClick: () => void apply(setting, { state: "cleared" },
          setting.default ? translate("tests.restored", { label: setting.label }) : translate("tests.cleared", { label: setting.label })),
      });
    }
    return options;
  }

  const valueDisplay = (setting: TestSetting) => {
    if (
      setting.control === "support_date_overrides"
      && (setting.current.state === "operator" || setting.current.state === "default")
      && setting.current.value.kind === "names"
    ) {
      return <SupportDateOverridesValue names={setting.current.value.names} />;
    }
    return <Text>{stateValueText(setting.current, setting)}</Text>;
  };

  const valueCell = (setting: TestSetting) => {
    const rowError = parameterErrors[setting.key];
    return (
      <TightStack>
        {valueDisplay(setting)}
        <Origin setting={setting} />
        {rowError && <FieldStatus type="error" variant="detached" message={settingErrorText(rowError)} />}
      </TightStack>
    );
  };
  // The description sits beside the button, not inside it, so a screen reader reads it as the button's description.
  const about = (setting: TestSetting) => changes ? (
    <TightStack>
      <TableRowButton
        label={t("tests.changeSetting", { label: labelInPhrase(setting.label) })}
        aria-describedby={settingDescriptionId(setting)}
        isDisabled={busy}
        onClick={() => openChange(setting)}
      >
        <Text as="span" display="block">{setting.label}</Text>
      </TableRowButton>
      <Text id={settingDescriptionId(setting)} color="secondary">{setting.description}</Text>
    </TightStack>
  ) : (
    <TightStack>
      <Text>{setting.label}</Text>
      <Text color="secondary">{setting.description}</Text>
    </TightStack>
  );
  const menu = (setting: TestSetting) => {
    const options = items(setting);
    if (options.length === 0) return null;
    return (
      <RowHoverActions>
        <MoreMenu label={t("tests.moreActions", { label: labelInPhrase(setting.label) })} alignment="end" items={options} />
      </RowHoverActions>
    );
  };
  const actionsColumn: TableColumn<TestSetting> = {
    key: "actions",
    header: <VisuallyHidden>{t("tests.actions")}</VisuallyHidden>,
    width: pixel(96),
    align: "end",
    renderCell: menu,
  };
  const sectionNote = [
    changes
      ? t("tests.changeNote")
      : t("tests.administratorOnly"),
    settings.some((setting) => setting.current.state === "unset") ? t("tests.noDefaultNote") : null,
  ].filter((note) => note !== null).join(" ");
  const hasMenus = changes && settings.some((setting) => items(setting).length > 0);
  // On a narrow screen the Actions column keeps the menu pinned at the top-right while Setting stacks label and value.
  const narrowColumns: TableColumn<TestSetting>[] = [
    {
      key: "label",
      header: t("tests.setting"),
      width: proportional(1, { minWidth: 0 }),
      renderCell: (setting) => (
        <ContentStack>
          {about(setting)}
          {valueCell(setting)}
        </ContentStack>
      ),
    },
    ...(hasMenus ? [actionsColumn] : []),
  ];
  const columns: TableColumn<TestSetting>[] = [
    { key: "label", header: t("tests.setting"), renderCell: about },
    { key: "value", header: t("tests.value"), renderCell: valueCell },
    ...(hasMenus ? [actionsColumn] : []),
  ];

  return (
    <Region isDescriptionShown level={2} headingId="test-settings-heading" title={t("tests.settings")} description={sectionNote || undefined}>
      <RegisterTable
        kind="records"
        data={settings}
        idKey="key"
        aria-labelledby="test-settings-heading"
        verticalAlign="top"
        columns={columns}
        narrowColumns={narrowColumns}
      />
      <OverlayPresence value={editing}>
        {(activeSetting) => (
          <SettingDialog
            key={activeSetting.key}
            setting={activeSetting}
            busy={busy}
            error={typeof error === "string" ? error && t(error) : settingErrorText(error.detail)}
            fieldError={settingErrorText(fieldError)}
            onClearFieldError={() => setFieldError("")}
            onSave={(value) => void apply(activeSetting, { state: "operator", value }, t("tests.saved", { label: activeSetting.label }))}
            onConfirmNone={canConfirmNone(activeSetting) ? () => confirmNone(activeSetting) : undefined}
            onClose={() => {
              setEditing(null);
              setError("");
              setFieldError("");
            }}
          />
        )}
      </OverlayPresence>
    </Region>
  );
}
