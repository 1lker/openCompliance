import { formatInlineCount, translate } from "../i18n/securityOperations";
import { useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import type { DateInputEntryError, DateInputProps } from "@astryxdesign/core/DateInput";
import { Divider } from "@astryxdesign/core/Divider";
import { FieldStatus } from "@astryxdesign/core/FieldStatus";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { Fragment, useRef } from "react";
import { DateField } from "../ui/DateField";
import { Actions, ContentStack } from "../ui/layout";
import {
  isIsoCalendarDate,
  parseSupportDateOverride,
  type ParameterValue,
  type TestSetting,
} from "./settings";

export type SupportDateOverrideRow = {
  id: number;
  identifier: string;
  date: string;
  dateRejected: boolean;
};

function toIsoDate(value: string): DateInputProps["value"] {
  return isIsoCalendarDate(value) ? (value as DateInputProps["value"]) : undefined;
}

/**
 * Strips the `=<YYYY-MM-DD>` suffix and raw ISO date examples from the API's entry hint so the
 * Identifier field explains only the identifier part without showing a raw ISO date in UI text.
 */
function identifierHint(nameHint: string): string | undefined {
  const cleaned = nameHint.replace(/=(?:<YYYY-MM-DD>|\d{4}-\d{2}-\d{2})/g, "").trim();
  return cleaned.length > 0 ? cleaned : undefined;
}

/** Builds initial structured override rows from the setting's current state (one blank row when unset or none). */
export function initialOverrideRows(setting: TestSetting): SupportDateOverrideRow[] {
  const value = setting.current.state === "operator" || setting.current.state === "default"
    ? setting.current.value
    : null;
  if (value?.kind !== "names" || value.names.length === 0) {
    return [{ id: 1, identifier: "", date: "", dateRejected: false }];
  }
  return value.names.map((entry, index) => {
    const parsed = parseSupportDateOverride(entry);
    if (parsed) {
      return { id: index + 1, identifier: parsed.identifier, date: parsed.date, dateRejected: false };
    }
    const separator = entry.indexOf("=");
    if (separator > 0) {
      return {
        id: index + 1,
        identifier: entry.slice(0, separator).trim(),
        date: entry.slice(separator + 1).trim(),
        dateRejected: false,
      };
    }
    return { id: index + 1, identifier: entry.trim(), date: "", dateRejected: false };
  });
}

/** Validates structured override rows and returns the wire `names` value or a disabled reason. */
export function validateOverrideRows(rows: SupportDateOverrideRow[]): ParameterValue | string {
  if (rows.length === 0) {
    return translate("tests.requireOverride");
  }
  const seen = new Set<string>();
  const names: string[] = [];
  for (const row of rows) {
    const identifier = row.identifier.trim();
    const dateValid = !row.dateRejected && isIsoCalendarDate(row.date);
    if (!identifier && !row.date && !row.dateRejected) {
      return translate("tests.requireIdentifierDate");
    }
    if (!identifier) {
      return translate("tests.requireIdentifier");
    }
    if (identifier.includes("=")) {
      return translate("tests.invalidIdentifier");
    }
    if (!dateValid) {
      return translate("tests.invalidDate");
    }
    const normalizedKey = identifier.toLowerCase();
    if (seen.has(normalizedKey)) {
      return translate("tests.duplicateIdentifier");
    }
    seen.add(normalizedKey);
    names.push(`${identifier}=${row.date}`);
  }
  return { kind: "names", names };
}

/**
 * Structured editor for `<identifier>=<YYYY-MM-DD>` support-date override rows.
 * Stacks each row vertically inside a labelled `ContentStack` group so it never overflows at 360 px.
 */
export function SupportDateOverridesEditor({
  rows,
  nameHint,
  busy,
  fieldError,
  onChange,
}: {
  rows: SupportDateOverrideRow[];
  nameHint: string;
  busy: boolean;
  fieldError?: string;
  onChange: (updater: (rows: SupportDateOverrideRow[]) => SupportDateOverrideRow[]) => void;
}) {
  const { t } = useTranslation("security-operations");
  const nextId = useRef(rows.reduce((max, row) => Math.max(max, row.id), 0) + 1);
  const hint = identifierHint(nameHint);

  function updateRow(id: number, patch: Partial<SupportDateOverrideRow>) {
    onChange((previous) => previous.map((row) => (row.id === id ? { ...row, ...patch } : row)));
  }

  function removeRow(id: number) {
    onChange((previous) => previous.filter((row) => row.id !== id));
  }

  function addRow() {
    const id = nextId.current;
    nextId.current += 1;
    onChange((previous) => [...previous, { id, identifier: "", date: "", dateRejected: false }]);
  }

  return (
    <ContentStack>
      {rows.length === 0 ? (
        <Text color="secondary">
          {t("tests.noOverrides")}
        </Text>
      ) : (
        rows.map((row, index) => (
          <Fragment key={row.id}>
            {index > 0 && <Divider />}
            <ContentStack role="group" aria-label={t("tests.override", { number: formatInlineCount(index + 1) })}>
              <TextInput
                label={t("tests.identifier")}
                labelTooltip={index === 0 ? hint : undefined}
                value={row.identifier}
                onChange={(identifier) => updateRow(row.id, { identifier })}
                isDisabled={busy}
              />
              <DateField
                label={t("tests.supportEnd")}
                value={toIsoDate(row.date)}
                onChange={(value) => updateRow(row.id, { date: value ?? "", dateRejected: false })}
                onEntryErrorChange={(entryError: DateInputEntryError | null) =>
                  updateRow(row.id, { dateRejected: entryError !== null })}
                isDisabled={busy}
              />
              <Actions align="end">
                <Button
                  label={t("tests.remove")}
                  variant="ghost"
                  isDisabled={busy}
                  onClick={() => removeRow(row.id)}
                />
              </Actions>
            </ContentStack>
          </Fragment>
        ))
      )}
      <Actions>
        <Button
          label={t("tests.addOverride")}
          variant="secondary"
          isDisabled={busy}
          onClick={addRow}
        />
      </Actions>
      {fieldError && <FieldStatus type="error" variant="detached" message={fieldError} />}
    </ContentStack>
  );
}
