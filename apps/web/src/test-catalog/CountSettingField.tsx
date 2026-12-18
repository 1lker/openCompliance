import { useTranslation } from "react-i18next";
import { TextInput } from "@astryxdesign/core/TextInput";

/** Largest whole count a `count` test setting holds (`u32::MAX` in the API). */
export const MAX_COUNT = 4_294_967_295;

/** Parses one non-negative whole count, or returns `null` when empty, negative, fractional, or out of range. */
export function parseCountValue(text: string): number | null {
  const trimmed = text.trim();
  if (!/^[0-9]+$/.test(trimmed)) return null;
  const value = Number(trimmed);
  return Number.isSafeInteger(value) && value <= MAX_COUNT ? value : null;
}

/** Single-number input control for non-negative `count` test parameters. */
export default function CountSettingField({ value, onChange, status, isDisabled }: {
  value: string;
  onChange: (text: string) => void;
  status?: { type: "error"; message: string };
  isDisabled: boolean;
}) {
  const { t } = useTranslation("security-operations");
  const invalid = value.trim().length > 0 && parseCountValue(value) === null;
  return (
    <TextInput
      label={t("tests.count")}
      type="text"
      inputMode="numeric"
      labelTooltip={t("tests.countRule")}
      value={value}
      onChange={onChange}
      status={invalid ? { type: "error", message: t("tests.invalidCount") } : status}
      isDisabled={isDisabled}
    />
  );
}
