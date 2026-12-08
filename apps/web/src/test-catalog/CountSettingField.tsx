import { TextInput } from "@astryxdesign/core/TextInput";

/** Largest whole count a `count` test setting holds (`u32::MAX` in the API). */
export const MAX_COUNT = 4_294_967_295;

const COUNT_RULE = "A whole number, 0 or greater.";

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
  const invalid = value.trim().length > 0 && parseCountValue(value) === null;
  return (
    <TextInput
      label="Count"
      type="text"
      inputMode="numeric"
      description={COUNT_RULE}
      value={value}
      onChange={onChange}
      status={invalid ? { type: "error", message: "Enter a whole number, 0 or greater." } : status}
      isDisabled={isDisabled}
    />
  );
}
