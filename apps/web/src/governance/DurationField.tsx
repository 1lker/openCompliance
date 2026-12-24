import { InputGroup } from "@astryxdesign/core/InputGroup";
import { NumberInput } from "@astryxdesign/core/NumberInput";
import { Selector } from "@astryxdesign/core/Selector";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { MINUTES_PER_DAY, MINUTES_PER_HOUR } from "../shared/duration";
import { RECOVERY_MINUTES_MAX } from "../shared/limits";

const UNITS = { minutes: 1, hours: MINUTES_PER_HOUR, days: MINUTES_PER_DAY } as const;
type Unit = keyof typeof UNITS;

/** The largest unit that says `minutes` in a whole number, so 240 minutes opens as 4 hours. */
function unitOf(minutes: number | undefined): Unit {
  if (!minutes) return "hours";
  return minutes % MINUTES_PER_DAY === 0 ? "days" : minutes % MINUTES_PER_HOUR === 0 ? "hours" : "minutes";
}

/** A length of time as a number and its unit, kept in minutes. */
export function DurationField({ label, labelTooltip, value, isRequired = false, isDisabled, min = 0, error, onChange }: {
  label: string;
  labelTooltip: string;
  value: number | undefined;
  isRequired?: boolean;
  isDisabled: boolean;
  min?: number;
  error?: string;
  onChange: (minutes: number | undefined) => void;
}) {
  const { t } = useTranslation("policies-risks-checks", { keyPrefix: "registers.process" });
  const [chosen, setUnit] = useState(() => unitOf(value));
  // A value merged in from another save may not be a whole number of the unit on screen.
  const unit = value !== undefined && value % UNITS[chosen] !== 0 ? unitOf(value) : chosen;
  const amount = value === undefined ? undefined : value / UNITS[unit];
  return (
    <InputGroup label={label} labelTooltip={labelTooltip} isRequired={isRequired} isOptional={!isRequired} isDisabled={isDisabled}
      status={error ? { type: "error", message: error } : undefined}>
      <NumberInput label={label} isLabelHidden value={amount} min={min} max={Math.floor(RECOVERY_MINUTES_MAX / UNITS[unit])}
        isIntegerOnly hasClear isRequired={isRequired} isDisabled={isDisabled} status={error ? { type: "error" } : undefined}
        onChange={next => onChange(next == null ? undefined : next * UNITS[unit])} />
      <Selector label={t("unitOf", { field: label })} isLabelHidden value={unit} isDisabled={isDisabled}
        options={(Object.keys(UNITS) as Unit[]).map(key => ({ value: key, label: t(key) }))}
        onChange={next => {
          const to = (Object.keys(UNITS) as Unit[]).find(key => key === next);
          if (!to) return;
          setUnit(to);
          if (amount !== undefined) onChange(Math.min(amount * UNITS[to], RECOVERY_MINUTES_MAX));
        }} />
    </InputGroup>
  );
}
