import { Selector } from "@astryxdesign/core/Selector";
import { useTranslation } from "react-i18next";

type Choice = { value: string; label: string };

/** A fact chosen from a list. It can stay open: the register names what nobody has filled in yet. */
export function OptionalChoice<T extends string>({ label, description, value, options, hasSearch, isDisabled, onChange }: {
  label: string;
  description?: string;
  value: T | null | undefined;
  options: readonly Choice[];
  hasSearch?: boolean;
  isDisabled: boolean;
  onChange: (value: T | null) => void;
}) {
  return (
    <Selector label={label} description={description} value={value ?? null} options={[...options]} isOptional hasClear hasSearch={hasSearch}
      isDisabled={isDisabled} onChange={(next) => onChange((next as T | null) ?? null)} />
  );
}

/** A question the member may not have answered yet: empty is neither yes nor no. */
export function YesNoChoice({ label, description, value, isDisabled, onChange }: {
  label: string;
  description?: string;
  value: boolean | null | undefined;
  isDisabled: boolean;
  onChange: (value: boolean | null) => void;
}) {
  const { t } = useTranslation("dora-register");
  return (
    <OptionalChoice label={label} description={description} value={value == null ? null : value ? "yes" : "no"} isDisabled={isDisabled}
      options={[{ value: "yes", label: t("yes") }, { value: "no", label: t("no") }]}
      onChange={(next) => onChange(next === null ? null : next === "yes")} />
  );
}
