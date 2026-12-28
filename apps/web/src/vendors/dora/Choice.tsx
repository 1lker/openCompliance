import { FormLayoutContext } from "@astryxdesign/core/FormLayout";
import { Selector } from "@astryxdesign/core/Selector";
import { use, useMemo, type ReactNode } from "react";
import { useTranslation } from "react-i18next";

type Choice = { value: string; label: string };

/**
 * Facts the register counts as missing while they are empty, although the form saves without them. A form drawer
 * announces every field that isn't marked optional as required; these are neither.
 */
export function OpenFacts({ children }: { children: ReactNode }) {
  const layout = use(FormLayoutContext);
  const open = useMemo(() => ({ ...layout, direction: layout?.direction ?? "vertical" as const, defaultOptionality: undefined }), [layout]);
  return <FormLayoutContext value={open}>{children}</FormLayoutContext>;
}

/** A fact chosen from a list. It can stay open: the register names what nobody has filled in yet. */
export function OpenChoice<T extends string>({ label, description, value, options, hasSearch, isDisabled, onChange }: {
  label: string;
  description?: string;
  value: T | null | undefined;
  options: readonly Choice[];
  hasSearch?: boolean;
  isDisabled: boolean;
  onChange: (value: T | null) => void;
}) {
  return (
    <Selector label={label} description={description} value={value ?? null} options={[...options]} hasClear hasSearch={hasSearch}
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
    <OpenChoice label={label} description={description} value={value == null ? null : value ? "yes" : "no"} isDisabled={isDisabled}
      options={[{ value: "yes", label: t("yes") }, { value: "no", label: t("no") }]}
      onChange={(next) => onChange(next === null ? null : next === "yes")} />
  );
}
