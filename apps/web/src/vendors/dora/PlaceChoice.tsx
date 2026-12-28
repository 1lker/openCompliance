import { useTranslation } from "react-i18next";
import { OpenChoice } from "./Choice";
import type { Company } from "./facts";
import type { GroupPlace } from "./transport";

const TOP = "top";

/** Which company is directly above one, or that none is. */
export function PlaceChoice({ value, parents, isDisabled, onChange }: {
  value: GroupPlace;
  parents: readonly Company[];
  isDisabled: boolean;
  onChange: (place: GroupPlace) => void;
}) {
  const { t } = useTranslation("dora-register");
  return (
    <OpenChoice label={t("fact.direct_parent")} value={value.isUltimateParent ? TOP : value.parent == null ? null : String(value.parent)}
      isDisabled={isDisabled} options={[{ value: TOP, label: t("ultimateParent") }, ...parents.map(({ number, name }) => ({ value: String(number), label: name }))]}
      onChange={(next) => onChange({ isUltimateParent: next === TOP, parent: next === null || next === TOP ? null : Number(next) })} />
  );
}
