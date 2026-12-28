import { NumberInput } from "@astryxdesign/core/NumberInput";
import { Selector } from "@astryxdesign/core/Selector";
import { useMemo } from "react";
import { useTranslation } from "react-i18next";
import { formatCount } from "../../ui/format";
import { FieldPair } from "../../ui/forms/FormSection";
import type { MissingStatus } from "../../ui/forms/useMissingInput";
import { currencyChoices } from "./choices";
import { COST_MAX } from "./facts";

type Assets = { currency?: string | null; totalAssets?: number | null };

/** A company's total assets and the currency it states them in. */
export function AssetFields({ row, change, isDisabled, status }: {
  row: Assets;
  change: (next: Assets) => void;
  isDisabled: boolean;
  status?: MissingStatus;
}) {
  const { t } = useTranslation("dora-register");
  const currencies = useMemo(() => currencyChoices(row.currency), [row.currency]);
  return (
    <FieldPair>
      <NumberInput label={t("fact.total_assets")} value={row.totalAssets} min={0} max={COST_MAX} isIntegerOnly hasClear formatValue={formatCount}
        isDisabled={isDisabled} onChange={(totalAssets) => change({ totalAssets })} />
      <Selector label={t("currency")} value={row.currency ?? null} options={currencies} hasSearch hasClear status={status} isDisabled={isDisabled}
        onChange={(currency) => change({ currency: currency ?? null })} />
    </FieldPair>
  );
}
