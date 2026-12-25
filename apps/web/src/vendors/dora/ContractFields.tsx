import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { MultiSelector } from "@astryxdesign/core/MultiSelector";
import { NumberInput } from "@astryxdesign/core/NumberInput";
import { Selector } from "@astryxdesign/core/Selector";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useMemo } from "react";
import { useTranslation } from "react-i18next";
import { DateField, toDateValue } from "../../ui/DateField";
import { formatCount } from "../../ui/format";
import { FieldPair, FormSection } from "../../ui/forms/FormSection";
import type { MissingStatus } from "../../ui/forms/useMissingInput";
import { OpenChoice, YesNoChoice } from "./Choice";
import { countryChoices, currencyChoices } from "./choices";
import { arrangements, COST_MAX, endReasons, NOTICE_DAYS_MAX, reliances, sensitivities, services } from "./facts";
import type { IctContract } from "./transport";

type Props = {
  row: IctContract;
  change: (next: Partial<IctContract>) => void;
  isDisabled: boolean;
  missingStatus: (field: "reference" | "endsOn" | "currency") => MissingStatus | undefined;
  countries: readonly string[];
  /** References a subsequent contract can belong to. */
  overarching: readonly string[];
};

/** A contract's facts. Those only a critical or important function needs show once the contract supports one. */
export function ContractFields({ row, change, isDisabled, missingStatus, countries, overarching }: Props) {
  const { t } = useTranslation("dora-register");
  const countryOptions = useMemo(() => countryChoices(countries), [countries]);
  const currencyOptions = useMemo(() => currencyChoices(row.currency), [row.currency]);
  const parents = row.overarchingReference && !overarching.includes(row.overarchingReference)
    ? [...overarching, row.overarchingReference] : overarching;
  const places = (key: "serviceCountries" | "storageCountries" | "processingCountries", label: string, isOptional = false) => (
    <MultiSelector label={label} value={row[key]} options={countryOptions} triggerDisplay="labels" hasSearch hasClear isOptional={isOptional}
      isDisabled={isDisabled} onChange={(codes) => change({ [key]: codes })} />
  );
  const days = (key: "noticeDays" | "providerNoticeDays", label: string) => (
    <NumberInput label={label} units={t("days")} value={row[key]} min={0} max={NOTICE_DAYS_MAX} isIntegerOnly hasClear
      isDisabled={isDisabled} onChange={(value) => change({ [key]: value })} />
  );
  return (
    <>
      <FormSection title={t("contract")}>
        <TextInput label={t("reference")} value={row.reference} isDisabled={isDisabled} status={missingStatus("reference")}
          onChange={(reference) => change({ reference })} />
        <Selector label={t("arrangement")} value={row.arrangement} isDisabled={isDisabled}
          options={arrangements.map((value) => ({ value, label: t(`arrangements.${value}`) }))}
          onChange={(value) => { if (value) change({ arrangement: value as IctContract["arrangement"] }); }} />
        {row.arrangement === "subsequent" && (
          <OpenChoice label={t("fact.overarching_contract")} value={row.overarchingReference} isDisabled={isDisabled}
            options={parents.map((value) => ({ value, label: value }))}
            onChange={(overarchingReference) => change({ overarchingReference })} />
        )}
        <MultiSelector label={t("fact.services")} value={row.services} triggerDisplay="labels" hasSearch hasClear isDisabled={isDisabled}
          options={services.map((value) => ({ value, label: t(`services.${value}`) }))}
          onChange={(values) => change({ services: values as IctContract["services"] })} />
      </FormSection>
      <FormSection title={t("termAndCost")}>
        <FieldPair>
          <DateField label={t("fact.start_date")} utcSuffix={false} isDisabled={isDisabled} value={toDateValue(row.startsOn ?? "")}
            onChange={(date) => change({ startsOn: date ?? null })} />
          {!row.isOpenEnded && (
            <DateField label={t("fact.end_date")} utcSuffix={false} isDisabled={isDisabled} value={toDateValue(row.endsOn ?? "")}
              status={missingStatus("endsOn")} onChange={(date) => change({ endsOn: date ?? null })} />
          )}
        </FieldPair>
        <CheckboxInput label={t("openEnded")} value={row.isOpenEnded} isDisabled={isDisabled}
          onChange={(isOpenEnded) => change({ isOpenEnded })} />
        {!row.isOpenEnded && row.endsOn && (
          <OpenChoice label={t("fact.end_reason")} value={row.endReason} isDisabled={isDisabled}
            options={endReasons.map((value) => ({ value, label: t(`endReasons.${value}`) }))}
            onChange={(endReason) => change({ endReason })} />
        )}
        <FieldPair>
          <NumberInput label={t("fact.annual_cost")} description={row.arrangement === "overarching" ? t("costHint") : undefined} value={row.annualCost} min={0} max={COST_MAX} isIntegerOnly hasClear
            formatValue={formatCount} isDisabled={isDisabled} onChange={(annualCost) => change({ annualCost })} />
          <Selector label={t("currency")} value={row.currency ?? null} options={currencyOptions} hasSearch hasClear
            status={missingStatus("currency")} isDisabled={isDisabled} onChange={(currency) => change({ currency: currency ?? null })} />
        </FieldPair>
      </FormSection>
      <FormSection title={t("function")}>
        <YesNoChoice label={t("fact.criticality")} description={t("criticalHint")} value={row.supportsCritical} isDisabled={isDisabled}
          onChange={(supportsCritical) => change({ supportsCritical })} />
        {row.supportsCritical && (
          <>
            <OpenChoice label={t("fact.reliance")} description={t("relianceHint")} value={row.reliance} isDisabled={isDisabled}
              options={reliances.map((value) => ({ value, label: t(`reliances.${value}`) }))}
              onChange={(reliance) => change({ reliance })} />
            <FieldPair>
              {days("noticeDays", t("fact.notice_period"))}
              {days("providerNoticeDays", t("fact.provider_notice_period"))}
            </FieldPair>
            <OpenChoice label={t("fact.governing_law")} value={row.governingLaw} options={countryOptions} hasSearch isDisabled={isDisabled}
              onChange={(governingLaw) => change({ governingLaw })} />
            {places("serviceCountries", t("fact.service_countries"))}
          </>
        )}
      </FormSection>
      {row.supportsCritical && (
        <FormSection title={t("data")}>
          <YesNoChoice label={t("fact.data_storage")} value={row.storesData} isDisabled={isDisabled}
            onChange={(storesData) => change({ storesData })} />
          {row.storesData && (
            <>
              {places("storageCountries", t("fact.storage_countries"))}
              <OpenChoice label={t("fact.data_sensitivity")} value={row.sensitivity} isDisabled={isDisabled}
                options={sensitivities.map((value) => ({ value, label: t(`sensitivities.${value}`) }))}
                onChange={(sensitivity) => change({ sensitivity })} />
            </>
          )}
          {places("processingCountries", t("processingCountries"), true)}
        </FormSection>
      )}
    </>
  );
}
