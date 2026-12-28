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
import { OpenChoice, OpenFacts, YesNoChoice } from "./Choice";
import { countryChoices, currencyChoices } from "./choices";
import {
  arrangements, assessments, barriers, COST_MAX, endReasons, functionLabel, impacts, isCriticalContract, isHardToSubstitute, processesData, NOTICE_DAYS_MAX, reintegrations,
  reliances, sensitivities, services, substitutabilities,
} from "./facts";
import type { Company } from "./facts";
import type { DoraFunction, IctContract } from "./transport";

type Props = {
  row: IctContract;
  change: (next: Partial<IctContract>) => void;
  isDisabled: boolean;
  missingStatus: (field: "reference" | "endsOn" | "currency" | "lastAuditOn" | "alternativeProvider") => MissingStatus | undefined;
  countries: readonly string[];
  /** References a subsequent contract can belong to. */
  overarching: readonly string[];
  /** The financial entity's functions. */
  functions: readonly DoraFunction[];
  /** The companies of the register; more than one only in a group. */
  companies: readonly Company[];
  /** The companies and their branches, who can use a contract. */
  users: readonly Pick<Company, "number" | "name">[];
  /** Set where the vendor is a company of the group: the contracts with others it can rely on. */
  linkable?: readonly string[];
  /** A subcontractor is recorded for the contract, which answers whether it depends on any. */
  hasRecordedSubcontractor: boolean;
};

/** A contract's facts. Those only a critical or important function needs show once the contract supports one. */
export function ContractFields({ row, change, isDisabled, missingStatus, countries, overarching, functions, companies, users, linkable, hasRecordedSubcontractor }: Props) {
  const { t } = useTranslation("dora-register");
  const countryOptions = useMemo(() => countryChoices(countries), [countries]);
  const currencyOptions = useMemo(() => currencyChoices(row.currency), [row.currency]);
  const isCritical = isCriticalContract(row, functions);
  const parents = row.overarchingReference && !overarching.includes(row.overarchingReference)
    ? [...overarching, row.overarchingReference] : overarching;
  const linked = [...new Set([...linkable ?? [], ...row.linkedContracts])];
  const named = (list: readonly Pick<Company, "number" | "name">[]) => list.map(({ number, name }) => ({ value: String(number), label: name }));
  const subcontractors = !hasRecordedSubcontractor && (
    <YesNoChoice label={t("hasSubcontractors")} description={row.hasSubcontractors ? t("subcontractorsElsewhere") : undefined}
      value={row.hasSubcontractors} isDisabled={isDisabled} onChange={(hasSubcontractors) => change({ hasSubcontractors })} />
  );
  const places = (key: "serviceCountries" | "storageCountries" | "processingCountries", label: string) => (
    <MultiSelector label={label} value={row[key]} options={countryOptions} triggerDisplay="labels" hasSearch hasClear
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
        <OpenFacts>
          {row.arrangement === "subsequent" && (
            <OpenChoice label={t("fact.overarching_contract")} value={row.overarchingReference} isDisabled={isDisabled}
              options={parents.map((value) => ({ value, label: value }))}
              onChange={(overarchingReference) => change({ overarchingReference })} />
          )}
          <MultiSelector label={t("fact.services")} value={row.services} triggerDisplay="labels" hasSearch hasClear isDisabled={isDisabled}
            options={services.map((value) => ({ value, label: t(`services.${value}`) }))}
            onChange={(values) => change({ services: values as IctContract["services"] })} />
        </OpenFacts>
      </FormSection>
      <OpenFacts>
        {users.length > 1 && (
          <FormSection title={t("group")}>
            {companies.length > 1 && (
              <OpenChoice label={t("fact.contract_signer")} value={row.signedBy == null ? null : String(row.signedBy)} options={named(companies)}
                isDisabled={isDisabled} onChange={(company) => change({ signedBy: company === null ? null : Number(company) })} />
            )}
            <MultiSelector label={t("fact.contract_users")} value={row.users.map(String)} options={named(users)} triggerDisplay="labels" hasSearch hasClear
              isDisabled={isDisabled} onChange={(numbers) => change({ users: numbers.map(Number) })} />
            {linkable && linked.length > 0 && (
              <MultiSelector label={t("fact.linked_contract")} description={t("linkedHint")} value={row.linkedContracts} triggerDisplay="labels" hasSearch
                hasClear isOptional isDisabled={isDisabled} options={linked.map((value) => ({ value, label: value }))}
                onChange={(linkedContracts) => change({ linkedContracts })} />
            )}
          </FormSection>
        )}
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
        <FormSection title={t("function")} description={functions.length === 0 ? t("functionsElsewhere") : undefined} isDescriptionShown>
          {functions.length > 0 && (
            <MultiSelector label={t("fact.functions")} value={row.functions.map(String)} triggerDisplay="labels" hasSearch hasClear
              isDisabled={isDisabled} options={functions.map((entry) => ({ value: String(entry.number), label: functionLabel(entry, companies) }))}
              onChange={(numbers) => change({ functions: numbers.map(Number) })} />
          )}
          {row.functions.length === 0 && (
            <YesNoChoice label={t("supportsCritical")} description={t("criticalHint")}
              value={row.supportsCritical} isDisabled={isDisabled} onChange={(supportsCritical) => change({ supportsCritical })} />
          )}
          {isCritical && (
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
          {(isCritical || linkable) && subcontractors}
        </FormSection>
        {isCritical && (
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
            <YesNoChoice label={t("fact.data_processing")} value={processesData(row)} isDisabled={isDisabled}
              onChange={(answer) => change({ processesData: answer, ...(!answer && { processingCountries: [] }) })} />
            {processesData(row) && places("processingCountries", t("fact.processing_countries"))}
          </FormSection>
        )}
        {isCritical && (
          <FormSection title={t("assessment")}>
            <OpenChoice label={t("fact.substitutability")} value={row.substitutability} isDisabled={isDisabled}
              options={substitutabilities.map((value) => ({ value, label: t(`substitutabilities.${value}`) }))}
              onChange={(substitutability) => change({ substitutability })} />
            {isHardToSubstitute(row) && (
              <OpenChoice label={t("fact.substitution_barrier")} value={row.substitutionBarrier} isDisabled={isDisabled}
                options={barriers.map((value) => ({ value, label: t(`barriers.${value}`) }))}
                onChange={(substitutionBarrier) => change({ substitutionBarrier })} />
            )}
            <OpenChoice label={t("fact.reintegration")} value={row.reintegration} isDisabled={isDisabled}
              options={reintegrations.map((value) => ({ value, label: t(`reintegrations.${value}`) }))}
              onChange={(reintegration) => change({ reintegration })} />
            <OpenChoice label={t("fact.service_impact")} value={row.impact} isDisabled={isDisabled}
              options={impacts.map((value) => ({ value, label: t(`impacts.${value}`) }))} onChange={(impact) => change({ impact })} />
            <YesNoChoice label={t("fact.exit_plan")} value={row.hasExitPlan} isDisabled={isDisabled}
              onChange={(hasExitPlan) => change({ hasExitPlan })} />
            <YesNoChoice label={t("audited")} description={t("auditedHint")} value={row.isAudited} isDisabled={isDisabled}
              onChange={(isAudited) => change({ isAudited })} />
            {row.isAudited && (
              <DateField label={t("fact.last_audit")} isDisabled={isDisabled} value={toDateValue(row.lastAuditOn ?? "")}
                status={missingStatus("lastAuditOn")} onChange={(date) => change({ lastAuditOn: date ?? null })} />
            )}
            <OpenChoice label={t("fact.alternatives")} value={row.alternatives} isDisabled={isDisabled}
              options={assessments.map((value) => ({ value, label: t(`assessments.${value}`) }))}
              onChange={(alternatives) => change({ alternatives })} />
            {row.alternatives === "yes" && (
              <TextInput label={t("alternativeProvider")} value={row.alternativeProvider ?? ""} isOptional isDisabled={isDisabled}
                status={missingStatus("alternativeProvider")} onChange={(name) => change({ alternativeProvider: name || null })} />
            )}
          </FormSection>
        )}
      </OpenFacts>
    </>
  );
}
