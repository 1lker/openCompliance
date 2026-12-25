import { TextInput } from "@astryxdesign/core/TextInput";
import { useMemo } from "react";
import { useTranslation } from "react-i18next";
import { FieldPair, FormSection } from "../../ui/forms/FormSection";
import type { MissingStatus } from "../../ui/forms/useMissingInput";
import { OptionalChoice, YesNoChoice } from "./Choice";
import { countryChoices } from "./choices";
import { codeTypes, companyCodeTypes, isLatin, people } from "./facts";
import type { IctProvider } from "./transport";

export function ProviderFields({ row, change, isDisabled, missingStatus, countries, legalName }: {
  row: IctProvider;
  change: (next: Partial<IctProvider>) => void;
  isDisabled: boolean;
  missingStatus: (field: "code" | "latinName" | "parentCode") => MissingStatus | undefined;
  countries: readonly string[];
  /** The vendor's legal entity: a name in Latin letters is asked for only where this one is written in others. */
  legalName: string;
}) {
  const { t } = useTranslation("dora-register");
  const countryOptions = useMemo(() => countryChoices(countries), [countries]);
  const kinds = (known: IctProvider["codeType"], isCompany: boolean) => codeTypes
    .filter((value) => !isCompany || companyCodeTypes.includes(value) || value === known)
    .map((value) => ({ value, label: t(`codeTypes.${value}`) }));
  return (
    <>
      <FormSection title={t("provider")}>
        <OptionalChoice label={t("fact.provider_person")} value={row.person} isDisabled={isDisabled}
          options={people.map((value) => ({ value, label: t(`people.${value}`) }))} onChange={(person) => change({ person })} />
        <FieldPair>
          <OptionalChoice label={t("codeType")} value={row.codeType} isDisabled={isDisabled}
            options={kinds(row.codeType, row.person !== "individual")} onChange={(codeType) => change({ codeType })} />
          <TextInput label={t("fact.provider_code")} value={row.code ?? ""} isOptional isDisabled={isDisabled} status={missingStatus("code")}
            onChange={(code) => change({ code: code || null })} />
        </FieldPair>
        {(!isLatin(legalName) || row.latinName) && (
          <TextInput label={t("fact.latin_name")} value={row.latinName ?? ""} isOptional isDisabled={isDisabled}
            status={missingStatus("latinName")} onChange={(latinName) => change({ latinName: latinName || null })} />
        )}
        <OptionalChoice label={t("fact.provider_country")} value={row.country} options={countryOptions} hasSearch isDisabled={isDisabled}
          onChange={(country) => change({ country })} />
      </FormSection>
      <FormSection title={t("fact.provider_parent")}>
        <YesNoChoice label={t("hasParent")} value={row.hasParent} isDisabled={isDisabled} onChange={(hasParent) => change({ hasParent })} />
        {row.hasParent && (
          <FieldPair>
            <OptionalChoice label={t("codeType")} value={row.parentCodeType} isDisabled={isDisabled}
              options={kinds(row.parentCodeType, true)} onChange={(parentCodeType) => change({ parentCodeType })} />
            <TextInput label={t("parentCode")} value={row.parentCode ?? ""} isOptional isDisabled={isDisabled} status={missingStatus("parentCode")}
              onChange={(parentCode) => change({ parentCode: parentCode || null })} />
          </FieldPair>
        )}
      </FormSection>
    </>
  );
}
