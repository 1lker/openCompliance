import { TextInput } from "@astryxdesign/core/TextInput";
import { useMemo } from "react";
import { useTranslation } from "react-i18next";
import { FieldPair, FormSection } from "../../ui/forms/FormSection";
import type { MissingStatus } from "../../ui/forms/useMissingInput";
import { OpenChoice, OpenFacts, YesNoChoice } from "./Choice";
import { countryChoices } from "./choices";
import { codeTypes, companyCodeTypes, isLatin, isPersonalNumber, people } from "./facts";
import type { IctProvider } from "./transport";

export function ProviderFields({ row, change, isDisabled, missingStatus, countries, legalName, title }: {
  row: IctProvider;
  change: (next: Partial<IctProvider>) => void;
  isDisabled: boolean;
  missingStatus: (field: "code" | "latinName" | "parentCode" | "parentName" | "parentLatinName") => MissingStatus | undefined;
  countries: readonly string[];
  /** The vendor's legal entity: a name in Latin letters is asked for only where this one is written in others. */
  legalName: string;
  /** The heading of its first section, where that is not the vendor itself. */
  title?: string;
}) {
  const { t } = useTranslation("dora-register");
  const countryOptions = useMemo(() => countryChoices(countries), [countries]);
  const kinds = (known: IctProvider["codeType"], isCompany: boolean) => codeTypes
    .filter((value) => !isCompany || companyCodeTypes.includes(value) || value === known)
    .map((value) => ({ value, label: t(`codeTypes.${value}`) }));
  const isPersonal = isPersonalNumber(row.codeType);
  return (
    <OpenFacts>
      <FormSection title={title ?? t("provider")}>
        <OpenChoice label={t("fact.provider_person")} value={row.person} isDisabled={isDisabled}
          options={people.map((value) => ({ value, label: t(`people.${value}`) }))} onChange={(person) => change({ person })} />
        <FieldPair>
          <OpenChoice label={t("codeType")} description={isPersonal ? t("personalHint") : t("codeHint")} value={row.codeType} isDisabled={isDisabled}
            options={kinds(row.codeType, row.person !== "individual")} onChange={(codeType) => change({ codeType })} />
          {!isPersonal && (
            <TextInput label={t("fact.provider_code")} value={row.code ?? ""} isDisabled={isDisabled} status={missingStatus("code")}
              onChange={(code) => change({ code: code || null })} />
          )}
        </FieldPair>
        {(!isLatin(legalName) || row.latinName) && (
          <TextInput label={t("fact.latin_name")} value={row.latinName ?? ""} isDisabled={isDisabled}
            status={missingStatus("latinName")} onChange={(latinName) => change({ latinName: latinName || null })} />
        )}
        <OpenChoice label={t("fact.provider_country")} value={row.country} options={countryOptions} hasSearch isDisabled={isDisabled}
          onChange={(country) => change({ country })} />
      </FormSection>
      <FormSection title={t("fact.provider_parent")}>
        <YesNoChoice label={t("hasParent")} value={row.hasParent} isDisabled={isDisabled} onChange={(hasParent) => change({ hasParent })} />
        {row.hasParent && (
          <>
            <FieldPair>
              <OpenChoice label={t("codeType")} value={row.parentCodeType} isDisabled={isDisabled}
                options={kinds(row.parentCodeType, true)} onChange={(parentCodeType) => change({ parentCodeType })} />
              <TextInput label={t("parentCode")} value={row.parentCode ?? ""} isDisabled={isDisabled} status={missingStatus("parentCode")}
                onChange={(parentCode) => change({ parentCode: parentCode || null })} />
            </FieldPair>
            <TextInput label={t("fact.parent_name")} description={t("parentHint")} value={row.parentName ?? ""} isDisabled={isDisabled}
              status={missingStatus("parentName")} onChange={(parentName) => change({ parentName: parentName || null })} />
            {(!isLatin(row.parentName ?? "") || row.parentLatinName) && (
              <TextInput label={t("fact.parent_latin_name")} value={row.parentLatinName ?? ""} isDisabled={isDisabled}
                status={missingStatus("parentLatinName")} onChange={(parentLatinName) => change({ parentLatinName: parentLatinName || null })} />
            )}
            <OpenChoice label={t("fact.parent_country")} value={row.parentCountry} options={countryOptions} hasSearch isDisabled={isDisabled}
              onChange={(parentCountry) => change({ parentCountry })} />
          </>
        )}
      </FormSection>
    </OpenFacts>
  );
}
