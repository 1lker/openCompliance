import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { NumberInput } from "@astryxdesign/core/NumberInput";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../../api";
import type { ApiError } from "../../shared/apiError";
import { TITLE_MAX } from "../../shared/limits";
import type { SavedField } from "../../shared/savedChanges";
import { DateField, toDateValue } from "../../ui/DateField";
import { DateText } from "../../ui/DateText";
import { formatCount } from "../../ui/format";
import { FieldPair, FormSection } from "../../ui/forms/FormSection";
import { SavedChangesNotice } from "../../ui/forms/SavedChangesNotice";
import { useMissingInput, type MissingInput } from "../../ui/forms/useMissingInput";
import { FormDrawer } from "../../ui/overlay/FormDrawer";
import { characterCount } from "../catalog";
import { formatInlineCount } from "../labels";
import { OpenChoice, OpenFacts } from "./Choice";
import { assessments, companiesOf, EMPTY_FUNCTION, functionToSave, impacts, isAssessed, MAINTAINER, REASONS_MAX, RECOVERY_HOURS_MAX } from "./facts";
import { functionsOf, saveDoraFunctions, type DoraFunction, type DoraRegister } from "./transport";
import { useListRow } from "./useListRow";

/** One function of a company of the register; without a `number` a new one. */
export function FunctionDrawer({ access, register, number, onAccessChange, onClose }: {
  access: WorkspaceAccess;
  register: DoraRegister;
  number: number | null;
  onAccessChange: (error?: ApiError) => void;
  onClose: () => void;
}) {
  const { t } = useTranslation("dora-register");
  const { t: tVendor } = useTranslation("vendors");
  const companies = companiesOf(register, t("unnamedEntity"));
  const none = tVendor("noneRecorded");
  const hours = (value: number | null | undefined) => value == null ? none : formatCount(value);
  const companyName = (number: number | null | undefined) => companies.find((company) => company.number === number)?.name;
  const fields: SavedField<DoraFunction>[] = [
    { key: "name", label: t("functionName"), show: ({ name }) => <bdi>{name}</bdi> },
    { key: "company", label: t("fact.function_company"), show: ({ company }) => companyName(company) ?? none },
    { key: "isSupport", label: t("supportFunctionOnly"), show: ({ isSupport }) => t(isSupport ? "yes" : "no") },
    { key: "activity", label: t("fact.function_activity"), show: ({ activity }) => activity ? <bdi>{activity}</bdi> : none },
    { key: "criticality", label: t("fact.function_criticality"), show: ({ criticality }) => criticality ? t(`assessments.${criticality}`) : none },
    { key: "assessedOn", label: t("fact.function_assessed"), show: ({ assessedOn }) => assessedOn ? <DateText value={assessedOn} /> : none },
    { key: "reasons", label: t("reasons"), show: ({ reasons }) => reasons ?? none, isWhole: true },
    { key: "recoveryTimeHours", label: t("fact.recovery_time"), show: (row) => hours(row.recoveryTimeHours) },
    { key: "recoveryPointHours", label: t("fact.recovery_point"), show: (row) => hours(row.recoveryPointHours) },
    { key: "impact", label: t("fact.function_impact"), show: ({ impact }) => impact ? t(`impacts.${impact}`) : none },
  ];
  const { draft, change, others, changes, form } = useListRow<DoraFunction>({
    access, list: functionsOf(register), number, empty: EMPTY_FUNCTION, fields, requestName: "dora-function", savedText: t("functionSaved"),
    toSave: functionToSave, listOf: functionsOf, saveList: saveDoraFunctions, onAccessChange, onClose,
  });
  const limit = (count: number) => tVendor("characterLimit", { number: formatInlineCount(count) });
  const length = (value: string | null | undefined) => characterCount(value?.trim() ?? "");
  const sent = functionToSave(draft);
  // The server compares the assessment with the current UTC day.
  const today = new Date().toISOString().slice(0, 10);
  const isTaken = others.some((item) => item.name === sent.name && item.isSupport === sent.isSupport
    && (item.company ?? MAINTAINER) === (sent.company ?? MAINTAINER) && (item.activity ?? null) === (sent.activity ?? null));
  const missing: MissingInput<"name" | "activity" | "assessedOn" | "reasons"> | null = !length(draft.name) ? ["name", tVendor("records.required")]
    : length(draft.name) > TITLE_MAX ? ["name", limit(TITLE_MAX)]
      : isTaken ? ["name", t("functionTaken")]
        : length(sent.activity) > TITLE_MAX ? ["activity", limit(TITLE_MAX)]
          : sent.assessedOn && sent.assessedOn > today ? ["assessedOn", tVendor("records.future")]
            : length(sent.reasons) > REASONS_MAX ? ["reasons", limit(REASONS_MAX)] : null;
  const { showMissing, missingStatus } = useMissingInput(missing);
  const isDisabled = form.isSubmitting;
  const recovery = (key: "recoveryTimeHours" | "recoveryPointHours", label: string) => (
    <NumberInput label={label} units={t("hours")} value={draft[key]} min={0} max={RECOVERY_HOURS_MAX} isIntegerOnly hasClear
      isDisabled={isDisabled} onChange={(value) => change({ [key]: value })} />
  );
  const title = t(number === null ? "addFunction" : "editFunction");
  return (
    <FormDrawer {...form} title={title} submitLabel={number === null ? title : tVendor("records.save")} onMissing={showMissing}>
      {changes.length > 0 && <SavedChangesNotice changes={changes} />}
      <FormSection>
        <TextInput label={t("functionName")} value={draft.name} isDisabled={isDisabled} status={missingStatus("name")}
          onChange={(name) => change({ name })} />
        <CheckboxInput label={t("supportFunctionOnly")} value={draft.isSupport} isDisabled={isDisabled}
          onChange={(isSupport) => change({ isSupport })} />
        <OpenFacts>
          {companies.length > 1 && (
            <OpenChoice label={t("fact.function_company")} value={draft.company == null ? null : String(draft.company)} isDisabled={isDisabled}
              options={companies.map((company) => ({ value: String(company.number), label: company.name }))}
              onChange={(company) => change({ company: company === null ? null : Number(company) })} />
          )}
          {!draft.isSupport && (
            <TextInput label={t("fact.function_activity")} value={draft.activity ?? ""} isDisabled={isDisabled}
              status={missingStatus("activity")} onChange={(activity) => change({ activity: activity || null })} />
          )}
        </OpenFacts>
      </FormSection>
      <OpenFacts>
        <FormSection title={t("criticality")}>
          <OpenChoice label={t("fact.function_criticality")} description={t("criticalHint")} value={draft.criticality} isDisabled={isDisabled}
            options={assessments.map((value) => ({ value, label: t(`assessments.${value}`) }))}
            onChange={(criticality) => change({ criticality })} />
          {isAssessed(draft) && (
            <>
              <DateField label={t("fact.function_assessed")} isDisabled={isDisabled} value={toDateValue(draft.assessedOn ?? "")}
                status={missingStatus("assessedOn")} onChange={(date) => change({ assessedOn: date ?? null })} />
              <TextArea label={t("reasons")} value={draft.reasons ?? ""} rows={3} isOptional isDisabled={isDisabled} status={missingStatus("reasons")}
                onChange={(reasons) => change({ reasons: reasons || null })} />
            </>
          )}
        </FormSection>
        <FormSection title={t("interruption")} description={t("hoursHint")} isDescriptionShown>
          <FieldPair>
            {recovery("recoveryTimeHours", t("fact.recovery_time"))}
            {recovery("recoveryPointHours", t("fact.recovery_point"))}
          </FieldPair>
          <OpenChoice label={t("fact.function_impact")} value={draft.impact} isDisabled={isDisabled}
            options={impacts.map((value) => ({ value, label: t(`impacts.${value}`) }))} onChange={(impact) => change({ impact })} />
        </FormSection>
      </OpenFacts>
    </FormDrawer>
  );
}
