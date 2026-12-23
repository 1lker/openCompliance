import { TextInput } from "@astryxdesign/core/TextInput";
import { useTranslation } from "react-i18next";
import { codePointLength } from "../shared/decoders";
import { TITLE_MAX } from "../shared/limits";
import { DateField, toDateValue } from "../ui/DateField";
import { formatCount } from "../ui/format";
import { FieldPair, FormSection } from "../ui/forms/FormSection";
import type { Soc2Details, Soc2DocumentKind, Soc2ReportType } from "./transport";

export const EMPTY_DETAILS: Soc2Details = {
  companyName: null, auditorFirm: null, asOf: null, periodFrom: null, periodThrough: null, reportDate: null,
  bridgeThrough: null, signatoryName: null, signatoryTitle: null,
};

/** The details a document of this kind and report type holds: the server refuses any other. */
export function detailsFor(kind: Soc2DocumentKind, reportType: Soc2ReportType, details: Soc2Details): Soc2Details {
  const letter = kind === "bridge_letter";
  const signed = kind !== "system_description";
  const text = (value: string | null) => value?.trim() || null;
  return {
    companyName: text(details.companyName),
    auditorFirm: text(details.auditorFirm),
    asOf: reportType === "type1" ? details.asOf : null,
    periodFrom: reportType === "type2" ? details.periodFrom : null,
    periodThrough: reportType === "type2" ? details.periodThrough : null,
    reportDate: letter ? details.reportDate : null,
    bridgeThrough: letter ? details.bridgeThrough : null,
    signatoryName: signed ? text(details.signatoryName) : null,
    signatoryTitle: signed ? text(details.signatoryTitle) : null,
  };
}

export type DetailProblems = Partial<Record<keyof Soc2Details, string>>;

/** What is wrong with the details, by the message key of each field; an empty field is a gap, never a problem. */
export function detailProblems(details: Soc2Details, today: string): DetailProblems {
  const { periodFrom, periodThrough, reportDate, bridgeThrough } = details;
  const problems: DetailProblems = {};
  for (const key of ["companyName", "auditorFirm", "signatoryName", "signatoryTitle"] as const) {
    if (codePointLength(details[key] ?? "") > TITLE_MAX) problems[key] = "problem.tooLong";
  }
  if (periodFrom && periodThrough && periodThrough < periodFrom) problems.periodThrough = "problem.periodOrder";
  if (reportDate && reportDate > today) problems.reportDate = "problem.future";
  else if (reportDate && periodThrough && reportDate < periodThrough) problems.reportDate = "problem.beforePeriodEnd";
  if (bridgeThrough && bridgeThrough > today) problems.bridgeThrough = "problem.future";
  else if (bridgeThrough && periodThrough && bridgeThrough <= periodThrough) problems.bridgeThrough = "problem.afterPeriodEnd";
  return problems;
}

/** The report's facts and who signs, for a new document and for an edit. Empty fields stay marked as missing. */
export default function DetailsFields({ kind, reportType, details, problems, isDisabled, onChange }: {
  kind: Soc2DocumentKind;
  reportType: Soc2ReportType;
  details: Soc2Details;
  problems: DetailProblems;
  isDisabled: boolean;
  onChange: (next: Partial<Soc2Details>) => void;
}) {
  const { t } = useTranslation("soc2-documents");
  const status = (key: keyof Soc2Details) => problems[key]
    ? { type: "error" as const, message: t(problems[key], { limit: formatCount(TITLE_MAX) }) } : undefined;
  const text = (key: "companyName" | "auditorFirm" | "signatoryName" | "signatoryTitle") => (
    <TextInput label={t(`details.${key}`)} value={details[key] ?? ""} isDisabled={isDisabled} status={status(key)}
      onChange={(value) => onChange({ [key]: value })} />
  );
  const date = (key: "asOf" | "periodFrom" | "periodThrough" | "reportDate" | "bridgeThrough") => (
    <DateField label={t(`details.${key}`)} value={toDateValue(details[key] ?? "")} isDisabled={isDisabled} status={status(key)}
      utcSuffix={false} hasClear onChange={(value) => onChange({ [key]: value ?? null })} />
  );
  return (
    <>
      <FormSection title={t("details.report")} description={t("details.emptyHint")}>
        <FieldPair>{text("companyName")}{text("auditorFirm")}</FieldPair>
        {reportType === "type1" ? date("asOf") : <FieldPair>{date("periodFrom")}{date("periodThrough")}</FieldPair>}
        {kind === "bridge_letter" && <FieldPair>{date("reportDate")}{date("bridgeThrough")}</FieldPair>}
      </FormSection>
      {kind !== "system_description" && (
        <FormSection title={t("details.signatory")}>
          <FieldPair>{text("signatoryName")}{text("signatoryTitle")}</FieldPair>
        </FormSection>
      )}
    </>
  );
}
