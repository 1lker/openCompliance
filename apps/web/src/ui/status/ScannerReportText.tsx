import { useTranslation } from "react-i18next";
import { translate } from "../../i18n/controlsFrameworks";
import { COVERAGE_FORMS } from "./CoverageText";
import { formOf, StatusMark } from "./StatusMark";

/**
 * What an imported scanner result says about itself. These are the scanner's claims, kept
 * apart from the product's own check result: a reported failure is a failure to act on, not
 * a Failed badge, and its coverage and freshness take the coverage and time forms.
 */
export function ScannerVerdictText({ verdict }: { verdict: "pass" | "fail" }) {
  const { t } = useTranslation("controls-frameworks");
  return verdict === "fail"
    ? <StatusMark form="failure" label={t("scannerReportedFail")} />
    : <StatusMark form="done" label={t("scannerReportedPass")} />;
}

const SCANNER_COVERAGE = {
  complete: { get label() { return translate("coverageComplete"); }, form: COVERAGE_FORMS.covered.form },
  partial: { get label() { return translate("coveragePartial"); }, form: COVERAGE_FORMS.partial.form },
  unknown: { get label() { return translate("coverageUnknown"); }, form: COVERAGE_FORMS.not_assessed.form },
} as const;

export function ScannerCoverageText({ coverage }: { coverage: keyof typeof SCANNER_COVERAGE }) {
  const { label, form } = formOf(SCANNER_COVERAGE, coverage);
  return <StatusMark form={form} label={label} />;
}

export function ImportFreshnessText({ freshness }: { freshness: "recent" | "stale" }) {
  const { t } = useTranslation("controls-frameworks");
  return freshness === "stale"
    ? <StatusMark form="attention" label={t("freshnessAtImportStale")} />
    : <StatusMark form="plain" icon="clock" label={t("freshnessAtImportRecent")} />;
}
