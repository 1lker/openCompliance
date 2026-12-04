import { COVERAGE_FORMS } from "./CoverageText";
import { formOf, StatusMark } from "./StatusMark";

/**
 * What an imported scanner result says about itself. These are the scanner's claims, kept
 * apart from the product's own check result: a reported failure is a failure to act on, not
 * a Failed badge, and its coverage and freshness take the coverage and time forms.
 */
export function ScannerVerdictText({ verdict }: { verdict: "pass" | "fail" }) {
  return verdict === "fail"
    ? <StatusMark form="failure" label="Scanner reported: Fail" />
    : <StatusMark form="done" label="Scanner reported: Pass" />;
}

const SCANNER_COVERAGE = {
  complete: { label: "Coverage: Complete", form: COVERAGE_FORMS.covered.form },
  partial: { label: "Coverage: Partial", form: COVERAGE_FORMS.partial.form },
  unknown: { label: "Coverage: Unknown", form: COVERAGE_FORMS.not_assessed.form },
} as const;

export function ScannerCoverageText({ coverage }: { coverage: keyof typeof SCANNER_COVERAGE }) {
  const { label, form } = formOf(SCANNER_COVERAGE, coverage);
  return <StatusMark form={form} label={label} />;
}

export function ImportFreshnessText({ freshness }: { freshness: "recent" | "stale" }) {
  return freshness === "stale"
    ? <StatusMark form="attention" label="Freshness at import: Stale" />
    : <StatusMark form="plain" icon="clock" label="Freshness at import: Recent" />;
}
