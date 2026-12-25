import { i18n } from "../../i18n";

/** Options in the order of their labels, as a list of countries or currencies is searched. */
function named(codes: readonly string[], type: "region" | "currency", label: (name: string, code: string) => string) {
  const names = new Intl.DisplayNames([i18n.language], { type });
  return codes
    .map((code) => ({ value: code, label: label(names.of(code) ?? code, code) }))
    .sort((left, right) => left.label.localeCompare(right.label, i18n.language));
}

export function countryName(code: string): string {
  return new Intl.DisplayNames([i18n.language], { type: "region" }).of(code) ?? code;
}

export function countryNames(codes: readonly string[]): string {
  return new Intl.ListFormat(i18n.language, { type: "conjunction" }).format(codes.map(countryName));
}

export const countryChoices = (codes: readonly string[]) => named(codes, "region", (name) => name);

/** Every currency the browser knows, and the one already recorded. */
export function currencyChoices(recorded: string | null | undefined) {
  const codes = new Set(Intl.supportedValuesOf("currency"));
  if (recorded) codes.add(recorded);
  return named([...codes], "currency", (name, code) => `${code} · ${name}`);
}
