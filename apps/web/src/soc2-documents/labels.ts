import { translate } from "../i18n/soc2Documents";
import type { Soc2DocumentKind, Soc2ReportType } from "./transport";

export const kindLabels: Record<Soc2DocumentKind, string> = {
  get system_description() { return translate("kind.systemDescription"); },
  get management_assertion() { return translate("kind.managementAssertion"); },
  get bridge_letter() { return translate("kind.bridgeLetter"); },
};

export const kindHints: Record<Soc2DocumentKind, string> = {
  get system_description() { return translate("kindHint.systemDescription"); },
  get management_assertion() { return translate("kindHint.managementAssertion"); },
  get bridge_letter() { return translate("kindHint.bridgeLetter"); },
};

export const reportTypeLabels: Record<Soc2ReportType, string> = {
  get type1() { return translate("reportType.type1"); },
  get type2() { return translate("reportType.type2"); },
};
