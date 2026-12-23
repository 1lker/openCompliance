import { translate } from "../i18n/people";
import { providerDisplay } from "../connectors/providerDisplay";
import type { RegisterPerson } from "./transport";

export const sourceLabels: Record<RegisterPerson["source"], string> = {
  get member() { return translate("peopleList.workspaceMember"); },
  get hr_roster() { return translate("peopleList.hrRoster"); },
  get google_workspace() { return providerDisplay.google_workspace.label; },
  get okta() { return providerDisplay.okta.label; },
  get entra() { return providerDisplay.entra.label; },
  get manual() { return translate("peopleList.addedByHand"); },
};

export const roleLabels: Record<NonNullable<RegisterPerson["memberRole"]>, string> = {
  get operator() { return translate("peopleList.operator"); },
  get reviewer() { return translate("peopleList.auditor"); },
  get tester() { return translate("peopleList.tester"); },
  get participant() { return translate("peopleList.participant"); },
};
