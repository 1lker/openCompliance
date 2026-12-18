import { cloudSetupSteps } from "./cloud";
import { devicesHrSetupSteps } from "./devices-hr";
import { identitySetupSteps } from "./identity";
import type { SetupSteps } from "./types";
import { workToolsSetupSteps } from "./work-tools";

export type { SetupStep, SetupSteps } from "./types";

/**
 * The steps each connector's provider asks for before its Connect form can be filled in: what to create, which
 * roles, scopes or APIs it needs, and where each value of the form is copied from. Every fact is checked against the
 * connector's code and docs/connector-setup.md; a connector without steps keeps only its setup guide links. One file
 * per group of providers, so the groups can change apart.
 */
export const SETUP_STEPS: SetupSteps = {
  ...cloudSetupSteps,
  ...identitySetupSteps,
  ...workToolsSetupSteps,
  ...devicesHrSetupSteps,
};
