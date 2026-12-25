import { connectorSetupGuide } from "../../connector-coverage/display";
import { i18n } from "../../i18n";
import type { SetupSteps } from "./types";

const text = i18n.getFixedT(null, "connector-setup-devices-hr");

/** A guide section a step points to for the full list it shortens. */
function guide(anchor: string, label: string) {
  return { guide: connectorSetupGuide(anchor), label };
}

/** The API-only Observer user Fleet's own CLI creates; it prints the user's token (docs/connector-setup.md, Fleet). */
const FLEET_USER = "fleetctl user create --name \"Open Compliance\" --email open-compliance@example.com \\\n  --api-only --global-role observer";

/**
 * HR systems, device management, endpoint security, training and vulnerability scanners. Each list starts with what the
 * person must already have (plan, version, admin role, a feature the provider turns on) as a step of its own.
 */
export const devicesHrSetupSteps: SetupSteps = {
  bamboohr: () => [
    { text: text("bamboohr.admin") },
    { text: text("bamboohr.user"), link: guide("credentials-scopes-and-read-only-verification", text("bamboohr.fieldsLink")) },
    { text: text("bamboohr.key") },
    { text: text("bamboohr.connect") },
  ],
  deel: () => [
    { text: text("deel.prereq") },
    { text: text("deel.token"), link: { href: "https://app.deel.com", label: "app.deel.com" } },
    { text: text("deel.preset") },
    { text: text("deel.connect") },
  ],
  personio: () => [
    { text: text("personio.admin") },
    { text: text("personio.credential") },
    { text: text("personio.scope") },
    { text: text("personio.connect") },
  ],
  hibob: () => [
    { text: text("hibob.admin") },
    { text: text("hibob.serviceUser") },
    { text: text("hibob.group") },
    { text: text("hibob.leavers") },
    { text: text("hibob.fields") },
    { text: text("hibob.connect") },
  ],
  rippling: () => [
    { text: text("rippling.owner"), link: { href: "https://app.rippling.com", label: "app.rippling.com" } },
    { text: text("rippling.token"), code: "workers.read\ndepartments.read\ndevices.read" },
    { text: text("rippling.connect") },
  ],
  knowbe4: () => [
    { text: text("knowbe4.plan") },
    { text: text("knowbe4.token") },
    { text: text("knowbe4.connect") },
    { text: text("knowbe4.roster") },
  ],
  jamf_pro: () => [
    { text: text("jamfPro.prereq") },
    { text: text("jamfPro.role") },
    { text: text("jamfPro.client") },
    { text: text("jamfPro.connect") },
  ],
  kandji: () => [
    { text: text("kandji.admin") },
    { text: text("kandji.api") },
    { text: text("kandji.token") },
    { text: text("kandji.permissions") },
    { text: text("kandji.connect") },
  ],
  fleet: () => [
    { text: text("fleet.admin") },
    { text: text("fleet.user"), code: FLEET_USER },
    { text: text("fleet.team") },
    { text: text("fleet.connect") },
  ],
  crowdstrike_falcon: () => [
    { text: text("crowdstrikeFalcon.admin") },
    { text: text("crowdstrikeFalcon.client"), link: { href: "https://falcon.crowdstrike.com", label: "falcon.crowdstrike.com" } },
    { text: text("crowdstrikeFalcon.scopes"), link: guide("create-the-api-client", text("crowdstrikeFalcon.scopesLink")) },
    { text: text("crowdstrikeFalcon.connect") },
  ],
  sentinelone: () => [
    { text: text("sentinelone.admin") },
    { text: text("sentinelone.user") },
    { text: text("sentinelone.connect") },
    { text: text("sentinelone.renew") },
  ],
  sophos_central: () => [
    { text: text("sophosCentral.admin") },
    { text: text("sophosCentral.credential"), link: { href: "https://central.sophos.com", label: "central.sophos.com" } },
    { text: text("sophosCentral.connect") },
    { text: text("sophosCentral.renew") },
  ],
  qualys_vmdr: () => [
    { text: text("qualysVmdr.admin") },
    { text: text("qualysVmdr.user") },
    { text: text("qualysVmdr.password"), link: { href: "https://docs.qualys.com/en/vm/qweb-all-api/mergedProjects/qapi-user/users/user_registration.htm", label: text("qualysVmdr.registration") } },
    { text: text("qualysVmdr.connect") },
  ],
  tenable_vm: () => [
    { text: text("tenableVm.admin") },
    { text: text("tenableVm.user"), link: guide("narrowest-read-only-role-and-permissions", text("tenableVm.userLink")) },
    { text: text("tenableVm.govCloud"), link: { href: "https://developer.tenable.com/reference/export-assets-v2", label: text("tenableVm.govCloudLink") } },
    { text: text("tenableVm.keys"), link: { href: "https://cloud.tenable.com", label: "cloud.tenable.com" } },
    { text: text("tenableVm.connect") },
  ],
  snyk: () => [
    { text: text("snyk.plan") },
    { text: text("snyk.account"), link: { href: "https://app.snyk.io", label: "app.snyk.io" } },
    { text: text("snyk.connect") },
  ],
};
