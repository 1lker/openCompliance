import { connectorSetupGuide } from "../../connector-coverage/display";
import { i18n } from "../../i18n";
import { providerDisplay } from "../providerDisplay";
import type { ConnectorProvider } from "../transport";
import type { SetupStep, SetupSteps } from "./types";

const text = i18n.getFixedT(null, "connector-setup-identity");

/**
 * The last steps: the Connect button above the form, named as it reads in the current language, and, for a connector
 * whose page asks for one more step after saving, that page's own button (`pageButton`, an evidence-connectors key).
 */
function connectStep(provider: ConnectorProvider, key: string, pageButton?: string): SetupStep {
  return {
    text: text(key, {
      button: i18n.t("evidence-connectors:connectors.connect", { name: providerDisplay[provider].label }),
      ...(pageButton ? { pageButton: i18n.t(`evidence-connectors:${pageButton}`) } : {}),
    }),
  };
}

/** The setup guide section a step points to, under the shared "Open setup guide" label. */
function guideLink(anchor: string): SetupStep["link"] {
  return { href: connectorSetupGuide(anchor).site, label: i18n.t("evidence-connectors:setupSteps.openSetupGuide") };
}

/**
 * The APIs the Google Workspace connector calls: Admin SDK, Cloud Identity, Chrome Policy and Chrome Management for
 * the OAuth reads, and Alert Center for the optional alert triage test (google-workspace crate, alert_center.rs).
 */
const GOOGLE_WORKSPACE_API_IDS = "admin.googleapis.com,cloudidentity.googleapis.com,chromepolicy.googleapis.com,chromemanagement.googleapis.com,alertcenter.googleapis.com";
const GOOGLE_WORKSPACE_APIS = `gcloud services enable ${GOOGLE_WORKSPACE_API_IDS.split(",").join(" ")} --project PROJECT_ID`;

/** The nine read-only scopes the consent asks for (SCOPES in the google-workspace crate). */
const GOOGLE_WORKSPACE_SCOPES = [
  "https://www.googleapis.com/auth/admin.directory.user.readonly",
  "https://www.googleapis.com/auth/admin.directory.rolemanagement.readonly",
  "https://www.googleapis.com/auth/admin.directory.group.member.readonly",
  "https://www.googleapis.com/auth/cloud-identity.policies.readonly",
  "https://www.googleapis.com/auth/admin.directory.orgunit.readonly",
  "https://www.googleapis.com/auth/chrome.management.policy.readonly",
  "https://www.googleapis.com/auth/admin.directory.device.chromeos.readonly",
  "https://www.googleapis.com/auth/admin.directory.device.mobile.readonly",
  "https://www.googleapis.com/auth/chrome.management.reports.readonly",
].join("\n");

/** Microsoft Graph application permissions the administrator MFA check needs (entra crate rules.rs). */
const ENTRA_PERMISSIONS = "RoleManagement.Read.Directory\nGroupMember.ReadBasic.All\nUser.Read.All\nAuditLog.Read.All\nPolicy.Read.All";
const INTUNE_PERMISSIONS = "DeviceManagementManagedDevices.Read.All\nDeviceManagementConfiguration.Read.All";
const DEFENDER_PERMISSIONS = "WindowsDefenderATP: Machine.Read.All, Vulnerability.Read.All\nMicrosoft Graph: SecurityAlert.Read.All, SecurityIncident.Read.All";
const OKTA_SCOPES = "okta.users.read\nokta.roles.read\nokta.groups.read\nokta.policies.read";
const AUTH0_SCOPES = "read:mfa_policies\nread:guardian_factors";

const ENTRA_ADMIN_CENTER = "https://entra.microsoft.com";

/** The app registration steps Entra ID, Intune and Defender for Endpoint share: register, permissions, secret, connect. */
function microsoftSteps(provider: ConnectorProvider, key: "entra" | "intune" | "defender", permissions: string, anchor: string): SetupStep[] {
  return [
    {
      title: text("headings.register"),
      text: text(`${key}.register`),
      link: { href: ENTRA_ADMIN_CENTER, label: text("microsoft.openAdminCenter") },
    },
    {
      title: text("headings.add"),
      text: text(`${key}.permissions`),
      codeTitle: text("headings.permissions"),
      code: permissions,
      link: guideLink(anchor),
    },
    { title: text("headings.consent"), text: text("microsoft.consent") },
    { title: text("headings.credential"), text: text("microsoft.secret") },
    { title: text("headings.connect"), ...connectStep(provider, `${key}.connect`) },
  ];
}

/** Identity, sign-in and Microsoft 365 providers. */
export const identitySetupSteps: SetupSteps = {
  google_workspace: () => [
    {
      text: text("googleWorkspace.apis"),
      code: GOOGLE_WORKSPACE_APIS,
      link: { href: `https://console.cloud.google.com/flows/enableapi?apiid=${GOOGLE_WORKSPACE_API_IDS}`, label: text("googleWorkspace.enableApis") },
    },
    {
      text: text("googleWorkspace.consentScreen"),
      code: GOOGLE_WORKSPACE_SCOPES,
      link: { href: "https://console.cloud.google.com/auth/branding", label: text("googleWorkspace.openAuthPlatform") },
    },
    {
      text: text("googleWorkspace.client"),
      link: { href: "https://console.cloud.google.com/auth/clients", label: text("googleWorkspace.openClients") },
    },
    {
      text: text("googleWorkspace.customerId"),
      link: { href: "https://admin.google.com", label: text("googleWorkspace.openAdminConsole") },
    },
    connectStep("google_workspace", "googleWorkspace.connect", "providers.googleWorkspace.connectGoogleWorkspace"),
  ],
  entra: () => microsoftSteps("entra", "entra", ENTRA_PERMISSIONS, "microsoft-entra-id-permissions"),
  intune: () => microsoftSteps("intune", "intune", INTUNE_PERMISSIONS, "microsoft-intune-permissions"),
  microsoft_defender_endpoint: () => microsoftSteps("microsoft_defender_endpoint", "defender", DEFENDER_PERMISSIONS, "create-the-app-registration-1"),
  okta: () => [
    { title: text("headings.create"), text: text("okta.app"), link: guideLink("create-the-api-service-app") },
    { title: text("headings.key"), text: text("okta.key") },
    { title: text("headings.read"), text: text("okta.scopes"), codeTitle: text("headings.permissions"), code: OKTA_SCOPES },
    { title: text("headings.roles"), text: text("okta.roles") },
    { title: text("headings.connect"), ...connectStep("okta", "okta.connect") },
  ],
  auth0: () => [
    {
      text: text("auth0.app"),
      link: { href: "https://manage.auth0.com/#/applications", label: text("auth0.openDashboard") },
    },
    { text: text("auth0.scopes"), code: AUTH0_SCOPES },
    { text: text("auth0.values") },
    connectStep("auth0", "auth0.connect"),
  ],
  jumpcloud: () => [
    {
      text: text("jumpcloud.admin"),
      link: { href: "https://console.jumpcloud.com", label: text("jumpcloud.openAdminPortal") },
    },
    { text: text("jumpcloud.key") },
    connectStep("jumpcloud", "jumpcloud.connect"),
    connectStep("jumpcloud", "jumpcloud.finish", "providers.jumpcloud.connectJumpCloud"),
  ],
  onepassword: () => [
    {
      text: text("onepassword.app"),
      link: { href: "https://start.1password.com/signin", label: text("onepassword.openAdminConsole") },
    },
    { text: text("onepassword.values") },
    connectStep("onepassword", "onepassword.connect"),
  ],
  tailscale: () => [
    {
      text: text("tailscale.tailnet"),
      link: { href: "https://console.tailscale.com/admin/settings/general", label: text("tailscale.openGeneral") },
    },
    {
      text: text("tailscale.credential"),
      link: { href: "https://console.tailscale.com/admin/settings/trust-credentials", label: text("tailscale.openTrustCredentials") },
    },
    connectStep("tailscale", "tailscale.connect"),
  ],
};
