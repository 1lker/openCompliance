import { expect, test, type Page } from "@playwright/test";
import type { WorkspaceAccess } from "../src/api";
import { providerDisplay } from "../src/connectors/providerDisplay";
import type { ConnectorProvider } from "../src/connectors/transport";
import { viewPaths } from "../src/routes/paths";
import { expectNotSetUp } from "./support/notSetUp";

const operator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;

async function mockOperatorBase(page: Page) {
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: false } }));
  await page.route("**/api/session", (route) => route.fulfill({ json: operator }));
  await page.route("**/api/example/roster", (route) => route.fulfill({ status: 404, json: { error: "not_found" } }));
  await page.route(/\/api\/test-catalog(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, entries: [], unknown: [] },
  }));
}

async function mockSetupCheckWithUnsignedHandoff(page: Page) {
  await mockOperatorBase(page);
  await page.route(/\/api\/workspace\/setup-check(?:\?|$)/, (route) => route.fulfill({
    json: {
      access: operator,
      checkedAt: "2026-12-03T09:30:00Z",
      ready: true,
      probes: [
        { id: "oidc_discovery", status: "ok", code: "issuer_discovered" },
        { id: "active_operator", status: "ok", code: "operator_present" },
      ],
      nextStep: "open_evidence",
    },
  }));
  await page.route(/\/api\/handoff-signing-keys(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, configured: false, keys: [], nextAfter: null },
  }));
  await page.route("**/api/installation/identity", (route) => route.fulfill({
    json: { access: operator, identity: { mode: "production", collectionPaused: false } },
  }));
  await page.route(/\/api\/recovery\/drills(?:\?|$)/, (route) => route.fulfill({
    json: { access: operator, drills: [], nextBefore: null },
  }));
}

const notSetUpConnectors: ReadonlyArray<{
  name: string;
  path: string;
  apiPath: string;
  inSetupCheck?: boolean;
  payload: Record<string, unknown>;
}> = [
  {
    name: "AWS",
    path: viewPaths.aws,
    apiPath: "**/api/connectors/aws",
    payload: {
      access: operator, configured: false, accountId: null, roleName: null, regions: [], health: "not_configured",
      disconnected: false, running: false, schedule: null, latestRun: null,
      tests: [{ ruleId: "aws-root-mfa", title: "The root user has MFA", statement: "The root user has MFA.", latest: null }],
    },
  },
  {
    name: "Azure",
    path: viewPaths.azure,
    apiPath: "**/api/connectors/azure",
    payload: {
      access: operator, configured: false,
      tests: [{ ruleId: "azure-defender-plans-enabled", title: "Defender plans are on" }],
      tenantId: null, subscriptions: [], clientId: null, credentialSource: null, schedule: null,
      health: "not_configured", disconnected: false, lastRun: null, nextRunAt: null, results: [],
    },
  },
  {
    name: "Google Cloud",
    path: viewPaths["google-cloud"],
    apiPath: "**/api/connectors/google-cloud",
    payload: {
      access: operator, configured: false,
      tests: [{ ruleId: "google-cloud.bucket-not-public", title: "No Cloud Storage bucket is open to the public" }],
      scopeKind: null, scope: [], serviceAccount: null, credentialSource: null, schedule: null,
      health: "not_configured", lastRun: null, projects: [], disconnected: false,
    },
  },
  {
    name: "Microsoft Entra ID",
    path: viewPaths.entra,
    apiPath: "**/api/connectors/entra",
    payload: {
      access: operator, configured: false,
      test: { ruleId: "microsoft-entra-id-admin-mfa", title: "Administrator MFA" },
      permissions: [], registrationLagHours: 36, tenantId: null, clientId: null, credentialSource: null,
      selectedAccounts: 0, roster: [], schedule: null, health: "not_configured", disconnected: false,
      lastRun: null, nextRunAt: null, result: null,
    },
  },
  {
    name: "Okta",
    path: viewPaths.okta,
    apiPath: "**/api/connectors/okta",
    payload: {
      access: operator, configured: false, org: null, health: "not_configured", disconnected: false,
      schedule: null, nextRunAt: null, running: false, scopes: [], latestRun: null, roster: [],
    },
  },
  {
    name: "Rippling",
    path: viewPaths.rippling,
    apiPath: "**/api/connectors/rippling",
    payload: {
      access: operator, configured: false, health: "not_configured", disconnected: false,
      schedule: null, nextRunAt: null, running: false, scopes: [],
      parameters: { platforms: null, maxDaysSinceMdmSync: null }, latestRun: null, roster: null,
    },
  },
  {
    name: "JumpCloud",
    path: viewPaths.jumpcloud,
    apiPath: "**/api/connectors/jumpcloud",
    payload: {
      configured: false, region: null, health: "not_configured", disconnected: false,
      scopes: [], connection: null, latestRun: null,
    },
  },
  {
    name: "Supabase",
    path: viewPaths.supabase,
    apiPath: "**/api/connectors/supabase",
    payload: {
      access: operator, configured: false, target: null, health: "not_configured", disconnected: false,
      schedule: null, nextRunAt: null, running: false, permissions: [], latestRun: null,
    },
  },
  {
    name: "Vercel",
    path: viewPaths.vercel,
    apiPath: "**/api/connectors/vercel",
    payload: {
      access: operator, configured: false, target: null, health: "not_configured", disconnected: false,
      schedule: null, nextRunAt: null, running: false, permissions: [], latestRun: null,
    },
  },
  {
    name: "Cloudflare",
    path: viewPaths.cloudflare,
    apiPath: "**/api/connectors/cloudflare",
    payload: {
      access: operator, configured: false, target: null, health: "not_configured", disconnected: false,
      schedule: null, nextRunAt: null, running: false, permissions: [], latestRun: null,
    },
  },
  {
    name: "Netlify",
    path: viewPaths.netlify,
    apiPath: "**/api/connectors/netlify",
    payload: {
      access: operator, configured: false, target: null, health: "not_configured", disconnected: false,
      schedule: null, nextRunAt: null, running: false,
      readOnlyWarning: "Netlify does not offer a read-only token.",
      permissions: [], latestRun: null,
    },
  },
  {
    name: "Microsoft Intune",
    path: viewPaths.intune,
    apiPath: "**/api/connectors/intune",
    payload: {
      access: operator, configured: false, tenantId: null, clientId: null, credentialSource: null,
      health: "not_configured", disconnected: false, schedule: null, nextRunAt: null, running: false,
      tests: [
        { ruleId: "microsoft-intune.disk-encryption", title: "Disk encryption on Intune managed devices", permissions: ["DeviceManagementManagedDevices.Read.All"] },
        { ruleId: "microsoft-intune.antimalware-policy", title: "Anti-malware compliance policy on Intune Windows devices", permissions: ["DeviceManagementManagedDevices.Read.All", "DeviceManagementConfiguration.Read.All"] },
        { ruleId: "microsoft-intune.defender-protection-state", title: "Microsoft Defender protection state on Intune Windows devices", permissions: ["DeviceManagementManagedDevices.Read.All"] },
      ],
      permissions: [
        { permission: "DeviceManagementManagedDevices.Read.All", unlocks: "Managed devices, disk encryption state and Windows Defender protection state", licence: "Microsoft Intune", granted: null },
        { permission: "DeviceManagementConfiguration.Read.All", unlocks: "Compliance policies and per-device compliance states", licence: "Microsoft Intune", granted: null },
      ],
      parameters: {
        diskEncryption: { excludedDeviceIds: [], includedOwnerTypes: null, includedPlatforms: null, maxDaysSinceLastSync: null },
        antimalwarePolicy: { excludedDeviceIds: [], includedOwnerTypes: null, maxDaysSinceLastSync: null, selectedCompliancePolicyIds: null },
        defenderProtectionState: { excludedDeviceIds: [], includedOwnerTypes: null, maxDaysSinceLastSync: null },
      },
      latestRun: null,
    },
  },
  {
    name: "Jamf Pro",
    path: viewPaths["jamf-pro"],
    apiPath: "**/api/connectors/jamf-pro",
    payload: {
      access: operator, configured: false, serverHost: null, health: "not_configured", healthReason: null,
      disconnected: false, schedule: null, nextRunAt: null, running: false,
      privileges: [{ privilege: "Read Computers", purpose: "Managed Mac inventory, FileVault status and installed applications.", granted: null }],
      filevaultParameters: { excludedComputerGroupIds: [], maxDaysSinceInventoryReport: null },
      antimalwareParameters: { approvedApplications: null, excludedComputerGroupIds: [], maxDaysSinceInventoryReport: null },
      latestRun: null,
    },
  },
  {
    name: "Kandji (Iru)",
    path: viewPaths.kandji,
    apiPath: "**/api/connectors/kandji",
    payload: {
      access: operator, configured: false, apiHost: null, health: "not_configured", healthReason: null,
      disconnected: false, schedule: null, nextRunAt: null, running: false,
      permissions: [
        { permission: "Device information", purpose: "Read managed device inventory.", granted: null },
        { permission: "FileVault", purpose: "Read macOS FileVault encryption and escrow status.", granted: null },
      ],
      parameters: { excludedBlueprintIds: [], maxDaysSinceLastCheckin: null },
      latestRun: null,
    },
  },
  {
    name: "CrowdStrike Falcon",
    path: viewPaths["crowdstrike-falcon"],
    apiPath: "**/api/connectors/crowdstrike-falcon",
    payload: {
      access: operator, configured: false, baseUrl: null, health: "not_configured", disconnected: false,
      schedule: null, nextRunAt: null, running: false,
      scopes: [{ scope: "Hosts: READ", purpose: "List every host in the Falcon tenant with its serial number, hostname, agent version and last_seen timestamp.", granted: null }],
      parameters: { maxDaysSinceLastSeen: null, maxComputersWithoutSerial: null, excludedSerialNumbers: null },
      latestRun: null,
    },
  },
  {
    name: "Microsoft Defender for Endpoint",
    path: viewPaths["microsoft-defender-endpoint"],
    apiPath: "**/api/connectors/microsoft-defender-endpoint",
    payload: {
      access: operator, configured: false, tenantId: null, clientId: null, credentialSource: null,
      health: "not_configured", disconnected: false, schedule: null, nextRunAt: null, running: false,
      permissions: [{ permission: "Machine.Read.All", purpose: "List every Defender for Endpoint machine with its onboarding state, health status, Entra device ID and lastSeen timestamp.", optional: false, granted: null }],
      settings: { maxDaysSinceLastSeen: 7, excludedDeviceNames: null },
      latestRun: null,
    },
  },
  {
    name: "Datadog",
    path: viewPaths.datadog,
    apiPath: "**/api/connectors/datadog",
    payload: {
      access: operator, configured: false, site: null, health: "not_configured", disconnected: false,
      schedule: null, nextRunAt: null, running: false,
      permissions: [
        { permission: "logs_read_config", purpose: "Read log index names, filters, Standard and Flex Logs retention days, and daily rate-limit status without reading raw log contents.", granted: null },
        { permission: "logs_read_archives", purpose: "Read configured log archive destinations (S3, Azure Blob, GCS), queries, and archive delivery health state (WORKING, FAILING, UNKNOWN).", granted: null },
        { permission: "security_monitoring_rules_read", purpose: "List Cloud SIEM security detection rules, enabled states, rule types, and case severities.", granted: null },
        { permission: "monitors_read", purpose: "List Datadog alerting monitors (including log, audit, and event alert monitors), active/muted status, and overall alert state.", granted: null },
      ],
      parameters: { minLogRetentionDays: null },
      latestRun: null,
    },
  },
  {
    name: "KnowBe4",
    path: viewPaths.knowbe4,
    apiPath: "**/api/connectors/knowbe4",
    payload: {
      access: operator, configured: false, baseUrl: null, regionLabel: null,
      health: "not_configured", disconnected: false, schedule: null, nextRunAt: null, running: false,
      scopes: [
        { scope: "GET /v1/account", purpose: "Read KnowBe4 console metadata and subscription plan tier.", granted: null },
        { scope: "GET /v1/users", purpose: "List active and archived KnowBe4 users to match against HR work emails.", granted: null },
        { scope: "GET /v1/training/campaigns", purpose: "List training campaigns so cancelled campaigns are excluded.", granted: null },
        { scope: "GET /v1/training/enrollments", purpose: "List non-archived user training enrolments and completion timestamps.", granted: null },
      ],
      parameters: { trainingWindowDays: null, onboardingGraceDays: null, excludedEmails: null },
      latestRun: null,
    },
  },
  {
    name: "1Password",
    path: viewPaths.onepassword,
    apiPath: "**/api/connectors/onepassword",
    payload: {
      access: operator, configured: false, accountId: null, baseUrl: null, health: "not_configured", disconnected: false,
      schedule: null, nextRunAt: null, running: false,
      scopes: [
        {
          scope: "users.view",
          purpose: "List active and suspended 1Password users to match active workforce enrolment and confirm leaver suspension against the HR people roster.",
          granted: null,
        },
        {
          scope: "audit-events.view",
          purpose: "Read 1Password audit events (120-day lookback) for per-person MFA and sign-in event metadata; no vault item contents or secrets are read or stored.",
          granted: null,
        },
      ],
      parameters: { leaverGraceDays: null, approvedUnmatchedAccounts: null },
      mfaParameters: { ssoEnforced: null },
      latestRun: null,
    },
  },
  {
    name: "PagerDuty",
    path: viewPaths.pagerduty,
    apiPath: "**/api/connectors/pagerduty",
    payload: {
      access: operator, configured: false, region: null, subdomain: null, authMode: null, targetId: null,
      credentialSource: null, health: "not_configured", healthReason: null, disconnected: false,
      schedule: null, nextRunAt: null, running: false,
      scopes: [
        { scope: "services.read", purpose: "List PagerDuty services and their assigned escalation policies.", granted: null, state: "unchecked", planGated: false },
        { scope: "escalation_policies.read", purpose: "Read escalation policies to verify each active service targets an on-call schedule.", granted: null, state: "unchecked", planGated: false },
        { scope: "schedules.read", purpose: "Read on-call schedules referenced by escalation policies.", granted: null, state: "unchecked", planGated: false },
        { scope: "oncalls.read", purpose: "Verify an active on-call responder is currently on call for each service schedule.", granted: null, state: "unchecked", planGated: false },
        { scope: "users.read", purpose: "Resolve responder names and details for active on-call assignments.", granted: null, state: "unchecked", planGated: false },
        { scope: "incidents.read", purpose: "List incidents and overview log entries to verify acknowledgement and resolution times.", granted: null, state: "unchecked", planGated: false },
        { scope: "incident_reviews.read", purpose: "Read post-incident reviews and follow-up action items for resolved major incidents.", granted: null, state: "unchecked", planGated: true },
        { scope: "audit_records.read", purpose: "Optional scope to check whether the PagerDuty account audit trail API is available on this plan.", granted: null, state: "unchecked", planGated: true },
      ],
      parameters: { incidentLookbackDays: 30, reviewLookbackDays: 30, majorIncidentPriorities: null },
      latestRun: null,
    },
  },
  {
    name: "BambooHR",
    path: viewPaths.bamboohr,
    apiPath: "**/api/connectors/bamboohr",
    payload: {
      access: operator, configured: false, subdomain: null, credentialSource: null,
      health: "not_configured", disconnected: false, schedule: null, nextRunAt: null, running: false,
      scopes: [{ scope: "employee", purpose: "Required today: read employee roster fields.", granted: null }],
      latestRun: null, roster: null,
    },
  },
  {
    name: "Deel",
    path: viewPaths.deel,
    apiPath: "**/api/connectors/deel",
    payload: {
      access: operator, configured: false,
      health: "not_configured", disconnected: false, schedule: null, nextRunAt: null, running: false,
      scopes: [{ scope: "people:read", purpose: "Required today: lists people in the organization.", granted: null }],
      latestRun: null, roster: null,
    },
  },
  {
    name: "Jira Cloud",
    path: viewPaths.jira,
    apiPath: "**/api/connectors/jira",
    payload: {
      access: operator, configured: false, cloudId: null, siteUrl: null, authMode: null,
      health: "not_configured", disconnected: false, schedule: null, nextRunAt: null, running: false,
      scopes: [
        { scope: "read:jira-work", purpose: "Search issues in configured projects, read status transition history, and read linked pull requests.", granted: null },
        { scope: "read:servicedesk-request", purpose: "Read Jira Service Management approval records, decisions, approvers, and completion timestamps.", granted: null },
        { scope: "read:jira-user", purpose: "Read requester and approver account identities on issues, changelogs, and approval records to verify separation of duties.", granted: null },
      ],
      parameters: { projectKeys: null, issueTypes: null, approvedStatuses: null, implementedStatuses: null, lookbackDays: null, emergencyLabel: null, retrospectiveApprovalDays: null },
      accessRequestParameters: { projectKeys: null, issueTypes: null, approvedStatuses: null, grantedStatuses: null, lookbackDays: null },
      latestRun: null,
    },
  },
  {
    name: "Linear",
    path: viewPaths.linear,
    apiPath: "**/api/connectors/linear",
    payload: {
      access: operator, configured: false, organization: null,
      authMode: null, credentialSource: null,
      health: "not_configured", disconnected: false, schedule: null, nextRunAt: null, running: false,
      scopes: [
        { scope: "read", purpose: "Read-only GraphQL access to workspace identity, accessible teams, issues in configured teams, workflow state transitions, and pull-request attachments.", granted: null },
      ],
      parameters: { teamKeys: null, ticketLabels: null, approvedStates: null, implementedStates: null, lookbackDays: null, emergencyLabel: null, retrospectiveApprovalDays: null },
      accessRequestParameters: { teamKeys: null, ticketLabels: null, approvedStates: null, grantedStates: null, lookbackDays: null },
      latestRun: null,
    },
  },
  {
    name: "Snyk",
    path: viewPaths.snyk,
    apiPath: "**/api/connectors/snyk",
    payload: {
      access: operator, configured: false, region: null, orgId: null, scopeId: null, credentialSource: null,
      health: "not_configured", healthReason: null, healthCoverageReason: null, disconnected: false,
      schedule: null, nextRunAt: null, running: false,
      permissions: [
        { permission: "View Organization (org.read)", purpose: "List accessible Snyk organizations or read the configured pinned organization.", granted: null },
        { permission: "View Projects (org.project.read)", purpose: "List imported repository targets and active project scan timestamps.", granted: null },
        { permission: "View Project history (org.project.snapshot.read)", purpose: "List open project vulnerability findings and Snyk ignore records.", granted: null },
      ],
      parameters: {
        scanWindowDays: null, slaScanWindowDays: null, criticalDays: null, highDays: null,
        inScopeRepositories: [], slaInScopeRepositories: [],
      },
      latestRun: null,
    },
  },
  {
    name: "Slack",
    path: viewPaths.slack,
    apiPath: "**/api/connectors/slack",
    inSetupCheck: false,
    payload: {
      configured: false, installMethod: "oauth", requiredScopes: ["users:read"], connection: null, latestRun: null,
      health: "not_configured", enterpriseInstallOffered: false,
    },
  },
  {
    name: "Heroku",
    path: viewPaths.heroku,
    apiPath: "**/api/connectors/heroku",
    payload: {
      access: operator, configured: false, hasTokenFile: false, disconnected: false, health: "not_configured",
      scopes: [], connection: null, schedule: null, nextRunAt: null, running: false, latestRun: null,
    },
  },
  {
    name: "Render",
    path: viewPaths.render,
    apiPath: "**/api/connectors/render",
    payload: {
      access: operator, configured: false, hasTokenFile: false, secretReference: null, health: "not_configured",
      disconnected: false, connection: null, schedule: null, nextRunAt: null, running: false, scopes: [], latestRun: null,
    },
  },
  {
    name: "DigitalOcean",
    path: viewPaths.digitalocean,
    apiPath: "**/api/connectors/digitalocean",
    payload: {
      access: operator, configured: false, hasTokenFile: false, secretReference: null, health: "not_configured",
      disconnected: false, connection: null, schedule: null, nextRunAt: null, running: false, scopes: [], latestRun: null,
    },
  },
  {
    name: "MongoDB Atlas",
    path: viewPaths["mongodb-atlas"],
    apiPath: "**/api/connectors/mongodb-atlas",
    payload: {
      access: operator, configured: false, defaultOrgId: null, hasSecretFile: false, secretReference: "",
      health: "not_configured", disconnected: false, connection: null, schedule: null, nextRunAt: null, running: false,
      permissions: [], latestRun: null,
    },
  },
  {
    name: "Azure DevOps",
    path: viewPaths["azure-devops"],
    apiPath: "**/api/connectors/azure-devops",
    payload: {
      access: operator, configured: false, configuredAuthKind: null, connection: null, health: "not_configured",
      scopes: [], tests: [], repositories: [], notCovered: [], latestRun: null,
    },
  },
  {
    name: "Bitbucket Cloud",
    path: viewPaths.bitbucket,
    apiPath: "**/api/connectors/bitbucket",
    payload: {
      access: operator, configured: false, encryptionConfigured: false, requiredScopes: [], connection: null,
      repositories: [], notCovered: [], retrospectiveApprovals: [], manualEvidence: [], latestRun: null,
      health: "not_configured",
    },
  },
  {
    name: "GitLab",
    path: viewPaths.gitlab,
    apiPath: "**/api/connectors/gitlab",
    payload: {
      access: operator, configured: false, connected: false, requiredScopes: ["read_api"], connection: null,
      projects: [], latestRun: null, health: "not_configured", healthReason: null,
    },
  },
];

test("Audits never links back to Workspace from a not-set-up capability", async ({ page }) => {
  await mockSetupCheckWithUnsignedHandoff(page);

  await page.goto("/settings/workspace?section=audits");
  await expect(page.getByRole("heading", { name: "Audits", level: 1 })).toBeVisible();
  await expect(page.getByRole("heading", { level: 1 })).toHaveCount(1);

  const signing = page.getByRole("region", { name: "Audit handoff signing" });
  const group = signing.getByRole("group", { name: "Audit handoff signing" });
  await expectNotSetUp(group, { isOperator: true, onSetupCheck: true });
  await expect(group.locator('a[href="/settings/workspace?section=server-health"]')).toHaveCount(0);
  await expect(group.getByRole("link", { name: /Workspace settings|Setup check/i })).toHaveCount(0);
  await expect(group.getByRole("link", { name: "Open setup guide" })).toHaveAttribute("href", /\/docs\/offline-verification\.md#[a-z0-9-]+$/);
  await expect(group).not.toContainText("OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE");
  await expect(group).not.toContainText(/\b[A-Z][A-Z0-9]*(?:_[A-Z0-9]+){2,}\b/);
});

for (const connector of notSetUpConnectors) {
  test(`${connector.name} not-set-up state is labelled by the page heading and does not repeat the title`, async ({ page }) => {
    await mockOperatorBase(page);
    await page.route(connector.apiPath, (route) => route.fulfill({ json: connector.payload }));

    await page.goto(connector.path);
    const heading = page.getByRole("heading", { name: connector.name, exact: true, level: 1 });
    await expect(heading).toBeVisible();
    await expect(page.getByRole("heading", { level: 1 })).toHaveCount(1);
    const headingId = await heading.getAttribute("id");
    expect(headingId, `${connector.name} page h1 carries an id`).toBeTruthy();

    const group = page.getByRole("group", { name: connector.name, exact: true });
    await expectNotSetUp(group, { isOperator: true, inSetupCheck: connector.inSetupCheck });
    await expect(group).toHaveAttribute("aria-labelledby", headingId!);
    await expect(group.getByRole("heading")).toHaveCount(0);
    await expect(group.getByText(connector.name, { exact: true })).toHaveCount(0);
    if (connector.name === "Snyk") {
      await expect(page.getByRole("region", { name: "Access" })).toHaveCount(0);
    }
  });
}

/** The setup guide section of the provider a not-set-up entry opens, found by the name the page shows. */
function guideSectionFor(name: string): string {
  const entry = Object.entries(providerDisplay).find(([, display]) => display.label === name);
  if (!entry) throw new Error(`No provider is named ${name}`);
  const anchor = providerDisplay[entry[0] as ConnectorProvider].setup.guideAnchor;
  return `https://github.com/1lker/openCompliance/blob/main/docs/connector-setup.md#${anchor}`;
}

test("every unconnected connection page sends an operator to its own setup guide section, never to Workspace settings", async ({ page }) => {
  await mockOperatorBase(page);
  for (const connector of notSetUpConnectors) {
    await page.route(connector.apiPath, (route) => route.fulfill({ json: connector.payload }));
    await page.goto(connector.path);
    const group = page.getByRole("group", { name: connector.name, exact: true });
    await expect(group, connector.name).toBeVisible();
    await expect(group.getByRole("link", { name: "Open setup guide" }), connector.name)
      .toHaveAttribute("href", guideSectionFor(connector.name));
    await expect(group.getByRole("link", { name: "Open Workspace settings" }), connector.name).toHaveCount(0);
    await page.unroute(connector.apiPath);
  }
});

for (const connectorName of ["AWS", "BambooHR", "Microsoft Defender for Endpoint"] as const) {
  const connector = notSetUpConnectors.find((entry) => entry.name === connectorName)!;
  test(`${connector.name} keeps the permissions it needs on the unconnected page, folded until asked for`, async ({ page }) => {
    await mockOperatorBase(page);
    await page.route(connector.apiPath, (route) => route.fulfill({ json: connector.payload }));
    await page.goto(connector.path);
    await expect(page.getByRole("group", { name: connector.name, exact: true })).toBeVisible();

    const fold = page.getByRole("button", { name: "Permissions it needs" });
    await expect(fold).toHaveAttribute("aria-expanded", "false");
    const regions = page.getByRole("main").getByRole("region").filter({ visible: true });
    const before = await regions.count();
    await fold.click();
    await expect(fold).toHaveAttribute("aria-expanded", "true");
    await expect.poll(() => regions.count(), connector.name).toBeGreaterThan(before);
  });
}

for (const connectorName of ["Azure DevOps", "Bitbucket Cloud", "AWS"] as const) {
  const connector = notSetUpConnectors.find((entry) => entry.name === connectorName)!;
  test(`${connector.name} keeps the same page heading id from loading skeleton to not-set-up state`, async ({ page }) => {
    await mockOperatorBase(page);
    let markRequested!: () => void;
    const requested = new Promise<void>((resolve) => {
      markRequested = resolve;
    });
    let release!: () => void;
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    await page.route(connector.apiPath, async (route) => {
      markRequested();
      await gate;
      await route.fulfill({ json: connector.payload });
    });

    await page.goto(connector.path);
    await requested;

    const heading = page.getByRole("heading", { name: connector.name, exact: true, level: 1 });
    await expect(heading).toBeVisible();
    await expect(page.getByRole("heading", { level: 1 })).toHaveCount(1);
    const group = page.getByRole("group", { name: connector.name, exact: true });
    await expect(group).toHaveCount(0);
    const pendingHeadingId = await heading.getAttribute("id");
    expect(pendingHeadingId, `${connector.name} loading skeleton h1 carries an id`).toBeTruthy();

    release();

    await expectNotSetUp(group, { isOperator: true, inSetupCheck: connector.inSetupCheck });
    await expect(heading).toHaveAttribute("id", pendingHeadingId!);
    await expect(group).toHaveAttribute("aria-labelledby", pendingHeadingId!);
    await expect(group.getByRole("heading")).toHaveCount(0);
    await expect(group.getByText(connector.name, { exact: true })).toHaveCount(0);
  });
}

/** The steps an operator follows to turn a connector on, which the page shows outside its not-set-up group. */
function turnOnSteps(page: Page) {
  return page.getByRole("region", { name: "How to turn it on" });
}

/** Unfolds the server steps, which sit folded under the Connect action, and returns them. */
async function openTurnOnSteps(page: Page) {
  await page.getByRole("button", { name: "Set it up on the server instead" }).click();
  return turnOnSteps(page);
}

/** What the server says about itself to the connector steps: its own origin, and whether the one-step install set it up. */
async function mockServerSetup(page: Page, setup: { origin: string; hostInstall: boolean }) {
  await page.route("**/api/connectors/server-setup", (route) => route.fulfill({ json: { access: operator, ...setup } }));
}

test("an operator sees how to turn an unconnected connector on, with the server's own redirect address and the Compose files to add", async ({ page }) => {
  await mockOperatorBase(page);
  await mockServerSetup(page, { origin: "https://compliance.example.com", hostInstall: false });
  const slack = notSetUpConnectors.find((entry) => entry.name === "Slack")!;
  await page.route(slack.apiPath, (route) => route.fulfill({ json: slack.payload }));
  await page.goto(slack.path);

  const steps = await openTurnOnSteps(page);
  const list = steps.getByRole("list", { name: "Steps to turn on Slack" });
  // Connectors no longer need shared sign-in, so a server without it gets no step for it: five in all.
  await expect(list.getByRole("listitem")).toHaveCount(5);
  await expect(list).not.toContainText("single sign-on");
  // The address the server builds, not the one this browser happens to use.
  await expect(steps).toContainText("https://compliance.example.com/api/connectors/slack/callback");
  // One overlay line for each kind of Slack credentials, and the encryption secret's.
  await expect(steps).toContainText("-f deploy/compose/slack.yaml");
  await expect(steps).toContainText("-f deploy/compose/slack-token.yaml");
  await expect(steps).toContainText("-f compose.encryption-secret.yaml");
  await expect(steps).not.toContainText("docker compose");
  await expect(steps).not.toContainText("OC_CONNECTORS");
});

test("the redirect address and the Compose files wrap inside the steps on a narrow screen, with nothing to scroll sideways", { tag: "@narrow" }, async ({ page }) => {
  await mockOperatorBase(page);
  await mockServerSetup(page, { origin: "https://compliance.example.com", hostInstall: false });
  const slack = notSetUpConnectors.find((entry) => entry.name === "Slack")!;
  await page.route(slack.apiPath, (route) => route.fulfill({ json: slack.payload }));
  await page.goto(slack.path);

  const steps = await openTurnOnSteps(page);
  const width = page.viewportSize()!.width;
  for (const value of ["https://compliance.example.com/api/connectors/slack/callback", "-f deploy/compose/slack.yaml"]) {
    const code = steps.getByText(value).first();
    await expect(code).toBeVisible();
    const fit = await code.evaluate((element, stepsBox) => {
      // The value's own box and every box around it up to the steps: none scrolls or reaches past the steps.
      const boxes: string[] = [];
      for (let box: Element | null = element; box && box !== stepsBox; box = box.parentElement) {
        const drawn = box.getBoundingClientRect();
        const outer = stepsBox!.getBoundingClientRect();
        if (box.scrollWidth > box.clientWidth + 1) boxes.push(`${box.tagName.toLowerCase()} scrolls ${box.scrollWidth - box.clientWidth} px sideways`);
        if (drawn.right > outer.right + 1) boxes.push(`${box.tagName.toLowerCase()} reaches ${Math.round(drawn.right - outer.right)} px past the steps`);
      }
      return boxes;
    }, await steps.elementHandle());
    expect(fit, `"${value}" at ${width} px`).toEqual([]);
  }
  expect(await page.evaluate(() => document.documentElement.scrollWidth), "the page does not scroll sideways").toBeLessThanOrEqual(width);
});

test("on a server that answers on HTTP, Slack's steps offer only the token and no redirect address", async ({ page }) => {
  await mockOperatorBase(page);
  await mockServerSetup(page, { origin: "http://compliance.internal", hostInstall: false });
  const slack = notSetUpConnectors.find((entry) => entry.name === "Slack")!;
  await page.route(slack.apiPath, (route) => route.fulfill({ json: slack.payload }));
  await page.goto(slack.path);

  const steps = await openTurnOnSteps(page);
  await expect(steps.getByRole("list", { name: "Steps to turn on Slack" }).getByRole("listitem")).toHaveCount(4);
  await expect(steps).toContainText("-f deploy/compose/slack-token.yaml");
  await expect(steps).not.toContainText("deploy/compose/slack.yaml");
  await expect(steps).not.toContainText("/callback");
});

test("a server the one-step install set up gets its settings file, the OC_CONNECTORS line and the update command", async ({ page }) => {
  await mockOperatorBase(page);
  await page.route("**/api/authentication", (route) => route.fulfill({ json: { oidc: true } }));
  await mockServerSetup(page, { origin: "https://compliance.example.com", hostInstall: true });
  const slack = notSetUpConnectors.find((entry) => entry.name === "Slack")!;
  await page.route(slack.apiPath, (route) => route.fulfill({ json: slack.payload }));
  await page.goto(slack.path);

  const steps = await openTurnOnSteps(page);
  await expect(steps.getByRole("list", { name: "Steps to turn on Slack" }).getByRole("listitem")).toHaveCount(7);
  await expect(steps).toContainText("/var/lib/opencompliance/secrets/");
  await expect(steps).toContainText("/var/lib/opencompliance/settings.env");
  await expect(steps).toContainText("OC_CONNECTORS=slack ");
  await expect(steps).toContainText("OC_CONNECTORS=slack-token");
  await expect(steps).toContainText("sudo opencompliance update");
  await expect(steps).not.toContainText("-f deploy/compose");
  await expect(steps).not.toContainText("compose.encryption-secret.yaml");
});

test("a connector without sign-in approval has no redirect address, and AWS needs no secret file", async ({ page }) => {
  await mockOperatorBase(page);
  await mockServerSetup(page, { origin: "https://compliance.example.com", hostInstall: false });
  const aws = notSetUpConnectors.find((entry) => entry.name === "AWS")!;
  await page.route(aws.apiPath, (route) => route.fulfill({ json: aws.payload }));
  await page.goto(aws.path);

  const steps = await openTurnOnSteps(page);
  const list = steps.getByRole("list", { name: "Steps to turn on AWS" });
  await expect(list.getByRole("listitem")).toHaveCount(4);
  await expect(steps).toContainText("-f deploy/compose/aws.yaml");
  await expect(steps).toContainText("-f deploy/compose/aws-config.yaml");
  // AWS can take its credentials from settings alone, so the steps do not ask for a secret file.
  await expect(steps).not.toContainText("keep each secret in a file");
  await expect(steps).not.toContainText("/callback");
});

test("the steps never ask for single sign-on, even when the server cannot say how it signs people in", async ({ page }) => {
  await mockOperatorBase(page);
  await page.route("**/api/authentication", (route) => route.fulfill({ status: 500, json: { error: "internal" } }));
  await mockServerSetup(page, { origin: "https://compliance.example.com", hostInstall: false });
  const aws = notSetUpConnectors.find((entry) => entry.name === "AWS")!;
  await page.route(aws.apiPath, (route) => route.fulfill({ json: aws.payload }));
  await page.goto(aws.path);

  const list = (await openTurnOnSteps(page)).getByRole("list", { name: "Steps to turn on AWS" });
  await expect(list.getByRole("listitem")).toHaveCount(4);
  await expect(list).not.toContainText("single sign-on");
});

test("the example workspace shows its example connection and offers no server steps", async ({ page }) => {
  const exampleOperator = { workspaceId: "example", memberId: "example-operator", role: "operator" } satisfies WorkspaceAccess;
  await mockOperatorBase(page);
  await page.route("**/api/session", (route) => route.fulfill({ json: exampleOperator }));
  await page.route("**/api/example/roster", (route) => route.fulfill({
    json: { workspaceId: "example", members: [{ memberId: "example-operator", displayName: "Priya Shah", role: "operator" }] },
  }));
  await page.route(/\/api\/test-catalog(?:\?|$)/, (route) => route.fulfill({
    json: { access: exampleOperator, entries: [], unknown: [] },
  }));
  await page.route("**/api/connectors/inventory", (route) => route.fulfill({
    json: { access: exampleOperator, connectors: [] },
  }));
  const aws = notSetUpConnectors.find((entry) => entry.name === "AWS")!;
  await page.route(aws.apiPath, (route) => route.fulfill({ json: { ...aws.payload, access: exampleOperator } }));
  // The steps never show, not even while the roster that names the example workspace is loading.
  let stepsShown = false;
  await page.exposeFunction("ocStepsShown", () => { stepsShown = true; });
  await page.addInitScript(() => {
    new MutationObserver(() => {
      if (document.querySelector('[aria-label^="Steps to turn on"]')) (window as unknown as { ocStepsShown: () => void }).ocStepsShown();
    }).observe(document, { childList: true, subtree: true });
  });
  const roster = page.waitForResponse("**/api/example/roster");
  await page.goto(aws.path);
  await roster;

  // The example's server answers every connector as connected to a synthetic account, so the screen shows that
  // connection and its tests instead of the not-set-up notice.
  const connection = page.getByRole("region", { name: "Connection", exact: true });
  await expect(connection).toBeVisible();
  await expect(connection).toContainText("Example workspace: this connection reads a synthetic account");
  await expect(page.getByRole("group", { name: "AWS", exact: true })).toHaveCount(0);
  await expect(turnOnSteps(page)).toHaveCount(0);
  await expect(page.getByRole("button", { name: /^Connect/ })).toHaveCount(0);
  expect(stepsShown).toBe(false);
});

/** What the server answers for Slack's connection form: a team ID the environment sets, a token saved in the app. */
function slackSettings(overrides: Record<string, unknown> = {}) {
  return {
    access: operator,
    provider: "slack",
    fields: [
      { key: "OPEN_COMPLIANCE_SLACK_TEAM_ID", label: "Team ID", hint: "Starts with T", secret: false, optional: false, source: "unset" },
      { key: "OPEN_COMPLIANCE_SLACK_CLIENT_ID", label: "App client ID", hint: "", secret: false, optional: true, source: "environment", value: "123.456" },
      { key: "OPEN_COMPLIANCE_SLACK_TOKEN_FILE", label: "User OAuth token", hint: "Starts with xoxp-", secret: true, optional: true, source: "unset" },
    ],
    turnedOff: false,
    canSaveSecrets: true,
    singleSignOn: true,
    unreadable: [],
    ...overrides,
  };
}

test("an administrator connects an unconnected connector from its page, and the key is sent once and never shown", async ({ page }) => {
  await mockOperatorBase(page);
  await mockServerSetup(page, { origin: "https://compliance.example.com", hostInstall: false });
  const slack = notSetUpConnectors.find((entry) => entry.name === "Slack")!;
  await page.route(slack.apiPath, (route) => route.fulfill({ json: slack.payload }));
  const saves: unknown[] = [];
  await page.route("**/api/connectors/slack/settings", async (route) => {
    if (route.request().method() === "PUT") {
      saves.push(route.request().postDataJSON());
      await route.fulfill({ json: slackSettings() });
      return;
    }
    await route.fulfill({ json: slackSettings() });
  });
  await page.goto(slack.path);

  await page.getByRole("button", { name: "Connect Slack" }).click();
  const drawer = page.getByRole("dialog", { name: "Connect Slack" });
  // A setting the server's environment holds is shown and cannot be changed here.
  await expect(drawer.getByLabel("App client ID")).toBeDisabled();
  await drawer.getByRole("button", { name: "Save and connect" }).click();
  await expect(drawer.getByText("Enter the team id.").first()).toBeVisible();
  expect(saves).toEqual([]);

  await drawer.getByLabel("Team ID").fill("T0123ABCD");
  await drawer.getByLabel("User OAuth token").fill("xoxp-example-token");
  await drawer.getByRole("button", { name: "Save and connect" }).click();
  await expect(drawer).toBeHidden();
  expect(saves).toEqual([{
    changes: [
      { key: "OPEN_COMPLIANCE_SLACK_TEAM_ID", value: "T0123ABCD" },
      { key: "OPEN_COMPLIANCE_SLACK_TOKEN_FILE", value: "xoxp-example-token" },
    ],
  }]);
  await expect(page.getByRole("region", { name: "Notifications" }).getByText("Slack settings saved. The server is connecting it.")).toBeVisible();
});

test("a saved key stays saved when its field is left empty, and a refusal says why the server did not start the connector", async ({ page }) => {
  await mockOperatorBase(page);
  await mockServerSetup(page, { origin: "https://compliance.example.com", hostInstall: false });
  const slack = notSetUpConnectors.find((entry) => entry.name === "Slack")!;
  await page.route(slack.apiPath, (route) => route.fulfill({ json: slack.payload }));
  const saved = slackSettings({
    refusal: "OPEN_COMPLIANCE_SLACK_TEAM_ID is missing or has the wrong shape",
    fields: [
      { key: "OPEN_COMPLIANCE_SLACK_TEAM_ID", label: "Team ID", hint: "", secret: false, optional: false, source: "app", value: "X1" },
      { key: "OPEN_COMPLIANCE_SLACK_TOKEN_FILE", label: "User OAuth token", hint: "", secret: true, optional: true, source: "app" },
    ],
  });
  const saves: unknown[] = [];
  await page.route("**/api/connectors/slack/settings", async (route) => {
    if (route.request().method() === "PUT") saves.push(route.request().postDataJSON());
    await route.fulfill({ json: saved });
  });
  await page.goto(slack.path);

  await expect(page.getByText("The server could not start Slack")).toBeVisible();
  await expect(page.getByText("OPEN_COMPLIANCE_SLACK_TEAM_ID is missing or has the wrong shape")).toBeVisible();
  await page.getByRole("button", { name: "Connect Slack" }).click();
  const drawer = page.getByRole("dialog", { name: "Connect Slack" });
  await expect(drawer.getByLabel("User OAuth token")).toHaveValue("");
  await drawer.getByLabel("Team ID").fill("T0123ABCD");
  await drawer.getByRole("button", { name: "Save and connect" }).click();
  await expect(drawer).toBeHidden();
  expect(saves).toEqual([{ changes: [{ key: "OPEN_COMPLIANCE_SLACK_TEAM_ID", value: "T0123ABCD" }] }]);
});

test("an administrator turns a connector off and on again", async ({ page }) => {
  await mockOperatorBase(page);
  await mockServerSetup(page, { origin: "https://compliance.example.com", hostInstall: false });
  const slack = notSetUpConnectors.find((entry) => entry.name === "Slack")!;
  await page.route(slack.apiPath, (route) => route.fulfill({ json: slack.payload }));
  await page.route("**/api/connectors/slack/settings", (route) => route.fulfill({ json: slackSettings() }));
  const switches: unknown[] = [];
  await page.route("**/api/connectors/slack/switch", async (route) => {
    const body = route.request().postDataJSON() as { on: boolean };
    switches.push(body);
    await route.fulfill({ json: slackSettings({ turnedOff: !body.on }) });
  });
  await page.goto(slack.path);

  await page.getByRole("button", { name: "Turn off" }).click();
  await expect(page.getByText("Slack is turned off")).toBeVisible();
  await expect(page.getByRole("button", { name: "Connect Slack" })).toHaveCount(0);
  await page.getByRole("button", { name: "Turn on Slack" }).click();
  await expect(page.getByRole("button", { name: "Connect Slack" })).toBeVisible();
  expect(switches).toEqual([{ on: false }, { on: true }]);
});

test("server setup retries a failed lookup before offering installation commands", async ({ page }) => {
  await mockOperatorBase(page);
  const aws = notSetUpConnectors.find((entry) => entry.name === "AWS")!;
  await page.route(aws.apiPath, (route) => route.fulfill({ json: aws.payload }));
  await mockServerSetup(page, { origin: "https://compliance.example.com", hostInstall: true });
  await page.route("**/api/connectors/server-setup", (route) => route.fulfill({ status: 500 }), { times: 1 });
  await page.goto(aws.path);
  const steps = await openTurnOnSteps(page);
  await expect(steps.getByRole("button", { name: "Retry" })).toBeVisible();
  await expect(steps.getByRole("list")).toHaveCount(0);
  await steps.getByRole("button", { name: "Retry" }).click();
  await expect(steps).toContainText("sudo opencompliance update");
});

test("setup moves focus and lets an operator retry a failed verification", { tag: "@matrix" }, async ({ page }) => {
  await mockOperatorBase(page);
  await mockServerSetup(page, { origin: "https://compliance.example.com", hostInstall: false });
  const aws = notSetUpConnectors.find((entry) => entry.name === "AWS")!;
  await page.route(aws.apiPath, (route) => route.fulfill({ json: aws.payload }));
  const reply = {
    access: operator, accountId: "123456789012", regions: ["us-east-1"], missing: [], notChecked: [],
    permissions: [{ action: "iam:GetAccountSummary", granted: true }],
  };
  await page.route("**/api/connectors/aws/verify", (route) => route.fulfill({ json: { ...reply, health: "verified" } }));
  await page.route("**/api/connectors/aws/verify", (route) => route.fulfill({ json: reply }), { times: 1 });
  await page.goto(aws.path);
  const steps = await openTurnOnSteps(page);
  const next = steps.getByRole("button", { name: "Continue" });
  const current = steps.locator('[aria-current="step"]');
  await next.press("Enter");
  await expect(current).toBeFocused();
  await steps.getByRole("button", { name: "Back" }).click();
  await expect(current).toContainText("Step 1 of 4");
  for (let i = 0; i < 3; i++) await next.click();
  const probe = steps.getByRole("button", { name: "Test connection" });
  await probe.click();
  await expect(steps.getByRole("alert")).toBeVisible();
  await expect(steps.getByRole("button", { name: "Reload AWS connection" })).toHaveCount(0);
  await probe.click();
  await expect(steps).toContainText("Connection verified");
  await steps.getByRole("button", { name: "Reload AWS connection" }).click();
  await page.waitForLoadState();
  await openTurnOnSteps(page);
  await expect(current).toContainText("Step 1 of 4");
});

test("server settings alone do not verify an account", async ({ page }) => {
  await mockOperatorBase(page);
  await mockServerSetup(page, { origin: "https://compliance.example.com", hostInstall: false });
  const slack = notSetUpConnectors.find((entry) => entry.name === "Slack")!;
  let configured = false;
  await page.route(slack.apiPath, (route) => route.fulfill({ json: { ...slack.payload, configured } }));
  await page.goto(slack.path);
  const steps = await openTurnOnSteps(page);
  for (let i = 0; i < 4; i++) await steps.getByRole("button", { name: "Continue" }).click();
  configured = true;
  await steps.getByRole("button", { name: "Test connection" }).click();
  await expect(steps).toContainText("Server settings found");
  await expect(steps.getByText("Connected", { exact: true })).toHaveCount(0);
  await expect(steps.getByRole("button", { name: "Reload Slack connection" })).toBeVisible();
});

test("setup resumes from the current workspace settings, and starts over when turned off", async ({ page }) => {
  await mockOperatorBase(page);
  await mockServerSetup(page, { origin: "https://compliance.example.com", hostInstall: false });
  const aws = notSetUpConnectors.find((entry) => entry.name === "AWS")!;
  await page.route(aws.apiPath, (route) => route.fulfill({ json: aws.payload }));
  let turnedOff = false;
  let source = "unset";
  await page.route("**/api/connectors/aws/settings", (route) => route.fulfill({
    json: {
      access: operator, provider: "aws", turnedOff, canSaveSecrets: true, singleSignOn: false, unreadable: [],
      fields: [
        { key: "OPEN_COMPLIANCE_AWS_ACCOUNT_ID", label: "Account ID", hint: "", optional: false, secret: false, source },
        { key: "OPEN_COMPLIANCE_AWS_REGIONS", label: "Regions", hint: "", optional: true, secret: false, source: "app" },
      ],
    },
  }));
  await page.goto(aws.path);
  const steps = await openTurnOnSteps(page);
  const current = steps.locator('[aria-current="step"]');
  await expect(current).toContainText("Step 2 of 4");
  await steps.getByRole("button", { name: "Continue" }).click();
  await page.reload();
  await openTurnOnSteps(page);
  await expect(current).toContainText("Step 2 of 4");
  source = "environment";
  await page.reload();
  await openTurnOnSteps(page);
  await expect(steps.getByRole("button", { name: "Test connection" })).toBeVisible();
  turnedOff = true;
  await page.reload();
  await openTurnOnSteps(page);
  await expect(current).toContainText("Step 1 of 4");
});
