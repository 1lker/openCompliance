/**
 * An operator's Northwind workspace with every view's data answered with a valid reply, so each view draws its loaded
 * body (an empty register, a connection that is not set up) and not a skeleton or a failure banner. A request nothing
 * answers is recorded, so a spec fails on a view that reads data these replies do not cover.
 */
import type { Page } from "@playwright/test";
import type { Check, Overview, WorkspaceAccess } from "../../src/api";
import type { components, paths } from "../../src/generated/schema";
import { GOOGLE_ADMIN_RULE_VERSION } from "../../src/google-workspace/transport";
import { checkSummaryPage, routeChecks } from "./checkRoutes";
import { coverage } from "./connectorCoverage";
import { disconnected } from "./connectorInventory";
import { googleLatestReply, googleStatusReply } from "./google-contract";

type Probe = components["schemas"]["Probe"];
type ReviewResponse = paths["/api/checks/{id}/review"]["get"]["responses"][200]["content"]["application/json"];

export const operator = { workspaceId: "northwind", memberId: "priya-shah", role: "operator" } satisfies WorkspaceAccess;

const emptyGroup = { total: 0, items: [], nextCursor: null };

type SetupStep = components["schemas"]["SetupChecklistStep"];
const toDo = (key: SetupStep["key"], total = 0): SetupStep => ({ key, state: "to_do", counts: [{ done: 0, total }] });
const waiting = (key: SetupStep["key"]): SetupStep => ({ key, state: "to_do", counts: [] });
const notAvailable = (key: SetupStep["key"]): SetupStep => ({ key, state: "not_available", counts: [] });

/** The setup checklist of a workspace with nothing set up: every stage to do, none of the three shipped packs active. */
export const freshChecklist = {
  access: operator, asOf: "2026-12-03T09:00:00Z", complete: false, stages: [
    { key: "frameworks_and_scope", steps: [toDo("frameworks_active", 3), toDo("scope_recorded", 3), toDo("applicability_recorded")] },
    { key: "controls_and_owners", steps: [waiting("requirements_mapped"), toDo("owners_assigned"), toDo("reviews_scheduled")] },
    { key: "policies", steps: [waiting("policies_in_force")] },
    { key: "evidence", steps: [waiting("evidence_collected")] },
    { key: "people", steps: [toDo("policies_acknowledged"), notAvailable("training_completed")] },
    { key: "systems", steps: [toDo("connectors_working")] },
    { key: "vendors", steps: [toDo("vendors_tiered")] },
    { key: "risks", steps: [toDo("risks_assessed"), notAvailable("risks_approved")] },
    { key: "audit", steps: [toDo("auditor_invited"), notAvailable("auditor_request_list_ready")] },
  ],
} satisfies components["schemas"]["SetupChecklist"];

const overview: Overview = {
  access: operator, total: 0, passed: 0, failed: 0, insufficientEvidence: 0, tenantCount: 0, repositoryCount: 0,
  latestCheckedAt: null, recentChecks: [],
};

const probes: Probe[] = [
  { id: "oidc_discovery", status: "ok", code: "issuer_discovered" },
  { id: "tls_certificate", status: "ok", code: "certificate_valid", expiresAt: "2027-03-14T09:00:00Z" },
  { id: "github_app", status: "ok", code: "repository_visible" },
  { id: "active_operator", status: "ok", code: "operator_present" },
];

const tiering = {
  formatVersion: 1,
  note: "Proposed defaults awaiting product owner approval.",
  dataShared: { source: "GDPR Art. 28", tiers: { none: "low", internal: "medium", personal: "high", special_category: "high" } },
  questions: [],
  tiers: [],
};

const activityEvent = {
  id: "14", kind: "check_exception_proposed", memberId: "priya-shah", recordedAt: "2026-12-03T09:00:00Z",
  member: { id: "priya-shah", displayName: "Priya Shah", active: true },
  checkId: "check-1", checkTitle: "Change approval for release 4.2", externalFindingId: null, auditEngagementId: null,
  auditItemId: null,
};

const documentLimits = { maxBytes: 8 * 1024 * 1024, contentTypes: ["application/pdf", "text/plain"] };

const notificationSettings = {
  email: true, webhook: false, dueSoonDays: 3, digestHourUtc: 7, maxAttempts: 3, retrySeconds: 300,
};

const awsTests = [
  { ruleId: "aws-root-mfa", title: "The root user has MFA", statement: "The root user has MFA in every selected Region.", latest: null },
];

const googleCloudTests = [
  { ruleId: "google-cloud.bucket-not-public", title: "No Cloud Storage bucket is open to the public" },
];

const azureTests = [
  { ruleId: "azure-defender-plans-enabled", title: "Defender plans are on" },
];

/** Azure as the connection endpoint reports it once connected and run. */
const azureConnected = {
  access: operator, configured: true, tests: azureTests, tenantId: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
  subscriptions: ["11111111-2222-3333-4444-555555555555"], clientId: "12345678-90ab-cdef-1234-567890abcdef",
  credentialSource: "client_secret", schedule: { enabled: true, intervalHours: 24 }, health: "verified",
  disconnected: false,
  lastRun: {
    startedAt: "2026-12-04T05:59:00Z", finishedAt: "2026-12-04T06:00:00Z", complete: true, subscriptions: 1,
    requested: false, running: false,
  },
  nextRunAt: "2026-12-05T06:00:00Z",
  results: [{
    subscriptionId: "11111111-2222-3333-4444-555555555555", subscriptionName: "Northwind production",
    tests: [{
      ruleId: "azure-defender-plans-enabled", title: "Defender plans are on",
      result: "passed", coverage: "complete", coverageReasons: [], checkedAt: "2026-12-04T06:00:00Z",
      checkId: "check-azure-defender-plans-enabled",
    }],
  }],
};

/** A reply for each state of a connection view; a spec picks one with `mockConnection`. */
export const connections = {
  aws: {
    path: "**/api/connectors/aws",
    notSetUp: {
      access: operator, configured: false, accountId: null, roleName: null, regions: [], health: "not_configured",
      disconnected: false, running: false, schedule: null, latestRun: null, tests: awsTests,
    },
    connected: {
      access: operator, configured: true, accountId: "111122223333", roleName: "OpenComplianceReadOnly",
      regions: ["eu-west-1"], health: "verified", disconnected: false, running: false, schedule: null,
      latestRun: {
        trigger: "manual", startedAt: "2026-12-04T08:59:30Z", finishedAt: "2026-12-04T09:00:00Z", complete: true,
        regions: ["eu-west-1"], unreadRegions: [], failure: null,
      },
      tests: awsTests,
    },
  },
  googleCloud: {
    path: "**/api/connectors/google-cloud",
    notSetUp: {
      access: operator, configured: false, disconnected: false, tests: googleCloudTests, scopeKind: null, scope: [], serviceAccount: null,
      credentialSource: null, schedule: null, health: "not_configured", lastRun: null, projects: [],
    },
    connected: {
      access: operator, configured: true, disconnected: false, tests: googleCloudTests, scopeKind: "projects", scope: ["northwind-prod-421"],
      serviceAccount: "open-compliance-reader@northwind-prod-421.iam.gserviceaccount.com",
      credentialSource: "application_default", schedule: { enabled: true, intervalHours: 24, nextRunAt: "2026-12-05T08:59:00Z" },
      health: "verified",
      lastRun: { startedAt: "2026-12-04T08:59:00Z", finishedAt: "2026-12-04T09:00:00Z", complete: true, projects: 1, requested: false },
      projects: [{
        projectId: "northwind-prod-421", projectName: "Northwind production",
        tests: [{
          ruleId: "google-cloud.bucket-not-public", title: googleCloudTests[0]!.title, result: "passed", coverage: "complete",
          coverageReasons: [], checkedAt: "2026-12-04T09:00:00Z", checkId: "gcp-bucket-4f1c2a",
        }],
      }],
    },
  },
  azure: {
    path: "**/api/connectors/azure",
    connected: azureConnected,
    /** Connected, with no run yet: the action in the header reads `Run now`, not `Run again`. */
    neverRun: { ...azureConnected, lastRun: null, nextRunAt: null, results: [] },
  },
  slack: {
    path: "**/api/connectors/slack",
    notConnected: {
      configured: true, installMethod: "oauth", requiredScopes: ["users:read"], connection: null, latestRun: null,
      health: "not_configured", enterpriseInstallOffered: false,
    },
    connected: {
      configured: true, installMethod: "oauth", requiredScopes: ["users:read"], health: "verified",
      enterpriseInstallOffered: false,
      connection: {
        teamId: "T0NORTHWIND", teamName: "Northwind", plan: "not_enterprise", grantedScopes: ["users:read"],
        missingScopes: [], enterpriseInstall: false, enterpriseScopeMissing: false, ssoEnforcesMfa: false, ssoNotUsed: false,
        intervalHours: 24, maxOwnersAndAdmins: 3, nextRunAt: "2026-12-05T09:00:00Z", connectedAt: "2026-12-04T09:00:00Z",
        connectedBy: { id: "priya-shah", displayName: "Priya Shah", active: true },
      },
      latestRun: {
        trigger: "scheduled", finishedAt: "2026-12-04T09:00:00Z", complete: true,
        checks: [{
          ruleId: "slack.admins-2fa-or-sso", checkId: "slack-admins-2fa-1", outcome: "passed",
          description: "Two-factor authentication for 3 active owners and admins in Slack Northwind.",
        }],
      },
    },
  },
  github: {
    path: "**/api/connectors/github",
    notSetUp: { workspaceId: operator.workspaceId, memberId: operator.memberId, configured: false },
  },
  entra: {
    path: "**/api/connectors/entra",
    notSetUp: {
      access: operator, configured: false,
      test: { ruleId: "microsoft-entra-id-admin-mfa", title: "Administrator MFA" },
      permissions: [], registrationLagHours: 36, tenantId: null, clientId: null, credentialSource: null,
      selectedAccounts: 0, roster: [], schedule: null, health: "not_configured", disconnected: false, lastRun: null, nextRunAt: null, result: null,
    },
    connected: {
      access: operator, configured: true,
      test: { ruleId: "microsoft-entra-id-admin-mfa", title: "Administrator MFA" },
      permissions: [{ permission: "RoleManagement.Read.Directory", unlocks: "Active directory role assignments", licence: null }],
      registrationLagHours: 36, tenantId: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
      clientId: "12345678-90ab-cdef-1234-567890abcdef", credentialSource: "client_secret", selectedAccounts: 1, roster: [],
      schedule: { enabled: true, intervalHours: 24 }, health: "verified", disconnected: false,
      lastRun: {
        startedAt: "2026-12-04T05:59:00Z", finishedAt: "2026-12-04T06:00:00Z", complete: true, coverage: "complete",
        signInFailure: null, requested: false, running: false,
      },
      nextRunAt: "2026-12-05T06:00:00Z",
      result: {
        result: "passed", coverage: "complete", coverageReasons: [], checkedAt: "2026-12-04T06:00:00Z",
        checkId: "check-microsoft-entra-id-admin-mfa-1", evidence: null,
      },
    },
  },
  okta: {
    path: "**/api/connectors/okta",
    notSetUp: {
      access: operator, configured: false, org: null, health: "not_configured", disconnected: false,
      schedule: null, nextRunAt: null, running: false, scopes: [], latestRun: null, roster: [],
    },
    connected: {
      access: operator, configured: true, org: "northwind.okta.com", health: "verified", disconnected: false,
      schedule: { enabled: true, intervalHours: 24 }, nextRunAt: "2026-12-06T09:00:00Z", running: false,
      scopes: [{ scope: "okta.users.read", purpose: "Administrator status and factors.", granted: true }],
      latestRun: {
        trigger: "scheduled", startedAt: "2026-12-05T08:59:30Z", finishedAt: "2026-12-05T09:00:00Z",
        outcome: "passed", failure: null, checkId: "check-okta-admin-mfa",
        receipt: {
          ruleVersion: "okta.admin-mfa@1",
          inputs: { org: "northwind.okta.com", missingScopes: [] },
          assessment: {
            outcome: "passed", coverage: "complete", coverageReasons: [],
            enrollment: { satisfied: 1, total: 1 }, enforcement: { satisfied: 1, total: 1 },
            accounts: [], differences: [],
          },
        },
      },
      roster: [],
    },
  },
  rippling: {
    path: "**/api/connectors/rippling",
    notSetUp: {
      access: operator, configured: false, health: "not_configured", disconnected: false,
      schedule: null, nextRunAt: null, running: false, scopes: [],
      parameters: { platforms: null, maxDaysSinceMdmSync: null }, latestRun: null, roster: null,
    },
    connected: {
      access: operator, configured: true, health: "verified", disconnected: false,
      schedule: { enabled: true, intervalHours: 24 }, nextRunAt: "2026-12-06T09:00:00Z", running: false,
      scopes: [{ scope: "devices.read", purpose: "Managed devices and disk encryption state.", granted: true }],
      parameters: { platforms: ["MACOS", "WINDOWS"], maxDaysSinceMdmSync: 7 },
      latestRun: {
        trigger: "scheduled", startedAt: "2026-12-05T08:59:30Z", finishedAt: "2026-12-05T09:00:00Z",
        outcome: "passed", failure: null, checkId: "check-rippling-disk-encryption",
        assessment: {
          outcome: "passed", coverage: "complete", coverageReasons: [], missingParameters: [],
          inScope: 1, encrypted: 1, notEncrypted: 0, undecided: 0, devices: [],
        },
      },
      roster: { asOf: "2026-12-05T09:00:00Z", complete: true, people: [] },
    },
  },
  intune: {
    path: "**/api/connectors/intune",
    notSetUp: {
      access: operator, configured: false, tenantId: null, clientId: null, credentialSource: null,
      health: "not_configured", disconnected: false, schedule: null, nextRunAt: null, running: false,
      tests: [
        { ruleId: "microsoft-intune.disk-encryption", title: "Disk encryption on Intune managed devices", permissions: ["DeviceManagementManagedDevices.Read.All"] },
        { ruleId: "microsoft-intune.antimalware-policy", title: "Anti-malware compliance policy on Intune Windows devices", permissions: ["DeviceManagementManagedDevices.Read.All", "DeviceManagementConfiguration.Read.All"] },
        { ruleId: "microsoft-intune.defender-protection-state", title: "Microsoft Defender protection state on Intune Windows devices", permissions: ["DeviceManagementManagedDevices.Read.All"] },
        { ruleId: "microsoft-intune.defender-tamper-protection", title: "Microsoft Defender Tamper Protection on Intune Windows devices", permissions: ["DeviceManagementManagedDevices.Read.All"] },
      ],
      permissions: [
        { permission: "DeviceManagementManagedDevices.Read.All", unlocks: "Managed devices, disk encryption state and Windows Defender protection state", licence: "Microsoft Intune", granted: null },
        { permission: "DeviceManagementConfiguration.Read.All", unlocks: "Compliance policies and per-device compliance states", licence: "Microsoft Intune", granted: null },
      ],
      parameters: {
        diskEncryption: { excludedDeviceIds: [], includedOwnerTypes: null, includedPlatforms: null, maxDaysSinceLastSync: null },
        antimalwarePolicy: { excludedDeviceIds: [], includedOwnerTypes: null, maxDaysSinceLastSync: null, selectedCompliancePolicyIds: null },
        defenderProtectionState: { excludedDeviceIds: [], includedOwnerTypes: null, maxDaysSinceLastSync: null },
        defenderTamperProtection: { excludedDeviceIds: [], includedOwnerTypes: null, maxDaysSinceLastSync: null },
      },
      latestRun: null,
    },
    connected: {
      access: operator, configured: true,
      tenantId: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
      clientId: "12345678-90ab-cdef-1234-567890abcdef",
      credentialSource: "client_secret",
      health: "verified", disconnected: false,
      schedule: { enabled: true, intervalHours: 24 }, nextRunAt: "2026-12-06T09:00:00Z", running: false,
      tests: [
        { ruleId: "microsoft-intune.disk-encryption", title: "Disk encryption on Intune managed devices", permissions: ["DeviceManagementManagedDevices.Read.All"] },
        { ruleId: "microsoft-intune.antimalware-policy", title: "Anti-malware compliance policy on Intune Windows devices", permissions: ["DeviceManagementManagedDevices.Read.All", "DeviceManagementConfiguration.Read.All"] },
        { ruleId: "microsoft-intune.defender-protection-state", title: "Microsoft Defender protection state on Intune Windows devices", permissions: ["DeviceManagementManagedDevices.Read.All"] },
        { ruleId: "microsoft-intune.defender-tamper-protection", title: "Microsoft Defender Tamper Protection on Intune Windows devices", permissions: ["DeviceManagementManagedDevices.Read.All"] },
      ],
      permissions: [
        { permission: "DeviceManagementManagedDevices.Read.All", unlocks: "Managed devices, disk encryption state and Windows Defender protection state", licence: "Microsoft Intune", granted: true },
        { permission: "DeviceManagementConfiguration.Read.All", unlocks: "Compliance policies and per-device compliance states", licence: "Microsoft Intune", granted: true },
      ],
      parameters: {
        diskEncryption: { excludedDeviceIds: [], includedOwnerTypes: ["company"], includedPlatforms: ["windows", "macos"], maxDaysSinceLastSync: 7 },
        antimalwarePolicy: { excludedDeviceIds: [], includedOwnerTypes: ["company"], maxDaysSinceLastSync: 7, selectedCompliancePolicyIds: ["policy-av-1"] },
        defenderProtectionState: { excludedDeviceIds: [], includedOwnerTypes: ["company"], maxDaysSinceLastSync: 7 },
        defenderTamperProtection: { excludedDeviceIds: [], includedOwnerTypes: ["company"], maxDaysSinceLastSync: 7 },
      },
      latestRun: {
        checkId: "check-intune-disk-encryption",
        complete: true,
        startedAt: "2026-12-05T08:59:30Z",
        finishedAt: "2026-12-05T09:00:00Z",
        trigger: "scheduled",
        outcome: "passed",
        failure: null,
        diskEncryption: {
          outcome: "passed", coverage: "complete", coverageReasons: [], missingParameters: [],
          inScope: 1, encrypted: 1, notEncrypted: 0, undecided: 0, reason: "All in-scope devices are encrypted.",
          devices: [],
        },
        antimalwarePolicy: {
          outcome: "passed", coverage: "complete", coverageReasons: [], missingParameters: [], missingPolicyIds: [],
          inScope: 1, compliant: 1, nonCompliant: 0, undecided: 0, reason: "All in-scope devices are compliant.",
          devices: [],
        },
        defenderProtectionState: {
          outcome: "passed", coverage: "complete", coverageReasons: [], missingParameters: [],
          inScope: 1, protected: 1, unprotected: 0, undecided: 0, reason: "All in-scope devices are protected.",
          devices: [],
        },
        defenderTamperProtection: {
          outcome: "passed", coverage: "complete", coverageReasons: [], missingParameters: [],
          inScope: 1, protected: 1, unprotected: 0, undecided: 0, reason: "All in-scope devices have Tamper Protection enabled.",
          devices: [],
        },
      },
    },
  },
  jamfPro: {
    path: "**/api/connectors/jamf-pro",
    notSetUp: {
      access: operator, configured: false, serverHost: null, health: "not_configured", healthReason: null,
      disconnected: false, schedule: null, nextRunAt: null, running: false,
      privileges: [{ privilege: "Read Computers", purpose: "Managed Mac inventory, FileVault status and installed applications.", granted: null }],
      filevaultParameters: { excludedComputerGroupIds: [], maxDaysSinceInventoryReport: null },
      antimalwareParameters: { approvedApplications: null, excludedComputerGroupIds: [], maxDaysSinceInventoryReport: null },
      latestRun: null,
    },
    connected: {
      access: operator, configured: true, serverHost: "northwind.jamfcloud.com", health: "verified", healthReason: null,
      disconnected: false, schedule: { enabled: true, intervalHours: 24 }, nextRunAt: "2026-12-06T09:00:00Z", running: false,
      privileges: [{ privilege: "Read Computers", purpose: "Managed Mac inventory, FileVault status and installed applications.", granted: true }],
      filevaultParameters: { excludedComputerGroupIds: [], maxDaysSinceInventoryReport: 7 },
      antimalwareParameters: { approvedApplications: ["crowdstrike falcon"], excludedComputerGroupIds: [], maxDaysSinceInventoryReport: 7 },
      latestRun: {
        checkId: "check-jamf-pro-filevault",
        startedAt: "2026-12-05T08:59:30Z",
        finishedAt: "2026-12-05T09:00:00Z",
        trigger: "scheduled",
        outcome: "passed",
        failure: null,
        filevault: {
          outcome: "passed", coverage: "complete", coverageReasons: [], missingParameters: [],
          inScope: 1, encrypted: 1, notEncrypted: 0, undecided: 0, reason: "All managed Macs have FileVault enabled.",
          computers: [],
        },
        antimalware: {
          outcome: "passed", coverage: "complete", coverageReasons: [], missingParameters: [],
          inScope: 1, installed: 1, missing: 0, undecided: 0, reason: "All managed Macs have approved anti-malware installed.",
          computers: [],
        },
      },
    },
  },
  kandji: {
    path: "**/api/connectors/kandji",
    notSetUp: {
      access: operator, configured: false, apiHost: null, health: "not_configured", healthReason: null,
      disconnected: false, schedule: null, nextRunAt: null, running: false,
      permissions: [
        { permission: "Device information", purpose: "Read managed device inventory.", granted: null },
        { permission: "FileVault", purpose: "Read macOS FileVault encryption and escrow status.", granted: null },
      ],
      parameters: { excludedBlueprintIds: [], maxDaysSinceLastCheckin: null },
      latestRun: null,
    },
    connected: {
      access: operator, configured: true, apiHost: "northwind.api.kandji.io", health: "verified", healthReason: null,
      disconnected: false, schedule: { enabled: true, intervalHours: 24 }, nextRunAt: "2026-12-06T09:00:00Z", running: false,
      permissions: [
        { permission: "Device information", purpose: "Read managed device inventory.", granted: true },
        { permission: "FileVault", purpose: "Read macOS FileVault encryption and escrow status.", granted: true },
      ],
      parameters: { excludedBlueprintIds: [], maxDaysSinceLastCheckin: 7 },
      latestRun: {
        checkId: "check-kandji-filevault",
        startedAt: "2026-12-05T08:59:30Z",
        finishedAt: "2026-12-05T09:00:00Z",
        trigger: "scheduled",
        outcome: "passed",
        failure: null,
        filevault: {
          outcome: "passed", coverage: "complete", coverageReasons: [], missingParameters: [],
          inScope: 1, encrypted: 1, notEncrypted: 0, keyNotEscrowed: 0, missingEncryptionReport: 0,
          missingFromRoster: 0, undecided: 0, reason: "All managed Macs have FileVault enabled.",
          computers: [],
        },
      },
    },
  },
  crowdstrikeFalcon: {
    path: "**/api/connectors/crowdstrike-falcon",
    notSetUp: {
      access: operator, configured: false, baseUrl: null, health: "not_configured", disconnected: false,
      schedule: null, nextRunAt: null, running: false,
      scopes: [{ scope: "Hosts: READ", purpose: "List every host in the Falcon tenant with its serial number, hostname, agent version and last_seen timestamp.", granted: null }],
      parameters: { maxDaysSinceLastSeen: null, maxComputersWithoutSerial: null, excludedSerialNumbers: null },
      latestRun: null,
    },
    connected: {
      access: operator, configured: true, baseUrl: "https://api.crowdstrike.com", health: "verified", disconnected: false,
      schedule: { enabled: true, intervalHours: 24 }, nextRunAt: "2026-12-06T09:00:00Z", running: false,
      scopes: [{ scope: "Hosts: READ", purpose: "List every host in the Falcon tenant with its serial number, hostname, agent version and last_seen timestamp.", granted: true }],
      parameters: { maxDaysSinceLastSeen: 7, maxComputersWithoutSerial: 0, excludedSerialNumbers: [] },
      latestRun: {
        trigger: "scheduled", startedAt: "2026-12-05T08:59:30Z", finishedAt: "2026-12-05T09:00:00Z",
        outcome: "passed", failure: null, checkId: "check-crowdstrike-falcon-1",
        assessment: {
          outcome: "passed", coverage: "complete", coverageReasons: [], missingParameters: [],
          rosterSource: "Rippling", rosterComplete: true,
          inScope: 1, covered: 1, stale: 0, unmatched: 0, undecided: 0, excluded: 0, withoutSerial: 0,
          computers: [], unmatchedComputers: [], unmatchedHosts: [],
        },
      },
    },
  },
  microsoftDefenderEndpoint: {
    path: "**/api/connectors/microsoft-defender-endpoint",
    notSetUp: {
      access: operator, configured: false, tenantId: null, clientId: null, credentialSource: null,
      health: "not_configured", disconnected: false, schedule: null, nextRunAt: null, running: false,
      permissions: [{ permission: "Machine.Read.All", purpose: "List every Defender for Endpoint machine with its onboarding state, health status, Entra device ID and lastSeen timestamp.", optional: false, granted: null }],
      settings: { maxDaysSinceLastSeen: 7, excludedDeviceNames: null },
      latestRun: null,
    },
    connected: {
      access: operator, configured: true, tenantId: "bbbbbbbb-cccc-dddd-eeee-ffffffffffff", clientId: "11111111-2222-3333-4444-555555555555",
      credentialSource: "client_secret", health: "verified", disconnected: false,
      schedule: { enabled: true, intervalHours: 24 }, nextRunAt: "2026-12-06T09:00:00Z", running: false,
      permissions: [{ permission: "Machine.Read.All", purpose: "List every Defender for Endpoint machine with its onboarding state, health status, Entra device ID and lastSeen timestamp.", optional: false, granted: true }],
      settings: { maxDaysSinceLastSeen: 7, excludedDeviceNames: [] },
      latestRun: {
        trigger: "scheduled", startedAt: "2026-12-05T08:59:30Z", finishedAt: "2026-12-05T09:00:00Z",
        outcome: "passed", failure: null, graphFailure: null, machinesError: null, checkId: "check-defender-endpoint-1",
        assessment: {
          outcome: "passed", coverage: "complete", coverageReasons: [], missingParameters: [],
          rosterSource: "Microsoft Intune", rosterAsOf: "2026-12-05T08:00:00Z",
          inScope: 1, onboarded: 1, notOnboarded: 0, stale: 0, unmatched: 0, undecided: 0, excluded: 0,
          computers: [], unmatchedComputers: [], unmatchedMachines: [],
        },
      },
    },
  },
  datadog: {
    path: "**/api/connectors/datadog",
    notSetUp: {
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
    connected: {
      access: operator, configured: true, site: "datadoghq.com", health: "verified", disconnected: false,
      schedule: { enabled: true, intervalHours: 24 }, nextRunAt: "2026-12-06T09:00:00Z", running: false,
      permissions: [
        { permission: "logs_read_config", purpose: "Read log index names, filters, Standard and Flex Logs retention days, and daily rate-limit status without reading raw log contents.", granted: true },
        { permission: "logs_read_archives", purpose: "Read configured log archive destinations (S3, Azure Blob, GCS), queries, and archive delivery health state (WORKING, FAILING, UNKNOWN).", granted: true },
        { permission: "security_monitoring_rules_read", purpose: "List Cloud SIEM security detection rules, enabled states, rule types, and case severities.", granted: true },
        { permission: "monitors_read", purpose: "List Datadog alerting monitors (including log, audit, and event alert monitors), active/muted status, and overall alert state.", granted: true },
      ],
      parameters: { minLogRetentionDays: 90 },
      latestRun: {
        trigger: "scheduled", startedAt: "2026-12-05T08:59:30Z", finishedAt: "2026-12-05T09:00:00Z",
        outcome: "passed", failure: null, checkId: "check-datadog-1",
        endpointStatus: { indexes: "readable", archives: "readable", securityRules: "readable", monitors: "readable" },
        assessment: {
          outcome: "passed", coverage: "complete", coverageReasons: [], missingParameters: [],
          requiredRetentionDays: 90,
          indexesTotal: 1, indexesMeetingRetention: 1, indexesShortRetention: 0, indexesWithoutRetention: 0,
          workingArchives: 1, failingArchives: 0, unknownArchives: 0,
          enabledSecurityRules: 1, activeLogMonitors: 0, activeMonitorsTotal: 1, enabledDetectionRulesTotal: 1,
          severityCounts: { critical: 0, high: 1, medium: 0, low: 0, info: 0, other: 0 },
          indexes: [{ name: "main", standardRetentionDays: 90, flexRetentionDays: null, effectiveRetentionDays: 90, filterQuery: "*", isRateLimited: false, standing: "meets_retention" }],
          archives: [{ id: "arch-1", name: "Primary S3 Archive", destinationType: "s3", destinationTarget: "s3://corp-logs/datadog", query: "*", state: "working" }],
          detectionRules: [{ id: "rule-1", name: "Unauthorized IAM modification", ruleType: "log_detection", source: "security_monitoring", highestSeverity: "high", severities: ["high"] }],
          sourcesWithoutRetention: [], sourcesWithoutArchive: [], missingPermissions: [],
        },
      },
    },
  },
  knowbe4: {
    path: "**/api/connectors/knowbe4",
    notSetUp: {
      access: operator, configured: false, baseUrl: null, regionLabel: null, health: "not_configured", disconnected: false,
      schedule: null, nextRunAt: null, running: false,
      scopes: [
        { scope: "GET /v1/account", purpose: "Read KnowBe4 console metadata and subscription plan tier.", granted: null },
        { scope: "GET /v1/users", purpose: "List active and archived KnowBe4 users to match against HR work emails.", granted: null },
        { scope: "GET /v1/training/campaigns", purpose: "List training campaigns so cancelled campaigns are excluded.", granted: null },
        { scope: "GET /v1/training/enrollments", purpose: "List non-archived user training enrolments and completion timestamps.", granted: null },
      ],
      parameters: { trainingWindowDays: null, onboardingGraceDays: null, excludedEmails: null },
      latestRun: null,
    },
    connected: {
      access: operator, configured: true, baseUrl: "https://us.api.knowbe4.com", regionLabel: "us", health: "verified", disconnected: false,
      schedule: { enabled: true, intervalHours: 24 }, nextRunAt: "2026-12-06T09:00:00Z", running: false,
      scopes: [
        { scope: "GET /v1/account", purpose: "Read KnowBe4 console metadata and subscription plan tier.", granted: true },
        { scope: "GET /v1/users", purpose: "List active and archived KnowBe4 users to match against HR work emails.", granted: true },
        { scope: "GET /v1/training/campaigns", purpose: "List training campaigns so cancelled campaigns are excluded.", granted: true },
        { scope: "GET /v1/training/enrollments", purpose: "List non-archived user training enrolments and completion timestamps.", granted: true },
      ],
      parameters: { trainingWindowDays: 365, onboardingGraceDays: 30, excludedEmails: [] },
      latestRun: {
        trigger: "scheduled", startedAt: "2026-12-05T08:59:30Z", finishedAt: "2026-12-05T09:00:00Z",
        outcome: "passed", failure: null, checkId: "check-knowbe4-1",
        assessment: {
          outcome: "passed", coverage: "complete", coverageReasons: [], missingParameters: [],
          sourceError: null, anonymizedConsole: false, accountName: "Northwind Trading", subscriptionLevel: "Diamond",
          rosterSource: "Rippling", rosterComplete: true, campaignsObserved: 1, cancelledCampaignsIgnored: 0,
          inScope: 1, completed: 1, withinOnboardingGrace: 0, overdue: 0, incomplete: 0, notEnrolled: 0, undecided: 0, excluded: 0,
          people: [], unmatchedRosterPeople: [], unmatchedKnowbe4Users: [],
        },
      },
    },
  },
  onepassword: {
    path: "**/api/connectors/onepassword",
    notSetUp: {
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
    connected: {
      access: operator, configured: true, accountId: "WX52YXL2MVEPBK43P3R4XMWKXI", baseUrl: "https://api.1password.com",
      health: "verified", disconnected: false,
      schedule: { enabled: true, intervalHours: 24 }, nextRunAt: "2026-12-06T09:00:00Z", running: false,
      scopes: [
        {
          scope: "users.view",
          purpose: "List active and suspended 1Password users to match active workforce enrolment and confirm leaver suspension against the HR people roster.",
          granted: true,
        },
        {
          scope: "audit-events.view",
          purpose: "Read 1Password audit events (120-day lookback) for per-person MFA and sign-in event metadata; no vault item contents or secrets are read or stored.",
          granted: true,
        },
      ],
      parameters: { leaverGraceDays: 7, approvedUnmatchedAccounts: [] },
      mfaParameters: { ssoEnforced: false },
      latestRun: {
        trigger: "scheduled", startedAt: "2026-12-05T08:59:30Z", finishedAt: "2026-12-05T09:00:00Z",
        outcome: "passed", failure: null, checkId: "check-onepassword-1",
        assessment: {
          outcome: "passed", coverage: "complete", coverageReasons: [], missingParameters: [],
          rosterSource: "Rippling", rosterComplete: true, scimUnsupported: false,
          lookbackDays: 120, eventsScanned: 12, mfaEventsTotal: 2, signInEventsTotal: 10, accountMfaDisabledEvents: 0,
          activePeople: 1, activeEnrolled: 1, activeMissingOrSuspended: 0,
          leaversTotal: 0, leaversSatisfied: 0, leaversActivePastGrace: 0, leaversWithinGrace: 0,
          undecided: 0, unmatchedAccountsCount: 0,
          unmatchedActiveApproved: 0, unmatchedActiveUnapproved: 0, unmatchedWaitingApproval: 0,
          people: [], unmatchedAccounts: [],
        },
        mfaCheckId: "check-onepassword-mfa-1",
        mfaAssessment: {
          outcome: "passed", coverage: "complete", coverageReasons: [], missingParameters: [],
          scimUnsupported: false, lookbackDays: 120, eventsScanned: 12, mfaEventsTotal: 2,
          accountMfaDisabledEvents: 0, unattributedUserMfaDisableEvents: 0,
          activeAccounts: 1, suspendedAccounts: 0, activeClean: 1, activeReenrolled: 0,
          activeMfaDisabled: 0, undecided: 0, accounts: [],
        },
      },
    },
  },
  pagerduty: {
    path: "**/api/connectors/pagerduty",
    notSetUp: {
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
    connected: {
      access: operator, configured: true, region: "us", subdomain: "northwind", authMode: "oauth_app",
      targetId: "https://northwind.pagerduty.com", credentialSource: "OAuth client secret file on the server",
      health: "verified", healthReason: null, disconnected: false,
      schedule: { enabled: true, intervalHours: 24 }, nextRunAt: "2026-12-06T09:00:00Z", running: false,
      scopes: [
        { scope: "services.read", purpose: "List PagerDuty services and their assigned escalation policies.", granted: true, state: "granted", planGated: false },
        { scope: "escalation_policies.read", purpose: "Read escalation policies to verify each active service targets an on-call schedule.", granted: true, state: "granted", planGated: false },
        { scope: "schedules.read", purpose: "Read on-call schedules referenced by escalation policies.", granted: true, state: "granted", planGated: false },
        { scope: "oncalls.read", purpose: "Verify an active on-call responder is currently on call for each service schedule.", granted: true, state: "granted", planGated: false },
        { scope: "users.read", purpose: "Resolve responder names and details for active on-call assignments.", granted: true, state: "granted", planGated: false },
        { scope: "incidents.read", purpose: "List incidents and overview log entries to verify acknowledgement and resolution times.", granted: true, state: "granted", planGated: false },
        { scope: "incident_reviews.read", purpose: "Read post-incident reviews and follow-up action items for resolved major incidents.", granted: true, state: "granted", planGated: true },
        { scope: "audit_records.read", purpose: "Optional scope to check whether the PagerDuty account audit trail API is available on this plan.", granted: true, state: "granted", planGated: true },
      ],
      parameters: { incidentLookbackDays: 30, reviewLookbackDays: 30, majorIncidentPriorities: null },
      latestRun: {
        trigger: "scheduled", startedAt: "2026-12-05T08:59:30Z", finishedAt: "2026-12-05T09:00:00Z",
        complete: true, failure: null,
        serviceCoverageCheckId: "check-pagerduty-services-1",
        incidentTimingsCheckId: "check-pagerduty-timings-1",
        postIncidentReviewsCheckId: "check-pagerduty-reviews-1",
        auditTrailCheckId: "check-pagerduty-audit-1",
        tests: [
          { ruleId: "pagerduty-service-oncall-coverage", title: "PagerDuty services have active on-call schedules and escalation policies", outcome: "passed", coverage: "complete", coverageReasons: [], checkId: "check-pagerduty-services-1" },
          { ruleId: "pagerduty-incident-acknowledgement-and-resolution", title: "PagerDuty incidents record acknowledgement and resolution times", outcome: "passed", coverage: "complete", coverageReasons: [], checkId: "check-pagerduty-timings-1" },
          { ruleId: "pagerduty-post-incident-reviews-completed", title: "PagerDuty major incidents have completed post-incident reviews and follow-ups", outcome: "passed", coverage: "complete", coverageReasons: [], checkId: "check-pagerduty-reviews-1" },
          { ruleId: "pagerduty-audit-trail-available", title: "PagerDuty account audit trail is enabled and readable", outcome: "passed", coverage: "complete", coverageReasons: [], checkId: "check-pagerduty-audit-1" },
        ],
        serviceCoverage: {
          outcome: "passed", coverage: "complete", coverageReasons: [], totalServices: 1, enabledServices: 1,
          disabledServices: 0, coveredServices: 1, missingEscalationPolicyServices: 0, noScheduleServices: 0,
          noActiveOncallServices: 0,
          services: [{
            serviceId: "PSVC1", serviceName: "Payments API", serviceStatus: "active",
            escalationPolicyId: "PEP1", escalationPolicyName: "Payments Primary",
            scheduleId: "PSCH1", scheduleName: "Payments On-Call",
            currentResponderId: "PUSR1", currentResponderName: "Priya Shah",
            status: "covered", reason: "Active responder on call.",
          }],
        },
        incidentTimings: {
          outcome: "passed", coverage: "complete", coverageReasons: [], windowFrom: "2026-11-05T09:00:00Z",
          lookbackDays: 30, totalIncidents: 0, recordedResolved: 0, openAcknowledged: 0, openUnacknowledged: 0,
          missingLifecycleTimestamps: 0, integrityError: null, incidents: [],
        },
        postIncidentReviews: {
          outcome: "passed", coverage: "complete", coverageReasons: [], windowFrom: "2026-11-05T09:00:00Z",
          lookbackDays: 30, majorIncidents: 0, completedReviews: 0, missingReviews: 0, incompleteReviews: 0,
          incompleteFollowUps: 0, planGated: false, integrityError: null, incidents: [],
        },
        auditTrail: {
          outcome: "passed", coverage: "complete", coverageReasons: [], recordCount: 12,
          latestExecutionTime: "2026-12-05T08:45:00Z", planGated: false,
          summary: "Audit trail is enabled and readable (12 records read).",
        },
        incidents: [],
      },
    },
  },
  bamboohr: {
    path: "**/api/connectors/bamboohr",
    notSetUp: {
      access: operator, configured: false, subdomain: null, credentialSource: null,
      health: "not_configured", disconnected: false, schedule: null, nextRunAt: null, running: false,
      scopes: [{ scope: "employee", purpose: "Required today: read employee roster fields.", granted: null }],
      latestRun: null, roster: null,
    },
    connected: {
      access: operator, configured: true, subdomain: "northwind", credentialSource: "api_key",
      health: "verified", disconnected: false,
      schedule: { enabled: true, intervalHours: 24 }, nextRunAt: "2026-12-09T09:00:00Z", running: false,
      scopes: [{ scope: "employee", purpose: "Required today: read employee roster fields.", granted: true }],
      latestRun: {
        trigger: "scheduled", startedAt: "2026-12-08T08:59:30Z", finishedAt: "2026-12-08T09:00:00Z",
        outcome: "passed", failure: null, checkId: "check-bamboohr-1",
        assessment: {
          outcome: "passed", coverage: "complete", coverageReasons: [], rosterComplete: true,
          totalPeople: 1, active: 1, leavers: 0, notStarted: 0, other: 0,
          peopleWithMissingFields: 0, leaversWithoutEndDate: 0,
          people: [{
            id: "emp-1", status: "active", sourceStatus: "Active",
            startDate: "2026-01-12", endDate: null, workEmail: "ana@northwind.example", missingFields: [],
          }],
        },
      },
      roster: {
        asOf: "2026-12-08T09:00:00Z", complete: true,
        people: [{
          id: "emp-1", status: "active", sourceStatus: "Active",
          startDate: "2026-01-12", endDate: null, workEmail: "ana@northwind.example",
          managerId: null, department: "Engineering", title: "Engineer",
        }],
      },
    },
  },
  deel: {
    path: "**/api/connectors/deel",
    notSetUp: {
      access: operator, configured: false,
      health: "not_configured", disconnected: false, schedule: null, nextRunAt: null, running: false,
      scopes: [{ scope: "people:read", purpose: "Required today: lists people in the organization.", granted: null }],
      latestRun: null, roster: null,
    },
    connected: {
      access: operator, configured: true,
      health: "verified", disconnected: false,
      schedule: { enabled: true, intervalHours: 24 }, nextRunAt: "2026-12-09T09:00:00Z", running: false,
      scopes: [{ scope: "people:read", purpose: "Required today: lists people in the organization.", granted: true }],
      latestRun: {
        trigger: "scheduled", startedAt: "2026-12-08T08:59:30Z", finishedAt: "2026-12-08T09:00:00Z",
        outcome: "passed", failure: null, checkId: "check-deel-1",
        assessment: {
          outcome: "passed", coverage: "complete", coverageReasons: [], rosterComplete: true,
          totalPeople: 1, active: 1, leavers: 0, notStarted: 0, other: 0,
          peopleWithMissingFields: 0, leaversWithoutEndDate: 0,
          people: [{
            id: "deel-1", status: "active", sourceStatus: "active",
            startDate: "2026-01-15", endDate: null, workEmail: "nina@northwind.example", missingFields: [],
          }],
        },
      },
      roster: {
        asOf: "2026-12-08T09:00:00Z", complete: true,
        people: [{
          id: "deel-1", status: "active", sourceStatus: "active",
          startDate: "2026-01-15", endDate: null, workEmail: "nina@northwind.example",
          managerId: null, department: "Platform", title: "Engineer",
        }],
      },
    },
  },
  jira: {
    path: "**/api/connectors/jira",
    notSetUp: {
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
    connected: {
      access: operator, configured: true, cloudId: "11111111-2222-3333-4444-555555555555",
      siteUrl: "https://northwind.atlassian.net", authMode: "scoped_api_token",
      health: "verified", disconnected: false,
      schedule: { enabled: true, intervalHours: 24 }, nextRunAt: "2026-12-09T09:00:00Z", running: false,
      scopes: [
        { scope: "read:jira-work", purpose: "Search issues in configured projects, read status transition history, and read linked pull requests.", granted: true },
        { scope: "read:servicedesk-request", purpose: "Read Jira Service Management approval records, decisions, approvers, and completion timestamps.", granted: true },
        { scope: "read:jira-user", purpose: "Read requester and approver account identities on issues, changelogs, and approval records to verify separation of duties.", granted: true },
      ],
      parameters: { projectKeys: ["chg"], issueTypes: ["change"], approvedStatuses: ["approved"], implementedStatuses: ["done"], lookbackDays: 30, emergencyLabel: null, retrospectiveApprovalDays: null },
      accessRequestParameters: { projectKeys: null, issueTypes: null, approvedStatuses: null, grantedStatuses: null, lookbackDays: null },
      latestRun: {
        trigger: "scheduled", startedAt: "2026-12-08T08:59:30Z", finishedAt: "2026-12-08T09:00:00Z",
        outcome: "passed", failure: null, checkId: "check-jira-1",
        accessRequests: null,
        assessment: {
          outcome: "passed", coverage: "complete", coverageReasons: [], missingParameters: [],
          issueLinkingDisabled: false,
          sampledTickets: 1, approved: 1, selfApproved: 0, unapproved: 0, approvedAfterImplementation: 0, undecided: 0,
          tickets: [], ticketsWithoutApproval: [],
        },
      },
    },
  },
  linear: {
    path: "**/api/connectors/linear",
    notSetUp: {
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
    connected: {
      access: operator, configured: true, organization: "northwind-eng",
      authMode: "oauth_app", credentialSource: "OAuth 2.0 client credentials app",
      health: "verified", disconnected: false,
      schedule: { enabled: true, intervalHours: 24 }, nextRunAt: "2026-12-09T09:00:00Z", running: false,
      scopes: [
        { scope: "read", purpose: "Read-only GraphQL access to workspace identity, accessible teams, issues in configured teams, workflow state transitions, and pull-request attachments.", granted: true },
      ],
      parameters: { teamKeys: ["chg"], ticketLabels: ["change"], approvedStates: ["approved"], implementedStates: ["done"], lookbackDays: 30, emergencyLabel: null, retrospectiveApprovalDays: null },
      accessRequestParameters: { teamKeys: null, ticketLabels: null, approvedStates: null, grantedStates: null, lookbackDays: null },
      latestRun: {
        trigger: "scheduled", startedAt: "2026-12-08T08:59:30Z", finishedAt: "2026-12-08T09:00:00Z",
        outcome: "passed", failure: null, checkId: "check-linear-1",
        accessRequests: null,
        assessment: {
          outcome: "passed", coverage: "complete", coverageReasons: [], missingParameters: [],
          sampledTickets: 1, approved: 1, selfApproved: 0, unapproved: 0, approvedAfterImplementation: 0, undecided: 0,
          tickets: [], ticketsWithoutApproval: [],
        },
      },
    },
  },
  snyk: {
    path: "**/api/connectors/snyk",
    notSetUp: {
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
    connected: {
      access: operator, configured: true, region: "SNYK-US-01",
      orgId: "11111111-2222-4333-8444-555555555501",
      scopeId: "SNYK-US-01:11111111-2222-4333-8444-555555555501",
      credentialSource: "Snyk Enterprise Service Account API token",
      health: "verified", healthReason: null, healthCoverageReason: null, disconnected: false,
      schedule: { enabled: true, intervalHours: 24 }, nextRunAt: "2026-12-10T09:00:00Z", running: false,
      permissions: [
        { permission: "View Organization (org.read)", purpose: "List accessible Snyk organizations or read the configured pinned organization.", granted: true },
        { permission: "View Projects (org.project.read)", purpose: "List imported repository targets and active project scan timestamps.", granted: true },
        { permission: "View Project history (org.project.snapshot.read)", purpose: "List open project vulnerability findings and Snyk ignore records.", granted: true },
      ],
      parameters: {
        scanWindowDays: 7, slaScanWindowDays: 7, criticalDays: 14, highDays: 30,
        inScopeRepositories: [], slaInScopeRepositories: [],
      },
      latestRun: {
        trigger: "scheduled", startedAt: "2026-12-09T08:59:30Z", finishedAt: "2026-12-09T09:00:00Z",
        outcome: "passed", complete: true, failure: null,
        monitoredCheckId: "check-snyk-monitored-1", slaCheckId: "check-snyk-sla-1",
        orgs: [{ id: "11111111-2222-4333-8444-555555555501", name: "Northwind Engineering", slug: "northwind-eng" }],
        tests: [
          {
            ruleId: "snyk.repositories-monitored", title: "In-scope repositories actively scanned by Snyk",
            outcome: "passed", coverage: "complete", coverageReasons: [], missingParameters: [],
            checkId: "check-snyk-monitored-1",
          },
          {
            ruleId: "snyk.critical-high-within-sla", title: "Critical and high Snyk findings fixed within deadline",
            outcome: "passed", coverage: "complete", coverageReasons: [], missingParameters: [],
            checkId: "check-snyk-sla-1",
          },
        ],
        monitored: {
          outcome: "passed", reason: "All 1 in-scope repository(ies) have active Snyk projects scanned within 7 day(s).",
          coverage: "complete", coverageReasons: [], missingParameters: [], scopeSource: "scm_connectors",
          inScopeRepositories: 1, monitoredRecent: 1, neverScanned: 0, staleScan: 0, notDecided: 0,
          repositories: [{
            canonicalKey: "northwind/payments-api", displayName: "northwind/payments-api",
            webUrl: "https://github.com/northwind/payments-api", scmProvider: "github",
            targetIds: ["tgt-1"], orgIds: ["11111111-2222-4333-8444-555555555501"],
            activeProjects: 1, inactiveProjects: 0, lastScannedAt: "2026-12-09T08:00:00Z",
            staleProjects: [],
            openCritical: 0, openHigh: 0, openMedium: 0, openLow: 0, ignoredCount: 0,
            standing: "monitored_recent", outcome: "passed",
            reason: "1 active Snyk project(s); latest scan was 0 day(s) ago (within 7 day window).",
          }],
        },
        sla: {
          outcome: "passed",
          reason: "All 1 in-scope repository(ies) have recent active Snyk scans and zero open critical or high findings exceed the remediation deadline.",
          coverage: "complete", coverageReasons: [], missingParameters: [], scopeSource: "scm_connectors",
          inScopeRepositories: 1, monitoredRecentRepositories: 1,
          openCritical: 0, openHigh: 0, openMedium: 0, openLow: 0, openInfo: 0,
          overdueCritical: 0, overdueHigh: 0, orphanIssueCount: 0,
          ignoredCount: 0, ignoredCritical: 0, ignoredHigh: 0,
          openFindings: [], ignoredIssues: [],
        },
        vulnerabilitySync: null,
      },
    },
  },
  jumpcloud: {
    path: "**/api/connectors/jumpcloud",
    notSetUp: {
      configured: false, region: null, health: "not_configured", disconnected: false,
      scopes: [
        { scope: "organizations.readonly", purpose: "Reads organisation settings.", granted: null },
        { scope: "providers.readonly", purpose: "Lists provider administrators.", granted: null },
        { scope: "users.readonly", purpose: "Lists system users.", granted: null },
        { scope: "directoryinsights.readonly", purpose: "Probes Directory Insights events.", granted: null },
      ],
      connection: null, latestRun: null,
    },
    notConnected: {
      configured: true, region: "us", health: "not_configured", disconnected: false,
      scopes: [
        { scope: "organizations.readonly", purpose: "Reads organisation settings.", granted: null },
        { scope: "providers.readonly", purpose: "Lists provider administrators.", granted: null },
        { scope: "users.readonly", purpose: "Lists system users.", granted: null },
        { scope: "directoryinsights.readonly", purpose: "Probes Directory Insights events.", granted: null },
      ],
      connection: null, latestRun: null,
    },
    connected: {
      configured: true, region: "us", health: "verified", disconnected: false,
      scopes: [
        { scope: "organizations.readonly", purpose: "Reads organisation settings.", granted: true },
        { scope: "providers.readonly", purpose: "Lists provider administrators.", granted: true },
        { scope: "users.readonly", purpose: "Lists system users.", granted: true },
        { scope: "directoryinsights.readonly", purpose: "Probes Directory Insights events.", granted: true },
      ],
      connection: {
        orgId: "64d1f2a01234567890abcdef", orgName: "Northwind Corp", sendOrgHeader: false, providerId: "prov-northwind",
        schedule: { enabled: true, intervalHours: 24 }, nextRunAt: "2026-12-06T09:00:00Z", running: false,
        connectedAt: "2026-12-04T09:00:00Z",
        connectedBy: { id: "priya-shah", displayName: "Priya Shah", active: true },
      },
      latestRun: {
        trigger: "scheduled", startedAt: "2026-12-05T08:59:30Z", finishedAt: "2026-12-05T09:00:00Z",
        complete: true, failure: null,
        checks: [
          { ruleId: "jumpcloud.admin-mfa", checkId: "jc-admin-mfa-1", outcome: "passed", description: "All administrators have MFA enabled." },
          { ruleId: "jumpcloud.users-mfa-configured", checkId: "jc-users-mfa-1", outcome: "passed", description: "All active users have MFA configured." },
          { ruleId: "jumpcloud.leavers-suspended", checkId: "jc-leavers-1", outcome: "passed", description: "All leavers are suspended." },
          { ruleId: "jumpcloud.directory-insights-enabled", checkId: "jc-insights-1", outcome: "passed", description: "Directory Insights is enabled." },
        ],
        receipt: {
          receiptVersion: "jumpcloud-receipt@1",
          inputs: {
            orgId: "64d1f2a01234567890abcdef", orgName: "Northwind Corp", providerId: "prov-northwind",
            startedAt: "2026-12-05T08:59:30Z", observedAt: "2026-12-05T09:00:00Z",
            missingScopes: [], organization: null, organizationError: null,
            administrators: [{ id: "adm-1", email: "priya.shah@northwind.example", roleName: "Administrator", suspended: false, enableMultiFactor: true }],
            administratorsError: null, users: [], usersError: null,
            insightsEventCount: 12, insightsError: null, hrRoster: null,
            usersMfaSettings: [], leaversSettings: [],
          },
          assessment: {
            adminMfa: { ruleId: "jumpcloud.admin-mfa", ruleVersion: "jumpcloud.admin-mfa@1", outcome: "passed", coverage: "complete", coverageReasons: [], description: "All administrators have MFA enabled." },
            usersMfa: { ruleId: "jumpcloud.users-mfa-configured", ruleVersion: "jumpcloud.users-mfa-configured@2", outcome: "passed", coverage: "complete", coverageReasons: [], description: "All active users have MFA configured." },
            leavers: { ruleId: "jumpcloud.leavers-suspended", ruleVersion: "jumpcloud.leavers-suspended@1", outcome: "passed", coverage: "complete", coverageReasons: [], description: "All leavers are suspended." },
            directoryInsights: { ruleId: "jumpcloud.directory-insights-enabled", ruleVersion: "jumpcloud.directory-insights-enabled@1", outcome: "passed", coverage: "complete", coverageReasons: [], description: "Directory Insights is enabled." },
          },
        },
      },
    },
  },
  supabase: {
    path: "**/api/connectors/supabase",
    notSetUp: {
      access: operator, configured: false, target: null, health: "not_configured", disconnected: false,
      schedule: null, nextRunAt: null, running: false, permissions: [], latestRun: null,
    },
    connected: {
      access: operator, configured: true, target: "northwind-org", health: "verified", disconnected: false,
      schedule: { enabled: true, intervalHours: 24 }, nextRunAt: "2026-12-06T09:00:00Z", running: false,
      permissions: [{ permission: "members_read", purpose: "Organization members and MFA status.", granted: true }],
      latestRun: {
        trigger: "scheduled", startedAt: "2026-12-05T08:59:30Z", finishedAt: "2026-12-05T09:00:00Z",
        complete: true, failure: null,
        checks: [{ ruleId: "supabase-org-admins-mfa", title: "Organization admins use MFA", outcome: "passed", coverage: "complete", coverageReasons: [], checkId: "check-supabase-admins-mfa" }],
      },
    },
  },
  vercel: {
    path: "**/api/connectors/vercel",
    notSetUp: {
      access: operator, configured: false, target: null, health: "not_configured", disconnected: false,
      schedule: null, nextRunAt: null, running: false, permissions: [], latestRun: null,
    },
    connected: {
      access: operator, configured: true, target: "team_northwind", health: "verified", disconnected: false,
      schedule: { enabled: true, intervalHours: 24 }, nextRunAt: "2026-12-06T09:00:00Z", running: false,
      permissions: [{ permission: "team:read", purpose: "Team plan and defaults.", granted: true }],
      latestRun: {
        trigger: "scheduled", startedAt: "2026-12-05T08:59:30Z", finishedAt: "2026-12-05T09:00:00Z",
        complete: true, failure: null,
        checks: [{ ruleId: "vercel-team-owner-count", title: "Team owner count is bounded", outcome: "passed", coverage: "complete", coverageReasons: [], checkId: "check-vercel-owner-count" }],
      },
    },
  },
  cloudflare: {
    path: "**/api/connectors/cloudflare",
    notSetUp: {
      access: operator, configured: false, target: null, health: "not_configured", disconnected: false,
      schedule: null, nextRunAt: null, running: false, permissions: [], latestRun: null,
    },
    connected: {
      access: operator, configured: true, target: "acc_northwind", health: "verified", disconnected: false,
      schedule: { enabled: true, intervalHours: 24 }, nextRunAt: "2026-12-06T09:00:00Z", running: false,
      permissions: [{ permission: "Account Settings:Read", purpose: "Account 2FA enforcement and members.", granted: true }],
      latestRun: {
        trigger: "scheduled", startedAt: "2026-12-05T08:59:30Z", finishedAt: "2026-12-05T09:00:00Z",
        complete: true, failure: null,
        checks: [{ ruleId: "cloudflare-admins-2fa", title: "Account admins use 2FA", outcome: "passed", coverage: "complete", coverageReasons: [], checkId: "check-cloudflare-admins-2fa" }],
      },
    },
  },
  netlify: {
    path: "**/api/connectors/netlify",
    notSetUp: {
      access: operator, configured: false, target: null, health: "not_configured", disconnected: false,
      schedule: null, nextRunAt: null, running: false,
      readOnlyWarning: "Netlify does not offer a read-only token.",
      permissions: [], latestRun: null,
    },
    connected: {
      access: operator, configured: true, target: "northwind-team", health: "verified", disconnected: false,
      schedule: { enabled: true, intervalHours: 24 }, nextRunAt: "2026-12-06T09:00:00Z", running: false,
      readOnlyWarning: "Netlify does not offer a read-only token.",
      permissions: [{ permission: "account:read", purpose: "Team plan tier and metadata.", granted: true }],
      latestRun: {
        trigger: "scheduled", startedAt: "2026-12-05T08:59:30Z", finishedAt: "2026-12-05T09:00:00Z",
        complete: true, failure: null,
        checks: [{ ruleId: "netlify-owner-count", title: "Team owner count is bounded", outcome: "passed", coverage: "complete", coverageReasons: [], checkId: "check-netlify-owner-count" }],
      },
    },
  },
  heroku: {
    path: "**/api/connectors/heroku",
    notSetUp: {
      access: operator, configured: false, hasTokenFile: false, disconnected: false, health: "not_configured",
      scopes: [], connection: null, schedule: null, nextRunAt: null, running: false, latestRun: null,
    },
    connected: {
      access: operator, configured: true, hasTokenFile: true, disconnected: false, health: "verified",
      scopes: [{ scope: "read", purpose: "Reads teams, apps, and add-ons." }],
      connection: {
        targetId: "acct-heroku-1", targetName: "Northwind Heroku", plan: "teams", parameters: {},
        connectedAt: "2026-12-05T09:00:00Z", connectedBy: { id: "priya-shah", displayName: "Priya Shah", active: true },
      },
      schedule: { enabled: true, intervalHours: 24 }, nextRunAt: "2026-12-06T09:00:00Z", running: false,
      latestRun: {
        trigger: "scheduled", startedAt: "2026-12-05T08:59:30Z", finishedAt: "2026-12-05T09:00:00Z",
        complete: true, failure: null,
        checks: [{
          ruleId: "heroku-admins-mfa-or-sso", checkId: "check-heroku-admins-mfa", outcome: "passed",
          description: "All Heroku admins use MFA or SSO.",
        }],
      },
    },
  },
  render: {
    path: "**/api/connectors/render",
    notSetUp: {
      access: operator, configured: false, hasTokenFile: false, secretReference: null, health: "not_configured",
      disconnected: false, connection: null, schedule: null, nextRunAt: null, running: false, scopes: [], latestRun: null,
    },
    connected: {
      access: operator, configured: true, hasTokenFile: true, secretReference: "/run/secrets/render_token",
      health: "verified", disconnected: false,
      connection: {
        targetId: "tea-northwind", targetName: "Northwind Render", plan: "pro", orgId: null, hasOrgAuditToken: false,
        parameters: {}, connectedAt: "2026-12-05T09:00:00Z",
        connectedBy: { id: "priya-shah", displayName: "Priya Shah", active: true },
      },
      schedule: { enabled: true, intervalHours: 24 }, nextRunAt: "2026-12-06T09:00:00Z", running: false,
      scopes: [{ scope: "Services: Read", purpose: "Reads services and domains.", granted: true }],
      latestRun: {
        trigger: "scheduled", startedAt: "2026-12-05T08:59:30Z", finishedAt: "2026-12-05T09:00:00Z",
        complete: true, failure: null,
        checks: [{
          ruleId: "render-admins-mfa", checkId: "check-render-admins-mfa", outcome: "passed",
          description: "All Render admins have MFA enabled.",
        }],
        receipt: { collectorVersion: "render-collector@1", inputs: {}, assessments: [] },
      },
    },
  },
  digitalocean: {
    path: "**/api/connectors/digitalocean",
    notSetUp: {
      access: operator, configured: false, hasTokenFile: false, secretReference: null, health: "not_configured",
      disconnected: false, connection: null, schedule: null, nextRunAt: null, running: false, scopes: [], latestRun: null,
    },
    connected: {
      access: operator, configured: true, hasTokenFile: true, secretReference: "/run/secrets/digitalocean_token",
      health: "verified", disconnected: false,
      connection: {
        targetId: "do-team-1", targetName: "Northwind Production", plan: "standard", parameters: {},
        connectedAt: "2026-12-05T09:00:00Z", connectedBy: { id: "priya-shah", displayName: "Priya Shah", active: true },
      },
      schedule: { enabled: true, intervalHours: 24 }, nextRunAt: "2026-12-06T09:00:00Z", running: false,
      scopes: [{ scope: "firewall:read", purpose: "Reads Cloud Firewalls and inbound rules." }],
      latestRun: {
        id: 1, trigger: "scheduled", startedAt: "2026-12-05T08:59:30Z", finishedAt: "2026-12-05T09:00:00Z",
        complete: true, failure: null,
        checks: [{
          ruleId: "digitalocean-firewall-no-open-admin-ports", checkId: "check-do-fw-admin", outcome: "passed",
          description: "No Cloud Firewall exposes SSH or RDP to 0.0.0.0/0.",
        }],
        receipt: {
          collectorVersion: "digitalocean-collector@1", assessments: [],
          inputs: { observedAt: "2026-12-05T09:00:00Z", targetId: "do-team-1", targetName: "Northwind Production" },
        },
      },
    },
  },
  mongodbAtlas: {
    path: "**/api/connectors/mongodb-atlas",
    notSetUp: {
      access: operator, configured: false, defaultOrgId: null, hasSecretFile: false, secretReference: "",
      health: "not_configured", disconnected: false, connection: null, schedule: null, nextRunAt: null, running: false,
      permissions: [], latestRun: null,
    },
    connected: {
      access: operator, configured: true, defaultOrgId: "507f1f77bcf86cd799439011", hasSecretFile: true,
      secretReference: "/run/secrets/mongodb-atlas-client-secret", health: "verified", disconnected: false,
      connection: {
        orgId: "507f1f77bcf86cd799439011", orgName: "Northwind Atlas", clientId: "mdb_sa_1",
        secretReference: "/run/secrets/mongodb-atlas-client-secret", parameters: {},
        connectedAt: "2026-12-05T09:00:00Z", connectedBy: { id: "priya-shah", displayName: "Priya Shah", active: true },
      },
      schedule: { enabled: true, intervalHours: 24 }, nextRunAt: "2026-12-06T09:00:00Z", running: false,
      permissions: [{ roleName: "ORG_READ_ONLY", purpose: "Strictly read-only access across the organization." }],
      latestRun: {
        trigger: "scheduled", startedAt: "2026-12-05T08:59:30Z", finishedAt: "2026-12-05T09:00:00Z",
        complete: true, failure: null,
        checks: [{
          ruleId: "mongodb-atlas-org-mfa-required", checkId: "check-atlas-org-mfa", outcome: "passed",
          description: "Organization enforces MFA for all users.",
        }],
        receipt: { inputs: {}, assessments: [] },
      },
    },
  },
  azureDevOps: {
    path: "**/api/connectors/azure-devops",
    rulePath: "**/api/test-catalog/ado-merged-pr-approved",
    notSetUp: {
      access: operator, configured: false, configuredAuthKind: null, connection: null, health: "not_configured",
      scopes: [], tests: [], repositories: [], notCovered: [], latestRun: null,
    },
    connected: {
      access: operator, configured: true, configuredAuthKind: "entra_client_secret",
      connection: {
        organization: "northwind", authKind: "entra_client_secret",
        tenantId: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", clientId: "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
        auditingPolicyConfirmed: null, schedule: { enabled: true, intervalHours: 24 },
        nextRunAt: "2026-12-08T09:00:00Z", running: false, disconnected: false, disconnectedAt: null,
        connectedAt: "2026-12-06T10:00:00Z",
        connectedBy: { id: "priya-shah", displayName: "Priya Shah", active: true },
      },
      health: "verified",
      scopes: [{ scope: "vso.code", purpose: "Read repositories, completed pull requests and branch policy configurations." }],
      tests: [{ ruleId: "ado-auditing-on", title: "Organisation auditing enabled" }],
      repositories: [],
      notCovered: [],
      latestRun: {
        id: 1, organization: "northwind", trigger: "scheduled", startedAt: "2026-12-07T08:59:00Z",
        finishedAt: "2026-12-07T09:00:00Z", complete: true, failure: null,
        checks: [{
          checkId: "chk-ado-audit-1", ruleId: "ado-auditing-on", targetId: "northwind", targetName: "northwind",
          outcome: "passed", coverage: "complete",
        }],
        receipt: { organization: "northwind", startedAt: "2026-12-07T08:59:00Z", finishedAt: "2026-12-07T09:00:00Z", prReceipts: [], entries: [] },
      },
    },
    emergencyRule: {
      access: operator,
      entry: {
        ruleId: "ado-merged-pr-approved", provider: "azure_devops", title: "Completed pull requests approved",
        state: "run", connectorHealth: "verified", cadence: { kind: "scheduled", intervalHours: 24 },
        scopes: [], permissions: ["vso.code"], requirements: [],
        resourceScope: "Completed pull requests into the production branch.",
        howToFix: "Configure branch policies and emergency-change settings.",
        version: "ado-merged-pr-approved@1", current: { version: "ado-merged-pr-approved@1", checks: "", passesWhen: "", failsWhen: "", insufficientWhen: "" },
      },
      controls: [], intendedControls: [], starterControls: [], detachedControls: [], runs: [], nextAfter: null, settings: [],
    },
  },
  bitbucket: {
    path: "**/api/connectors/bitbucket",
    rulePath: "**/api/test-catalog/bitbucket-merged-pr-approved",
    notSetUp: {
      access: operator, configured: false, encryptionConfigured: false, requiredScopes: [], connection: null,
      repositories: [], notCovered: [], retrospectiveApprovals: [], manualEvidence: [], latestRun: null,
      health: "not_configured",
    },
    connected: {
      access: operator, configured: true, encryptionConfigured: true,
      requiredScopes: [{ scope: "read:pullrequest:bitbucket", reason: "Read merged pull requests, participants, and activity logs for change-approval checks (Atlassian's narrowest PR read scope also permits commenting on pull requests; Open Compliance issues GET requests only)." }],
      connection: {
        bbWorkspace: "northwind-eng", accountEmail: "compliance-bot@northwind.example", apiBaseUrl: "https://api.bitbucket.org",
        intervalHours: 24, scheduleEnabled: true, nextDueAt: "2026-12-08T09:00:00Z", connected: true,
        connectedAt: "2026-12-06T10:00:00Z", connectedBy: { id: "priya-shah", displayName: "Priya Shah", active: true },
        disconnectedAt: null, disconnectedBy: null,
      },
      repositories: [], notCovered: [], retrospectiveApprovals: [], manualEvidence: [],
      latestRun: {
        id: 41, bbWorkspace: "northwind-eng", trigger: "scheduled", startedAt: "2026-12-07T08:59:10Z",
        finishedAt: "2026-12-07T09:00:00Z", complete: true, failure: null,
        checks: [{
          checkId: "bb-pr-approved-01", ruleId: "bitbucket-merged-pr-approved", targetId: "northwind-eng",
          targetName: "northwind-eng/payments-api", outcome: "passed",
          description: "All merged pull requests were independently approved.",
        }],
      },
      health: "verified",
    },
    emergencyRule: {
      access: operator,
      entry: {
        ruleId: "bitbucket-merged-pr-approved", provider: "bitbucket", title: "Bitbucket merged pull requests approved",
        state: "run", connectorHealth: "verified", cadence: { kind: "scheduled", intervalHours: 24 },
        scopes: [], permissions: ["read:pullrequest:bitbucket"], requirements: [],
        resourceScope: "Selected Bitbucket Cloud repositories.",
        howToFix: "Require independent reviewer approval.",
        version: "bitbucket-merged-pr-approved@1", current: { version: "bitbucket-merged-pr-approved@1", checks: "", passesWhen: "", failsWhen: "", insufficientWhen: "" },
      },
      controls: [], intendedControls: [], starterControls: [], detachedControls: [], runs: [], nextAfter: null, settings: [],
    },
  },
  gitlab: {
    path: "**/api/connectors/gitlab",
    mergedMrRulePath: "**/api/test-catalog/gitlab-merged-mr-approved",
    approvalRulePath: "**/api/test-catalog/gitlab-approval-rule-on-production-branch",
    notSetUp: {
      access: operator, configured: false, connected: false, requiredScopes: ["read_api"], connection: null,
      projects: [], latestRun: null, health: "not_configured", healthReason: null,
    },
    connected: {
      access: operator, configured: true, connected: true, requiredScopes: ["read_api"],
      connection: {
        baseUrl: "https://gitlab.northwind.example", hasPrivateCa: true, tokenName: "oc-read-api-prod",
        tokenScopes: ["read_api"], tokenExpiresAt: "2027-03-01T00:00:00Z", tokenExpiryWarningDays: 30,
        tokenExpiryWarning: null, intervalHours: 24, scheduleEnabled: true, nextRunAt: "2026-12-08T14:30:00Z",
        connectedAt: "2026-12-06T08:00:00Z", disconnectedAt: null,
        connectedBy: { id: "priya-shah", displayName: "Priya Shah", active: true },
      },
      projects: [],
      latestRun: {
        id: 1, baseUrl: "https://gitlab.northwind.example", trigger: "scheduled", requestedByMemberId: null,
        startedAt: "2026-12-07T14:29:00Z", finishedAt: "2026-12-07T14:30:00Z", complete: true, failure: null,
        checks: [{
          checkId: "chk-gl-mr-101", ruleId: "gitlab-merged-mr-approved", projectId: 101,
          projectPath: "northwind/platform/billing-api", outcome: "passed", coverage: "complete", reusedWindow: false,
        }],
        tokenExpiryWarning: null,
      },
      health: "verified", healthReason: null,
    },
    mergedMrRule: {
      access: operator,
      entry: {
        ruleId: "gitlab-merged-mr-approved", provider: "gitlab", title: "Merged merge requests approved",
        state: "run", connectorHealth: "verified", cadence: { kind: "scheduled", intervalHours: 24 },
        scopes: [], permissions: ["read_api"], requirements: [],
        resourceScope: "Selected GitLab projects.",
        howToFix: "Require independent reviewer approval.",
        version: "gitlab-merged-mr-approved@1", current: { version: "gitlab-merged-mr-approved@1", checks: "", passesWhen: "", failsWhen: "", insufficientWhen: "" },
      },
      controls: [], intendedControls: [], starterControls: [], detachedControls: [], runs: [], nextAfter: null, settings: [],
    },
    approvalRule: {
      access: operator,
      entry: {
        ruleId: "gitlab-approval-rule-on-production-branch", provider: "gitlab",
        title: "Approval rule on production branch",
        state: "run", connectorHealth: "verified", cadence: { kind: "scheduled", intervalHours: 24 },
        scopes: [], permissions: ["read_api"], requirements: [],
        resourceScope: "Selected GitLab projects.",
        howToFix: "Configure a production-branch approval rule.",
        version: "gitlab-approval-rule-on-production-branch@2", current: { version: "gitlab-approval-rule-on-production-branch@2", checks: "", passesWhen: "", failsWhen: "", insufficientWhen: "" },
      },
      controls: [], intendedControls: [], starterControls: [], detachedControls: [], runs: [], nextAfter: null, settings: [],
    },
  },
} as const;

const emailDomain = {
  name: "northwind.example", sendsMail: true, selectors: ["google"], dnssec: "not_signed",
  lastCheckedAt: "2026-12-04T09:00:00Z", addedAt: "2026-12-03T10:00:00Z", results: [],
};

export const emailDomains = {
  empty: { access: operator, resolver: "the system resolver", domains: [], schedule: null, running: false, lastRun: null },
  listed: {
    access: operator, resolver: "the system resolver", domains: [emailDomain],
    schedule: { intervalHours: 24, nextRunAt: "2026-12-05T10:00:00Z" }, running: false,
    lastRun: { finishedAt: "2026-12-04T09:00:00Z", complete: true },
  },
};

export const peopleJoins = {
  empty: {
    access: operator,
    health: "not_configured",
    hrRosterSources: null,
    connectedHrProviders: [],
    latestScreeningImport: null,
    latestTrainingImport: null,
    apiTrainingSnapshots: [],
    latestRun: null,
    importsAfterLatestRun: [],
    setupNote: "No direct pre-employment screening connector exists until a vendor confirms a read-only credential.",
  },
  ran: {
    access: operator,
    health: "verified",
    hrRosterSources: {
      providers: ["bamboohr"], sourceLabel: "BambooHR", asOf: "2026-12-04T06:00:00Z", complete: true, peopleCount: 3, conflictCount: 0,
    },
    connectedHrProviders: ["bamboohr"],
    latestScreeningImport: null,
    latestTrainingImport: null,
    apiTrainingSnapshots: [],
    latestRun: {
      id: "run-1", requestedByMemberId: "priya-shah", startedAt: "2026-12-04T06:10:00Z", finishedAt: "2026-12-04T06:10:05Z",
      complete: true, backgroundCheckId: "check-pj-1", trainingOnHireCheckId: "check-pj-2", trainingAnnualCheckId: "check-pj-3",
      outcomes: { backgroundCheck: "passed", trainingOnHire: "passed", trainingAnnual: "passed" },
    },
    importsAfterLatestRun: [],
    setupNote: "No direct pre-employment screening connector exists until a vendor confirms a read-only credential.",
  },
};

const googleConnectedRun = {
  id: "77",
  recordedAt: "2026-12-04T06:00:00Z",
  checkId: "google-admin-2sv-77",
  receipt: {
    customerId: "C0123abcd_customer_prod",
    rosterUserIds: ["114509812345678901234"],
    coverage: "complete",
    coverageReasons: [],
    sourceErrors: { discovery: null, accounts: null },
    missingScopes: [],
    check: { ruleVersion: GOOGLE_ADMIN_RULE_VERSION, outcome: "passed" },
    enrollment: { satisfied: 1, total: 1 },
    enforcement: { satisfied: 1, total: 1 },
    suspendedUserIds: [],
    archivedUserIds: [],
    administrators: [{ userId: "114509812345678901234", superAdmin: true, delegated: false, viaGroup: false }],
    differences: [],
    observations: [{
      id: "114509812345678901234",
      customerId: "C0123abcd_customer_prod",
      isAdmin: true,
      suspended: false,
      archived: false,
      isEnrolledIn2Sv: true,
      isEnforcedIn2Sv: true,
    }],
  },
};

/** Google Workspace as the status endpoint and the latest-run endpoint report it, in the two states a connection has. */
export const googleWorkspace = {
  notConnected: {
    status: googleStatusReply({ health: "not_configured" }),
    latest: googleLatestReply(null, "not_configured"),
  },
  connected: {
    status: googleStatusReply({
      health: "verified",
      schedule: { enabled: true, intervalHours: 24, nextRunAt: "2026-12-05T09:00:00Z" },
      grant: {
        consentedAt: "2026-12-03T09:00:00Z",
        consentedBy: { id: "priya-shah", displayName: "Priya Shah", active: true },
        grantedScopes: googleStatusReply().requestedScopes,
      },
    }),
    latest: { latest: googleConnectedRun, health: "verified" as const, refusals: [] },
  },
};

/** One passed check, as the evidence view lists it; the second carries a captured verification bundle. */
export const evidenceChecks = {
  plain: {
    id: "release-approval", title: "Change approval for release 4.2", description: "Every release has an independent approval.",
    repository: "northwind/dispatch", checkedAt: "2026-12-03T09:00:00Z", status: "passed",
    rule: "Independent approval is required.", observations: [],
  } satisfies Check,
  bundled: {
    id: "release-approval", title: "Change approval for release 4.2", description: "Every release has an independent approval.",
    repository: "northwind/dispatch", checkedAt: "2026-12-03T09:00:00Z", status: "passed",
    rule: "Independent approval is required.", observations: [], bundleAvailable: true,
  } satisfies Check,
};

/** Lists one check for the evidence view, and answers the review the opened check shows beside it. */
export async function routeOpenedCheck(page: Page, check: Check) {
  const revisionDigest = `sha256:${"4e".repeat(32)}`;
  await routeChecks(page, (route) => route.fulfill({ json: { access: operator, checks: [check] } }));
  await page.route("**/api/checks/*/review", (route) => route.fulfill({ json: {
    ...operator, checkId: check.id, evidenceRevisionDigest: revisionDigest, disposition: "pending_review",
    currentDisposition: null, dispositionHistory: [], followUps: [], evidence: check,
  } satisfies ReviewResponse }));
  await page.route("**/api/retention/records/connector_receipts/*/status", (route) => route.fulfill({ json: {
    access: operator,
    evidenceClass: "connector_receipts",
    recordId: check.id,
    retentionDueAt: null,
    tombstonedAt: null,
    blockers: [],
  } satisfies components["schemas"]["RecordRetentionStatusResponse"] }));
  await page.route("**/api/checks/*/revisions/*/redactions*", (route) => route.fulfill({ json: {
    access: operator,
    originalDigest: revisionDigest,
    redactions: [],
    nextBefore: null,
  } satisfies components["schemas"]["CheckRedactionListResponse"] }));
}

/** What a spec asks the mocks to answer differently from a workspace with nothing set up yet. */
export type WorkspaceOptions = {
  /** Whether the server has private document storage. */
  documentStorage?: boolean;
};

type MockReply = { status?: number; json: unknown };

const workspaceReplyCache = new Map<boolean, Map<string, MockReply>>();

function buildWorkspaceReplies(documentStorage: boolean): Map<string, MockReply> {
  const cached = workspaceReplyCache.get(documentStorage);
  if (cached) return cached;

  const replies = new Map<string, MockReply>();
  const ok = (pathname: string, json: unknown) => replies.set(pathname, { json });
  const connPath = (pattern: string) => pattern.replace(/^\*\*/, "");

  ok("/api/ai-drafting/settings", {
    access: operator, enabled: false, model: "", baseUrl: "", version: 0, hasKey: false,
  });
  ok("/api/authentication", { oidc: false });
  ok("/api/session", operator);
  // A workspace that is not an example has no roster.
  replies.set("/api/example/roster", { status: 404, json: { error: "not_found" } });
  // The inbox's unread count beside Search.
  ok("/api/me/inbox/unread", { access: operator, unread: 0 });
  ok("/api/overview", overview);
  ok("/api/my-work", {
    access: operator, asOf: "2026-12-03T09:00:00Z", dueSoonDays: 7,
    asked: ["control_review", "evidence_request", "remediation_task", "expired_exception", "vendor_review", "vendor_certificate", "failed_check", "insufficient_evidence", "policy_approval", "control_owner", "risk_owner", "connector_attention"],
    groups: { overdue: emptyGroup, dueSoon: emptyGroup, upcoming: emptyGroup, waiting: emptyGroup, noDate: emptyGroup },
  });
  const pages: [string, Record<string, unknown>][] = [
    ["/api/controls", { controls: [], nextBefore: null }],
    ["/api/program/risks", { risks: [], nextBefore: null }],
    ["/api/program/scope", { entries: [], nextBefore: null }],
    ["/api/program/applicability-statements", { statements: [], nextBefore: null }],
    ["/api/program/policies", { policies: [], nextBefore: null }],
    ["/api/program/profile", { profile: null }],
    ["/api/program/trainings", { trainings: [], fileLimits: null, unmatched: [], pageSize: 50 }],
    ["/api/workspace/brand", { website: null, logo: null }],
    ["/api/program/policies/required", { required: [], notAdopted: [], nextAfter: null }],
    ["/api/program/policies/templates", { sourceNote: "", licenceNote: "", templates: [] }],
    ["/api/starter-controls", { version: 1, name: "Starter controls", note: "", packs: [], entries: [], mappingUpdates: [] }],
    ["/api/external-findings", { findings: [], nextAfter: null }],
    ["/api/audit-engagements", { engagements: [], nextAfter: null }],
    ["/api/members", { signInMethod: "accessCode", members: [], totals: null, nextAfter: null }],
    ["/api/api-tokens", {
      tokens: [], nextAfter: null, requestsPerMinute: 60,
      expiry: { defaultExpiresOn: "2027-01-02", earliestExpiresOn: "2026-12-04", latestExpiresOn: "2027-12-04" },
    }],
    ["/api/framework-packs", { packs: [] }],
    ["/api/workspace/activity", { events: [activityEvent], nextBefore: null }],
    ["/api/test-catalog", { entries: [], unknown: [] }],
    ["/api/test-catalog/custom-rules", { rules: [], nextAfter: null, total: 0 }],
    ["/api/handoff-signing-keys", { configured: true, keys: [], nextAfter: null }],
    ["/api/vendors", { tiering, vendors: [], total: 0, nextBefore: null }],
    ["/api/governance/cadence", {
      cadence: {
        internalAudit: { intervalMonths: null, nextDueOn: null, lastCompletedOn: null, state: "not_set" },
        managementReview: { intervalMonths: null, nextDueOn: null, lastCompletedOn: null, state: "not_set" },
        effectivenessCheckDays: null,
        dueSoonDays: null,
        asOf: "2026-12-03",
        updatedAt: null,
        updatedBy: null,
      },
    }],
    ["/api/internal-audits", { audits: [], total: 0, nextBefore: null }],
    ["/api/management-reviews", { reviews: [], total: 0, nextBefore: null }],
    ["/api/nonconformities", { nonconformities: [], total: 0, nextBefore: null }],
    ["/api/changes", {
      changes: [], total: 0, nextAfter: null,
      settings: { emergencyApprovalWindowHours: null, updatedAt: null, updatedBy: null },
    }],
    ["/api/incidents", {
      asOf: "2026-12-03T09:00:00Z", total: 0, nextBefore: null,
      summary: {
        totalIncidents: 0, openIncidents: 0, criticalOrHighOpen: 0, openBreaches: 0,
        breachDecisionPending: 0, breachesPastDeadline: 0, breachesDueSoon: 0, exerciseCount: 0,
      },
      settings: { breachDueSoonHours: null, severityTiers: [], art33Checklist: [], art34Checklist: [] },
      incidents: [],
    }],
    ["/api/documents", { limits: documentStorage ? documentLimits : null, documents: [], total: 0, nextBefore: null }],
    ["/api/migrations", {
      documentStorageAvailable: documentStorage, maxArchiveBytes: 8 * 1024 * 1024, maxEvidenceFileBytes: 8 * 1024 * 1024,
      allowedEvidenceTypes: ["application/pdf", "image/png", "image/jpeg", "text/plain", "text/csv"], imports: [], nextBefore: null,
    }],
    ["/api/trust-center", {
      documentStorageAvailable: documentStorage,
      settings: {
        slug: operator.workspaceId, publicUrl: `http://127.0.0.1:3000/trust/${operator.workspaceId}`,
        title: "Trust Center", summary: null, subprocessorsEnabled: false,
        updatedAt: null, updatedBy: null,
      },
      documents: [], publishedCount: 0, withdrawnCount: 0, subprocessors: [],
    }],
    ["/api/trust-center/access-requests", { requests: [], pendingCount: 0 }],
    ["/api/notifications", { settings: notificationSettings, channels: [], deliveries: [], nextAfter: null }],
    ["/api/processing-activities", {
      summary: {
        totalActive: 0, controllerCount: 0, processorCount: 0, withoutLegalBasis: 0, withoutRetention: 0,
        overdueReview: 0, dueSoonReview: 0, neverReviewed: 0, dpiaRequiredPending: 0, dpiaCompleted: 0,
        allActiveReviewedWithinInterval: false,
      },
      activities: [],
      nextBefore: null,
    }],
    ["/api/data-subject-requests", {
      canReadRequesterDetails: true,
      canManage: true,
      settings: { dueSoonDays: null, retentionDays: null, updatedAt: null },
      counts: { total: 0, open: 0, onTrack: 0, dueSoon: 0, overdue: 0, closedOnTime: 0, closedLate: 0, eligibleForRetention: 0 },
      requests: [],
      total: 0,
      nextBefore: null,
    }],
    ["/api/vulnerabilities/policy", {
      policy: {
        criticalDays: 30,
        highDays: 30,
        mediumDays: 90,
        lowDays: 180,
        defaultSeverityScale: "cvss_v3",
        closeMissingOnCompleteScan: false,
        isDefault: true,
        defaultSourceCitation: "FedRAMP POA&M (30/30/90/180 days)",
        updatedAt: null,
        updatedByMemberId: null,
        updatedBy: null,
      },
    }],
    ["/api/vulnerabilities", {
      vulnerabilities: [],
      nextBefore: null,
      summary: { total: 0, open: 0, inProgress: 0, openPastDue: 0, fixedOnTime: 0, fixedLate: 0, accepted: 0, falsePositive: 0 },
    }],
    ["/api/prowler-imports/settings", {
      settings: {
        expectedAccountId: null,
        accountSource: "unconfigured",
        configuredAwsConnectorAccountId: null,
        declaredAccountId: null,
        accountLocked: false,
        expectedChecks: [],
        expectedRegions: [],
        expectedServices: [],
        updatedByMemberId: null,
        updatedAt: null,
      },
      supportedVersionRange: "5.51.0..=5.54.0",
      supportedReleases: [
        {
          version: "5.51.0",
          releaseDate: "2026-11-19",
          ocsfVersion: "1.5.0",
          releaseNotesUrl: "https://github.com/prowler-cloud/prowler/releases/tag/5.51.0",
          reportingDocsUrl: "https://github.com/prowler-cloud/prowler/blob/5.51.0/docs/user-guide/cli/tutorials/reporting.mdx",
          mutelistDocsUrl: "https://github.com/prowler-cloud/prowler/blob/5.51.0/docs/user-guide/cli/tutorials/mutelist.mdx",
          ocsfSchemaUrl: "https://schema.ocsf.io/1.5.0/classes/detection_finding",
        },
        {
          version: "5.54.0",
          releaseDate: "2026-12-04",
          ocsfVersion: "1.5.0",
          releaseNotesUrl: "https://github.com/prowler-cloud/prowler/releases/tag/5.54.0",
          reportingDocsUrl: "https://github.com/prowler-cloud/prowler/blob/5.54.0/docs/user-guide/cli/tutorials/reporting.mdx",
          mutelistDocsUrl: "https://github.com/prowler-cloud/prowler/blob/5.54.0/docs/user-guide/cli/tutorials/mutelist.mdx",
          ocsfSchemaUrl: "https://schema.ocsf.io/1.5.0/classes/detection_finding",
        },
      ],
    }],
    ["/api/prowler-imports/catalog", {
      version: "5.54.0",
      supportedVersionRange: "5.51.0..=5.54.0",
      supportedReleases: [],
      checks: [],
      services: [],
    }],
    ["/api/prowler-imports", {
      imports: [],
      nextAfter: null,
    }],
    ["/api/iso-27001/readiness", {
      packActivated: false,
      readiness: null,
      soaSummary: {
        latestApproved: null,
        activeDraft: null,
        approvedCount: 0,
        canSeedFromAdopted: false,
        adoptedIsoControlCount: 0,
      },
      riskSummary: {
        methodDocumented: false,
        methodUpdatedAt: null,
        totalRisks: 0,
        untreatedCount: 0,
        acceptedWithoutApprovalCount: 0,
        overdueTreatmentItemCount: 0,
        latestSnapshot: null,
        snapshotCount: 0,
      },
      clauses: [],
      traceability: [],
      gaps: [],
      reviewerDispositions: [],
    }],
  ];
  for (const [path, body] of pages) ok(path, { access: operator, ...body });
  ok("/api/external-findings/message-templates", []);
  ok("/api/workspace/setup-check", {
    access: operator, checkedAt: "2026-12-03T09:30:00Z", ready: true, probes, nextStep: "open_github_connection",
  });
  ok("/api/installation/identity", {
    access: operator, identity: { mode: "production", collectionPaused: false },
  });
  ok("/api/recovery/drills", {
    access: operator, drills: [], nextBefore: null,
  });
  ok("/api/connector-coverage", coverage());
  ok("/api/workspace/setup-checklist", freshChecklist);
  // Home reads the GitHub connection beside the overview.
  ok("/api/connectors/github/coverage", {
    workspaceId: operator.workspaceId, memberId: operator.memberId, configured: false, repository: null,
    scopeStatus: "not_configured", lastVerifiedAt: null, asOf: "2026-12-03T09:00:00Z", coverage: null, cadence: null,
    freshness: "unknown",
  });
  ok("/api/connectors/github/schedule", {
    workspaceId: operator.workspaceId, memberId: operator.memberId, configured: false, requiresScopeRefresh: false,
    schedule: null, runs: [], nextBefore: null,
  });
  ok("/api/remediations", {
    workspaceId: operator.workspaceId, memberId: operator.memberId, tasks: [], nextBefore: null,
  });
  ok("/api/remediations/github", {
    workspaceId: operator.workspaceId, memberId: operator.memberId, tasks: [], nextBefore: null,
  });
  ok("/api/connectors/inventory", { access: operator, connectors: [disconnected("github")] });
  ok(connPath(connections.github.path), connections.github.notSetUp);
  ok(connPath(connections.aws.path), connections.aws.notSetUp);
  ok(connPath(connections.googleCloud.path), connections.googleCloud.notSetUp);
  ok(connPath(connections.azure.path), { ...connections.azure.connected, configured: false, health: "not_configured", subscriptions: [], tenantId: null, clientId: null, credentialSource: null, schedule: null, lastRun: null, nextRunAt: null, results: [] });
  ok(connPath(connections.entra.path), connections.entra.notSetUp);
  ok(connPath(connections.okta.path), connections.okta.notSetUp);
  ok(connPath(connections.rippling.path), connections.rippling.notSetUp);
  ok(connPath(connections.jumpcloud.path), connections.jumpcloud.notSetUp);
  ok(connPath(connections.supabase.path), connections.supabase.notSetUp);
  ok(connPath(connections.vercel.path), connections.vercel.notSetUp);
  ok(connPath(connections.cloudflare.path), connections.cloudflare.notSetUp);
  ok(connPath(connections.netlify.path), connections.netlify.notSetUp);
  ok(connPath(connections.heroku.path), connections.heroku.notSetUp);
  ok(connPath(connections.render.path), connections.render.notSetUp);
  ok(connPath(connections.digitalocean.path), connections.digitalocean.notSetUp);
  ok(connPath(connections.mongodbAtlas.path), connections.mongodbAtlas.notSetUp);
  ok(connPath(connections.intune.path), connections.intune.notSetUp);
  ok(connPath(connections.jamfPro.path), connections.jamfPro.notSetUp);
  ok(connPath(connections.kandji.path), connections.kandji.notSetUp);
  ok(connPath(connections.azureDevOps.path), connections.azureDevOps.notSetUp);
  ok(connPath(connections.bitbucket.path), connections.bitbucket.notSetUp);
  ok(connPath(connections.gitlab.path), connections.gitlab.notSetUp);
  ok(connPath(connections.crowdstrikeFalcon.path), connections.crowdstrikeFalcon.notSetUp);
  ok(connPath(connections.microsoftDefenderEndpoint.path), connections.microsoftDefenderEndpoint.notSetUp);
  ok(connPath(connections.datadog.path), connections.datadog.notSetUp);
  ok(connPath(connections.knowbe4.path), connections.knowbe4.notSetUp);
  ok(connPath(connections.onepassword.path), connections.onepassword.notSetUp);
  ok(connPath(connections.pagerduty.path), connections.pagerduty.notSetUp);
  ok(connPath(connections.bamboohr.path), connections.bamboohr.notSetUp);
  ok(connPath(connections.deel.path), connections.deel.notSetUp);
  ok(connPath(connections.jira.path), connections.jira.notSetUp);
  ok(connPath(connections.linear.path), connections.linear.notSetUp);
  ok(connPath(connections.snyk.path), connections.snyk.notSetUp);
  // The five connectors that share one connection screen, as a server without their settings answers them.
  ok("/api/connectors/fleet", { access: operator, configured: false, health: "not_configured", healthReason: null, disconnected: false, schedule: null, nextRunAt: null, running: false, latestRun: null, apiHost: null, teamId: null, permissions: [], parameters: { excludedPlatforms: [], maxDaysSinceLastSeen: null } });
  ok("/api/connectors/personio", { access: operator, configured: false, health: "not_configured", healthReason: null, disconnected: false, schedule: null, nextRunAt: null, running: false, latestRun: null, scopeId: null, permissions: [], parameters: {} });
  ok("/api/connectors/auth0", { access: operator, configured: false, health: "not_configured", healthReason: null, disconnected: false, schedule: null, nextRunAt: null, running: false, latestRun: null, scopeId: null, permissions: [], parameters: {} });
  ok("/api/connectors/tailscale", { access: operator, configured: false, health: "not_configured", healthReason: null, disconnected: false, schedule: null, nextRunAt: null, running: false, latestRun: null, scopeId: null, permissions: [], parameters: { excludedOperatingSystems: [] } });
  ok("/api/connectors/sentinelone", { access: operator, configured: false, health: "not_configured", healthReason: null, disconnected: false, schedule: null, nextRunAt: null, running: false, latestRun: null, scopeId: null, permissions: [], parameters: { excludedMachineTypes: [], maxDaysSinceLastActive: null } });
  ok("/api/connectors/oci", { access: operator, configured: false, health: "not_configured", healthReason: null, disconnected: false, schedule: null, nextRunAt: null, running: false, latestRun: null, target: null, permissions: [], parameters: {  } });
  ok("/api/connectors/anthropic", { access: operator, configured: false, health: "not_configured", healthReason: null, disconnected: false, schedule: null, nextRunAt: null, running: false, latestRun: null, target: null, permissions: [], parameters: { maxKeyAgeDays: null, leaverGraceDays: null, maxRosterAgeDays: null } });
  ok("/api/connectors/openai", { access: operator, configured: false, health: "not_configured", healthReason: null, disconnected: false, schedule: null, nextRunAt: null, running: false, latestRun: null, target: null, permissions: [] });
  ok("/api/connectors/clerk", { access: operator, configured: false, health: "not_configured", healthReason: null, disconnected: false, schedule: null, nextRunAt: null, running: false, latestRun: null, target: null, permissions: [] });
  ok("/api/connectors/doppler", { access: operator, configured: false, health: "not_configured", healthReason: null, disconnected: false, schedule: null, nextRunAt: null, running: false, latestRun: null, target: null, permissions: [] });
  ok("/api/connectors/kubernetes", { access: operator, configured: false, health: "not_configured", healthReason: null, disconnected: false, schedule: null, nextRunAt: null, running: false, latestRun: null, target: null, permissions: [], parameters: { excludedMembers: [], ssoEnforcesMfa: false } });
  ok("/api/connectors/sentry", { access: operator, configured: false, health: "not_configured", healthReason: null, disconnected: false, schedule: null, nextRunAt: null, running: false, latestRun: null, target: null, permissions: [], parameters: { excludedMembers: [], ssoEnforcesMfa: false } });
  ok("/api/connectors/posthog", { access: operator, configured: false, health: "not_configured", healthReason: null, disconnected: false, schedule: null, nextRunAt: null, running: false, latestRun: null, target: null, permissions: [] });
  ok("/api/connectors/notion", { access: operator, configured: false, health: "not_configured", healthReason: null, disconnected: false, schedule: null, nextRunAt: null, running: false, latestRun: null, target: null, permissions: [], parameters: { allowedEmailDomains: [] } });
  ok("/api/connectors/confluence", { access: operator, configured: false, health: "not_configured", healthReason: null, disconnected: false, schedule: null, nextRunAt: null, running: false, latestRun: null, target: null, permissions: [], parameters: { excludedSpaces: [] } });
  ok("/api/connectors/zendesk", { access: operator, configured: false, health: "not_configured", healthReason: null, disconnected: false, schedule: null, nextRunAt: null, running: false, latestRun: null, target: null, permissions: [], parameters: { excludedMembers: [] } });
  ok("/api/connectors/sophos-central", { access: operator, configured: false, health: "not_configured", healthReason: null, disconnected: false, schedule: null, nextRunAt: null, running: false, latestRun: null, clientId: null, tenantId: null, dataRegion: null, roles: [], parameters: { maxDaysSinceLastSeen: null, maxComputersWithoutSerial: null, excludedSerialNumbers: null } });
  ok("/api/connectors/snowflake", { access: operator, configured: false, health: "not_configured", healthReason: null, disconnected: false, schedule: null, nextRunAt: null, running: false, latestRun: null, account: null, user: null, role: null, warehouse: null, credentialSource: null, healthCoverageReason: null, setupGuide: "", permissions: [], parameters: { leaverGraceDays: null, maxRosterAgeDays: null } });
  ok("/api/connectors/tenable-vm", { access: operator, configured: false, health: "not_configured", healthReason: null, disconnected: false, schedule: null, nextRunAt: null, running: false, latestRun: null, deployment: null, scopeId: null, credentialSource: null, healthCoverageReason: null, permissions: [], parameters: { scanWindowDays: null, criticalDays: null, highDays: null, inScopeAssets: [], slaScanWindowDays: null, slaInScopeAssets: [] } });
  ok("/api/connectors/qualys-vmdr", { access: operator, configured: false, health: "not_configured", healthReason: null, disconnected: false, schedule: null, nextRunAt: null, running: false, latestRun: null, platform: null, scopeId: null, credentialSource: null, healthCoverageReason: null, permissions: [], parameters: { scanWindowDays: null, criticalDays: null, highDays: null, inScopeHosts: [], slaScanWindowDays: null, slaInScopeHosts: [] } });
  ok(connPath(connections.slack.path), connections.slack.notConnected);
  ok("/api/email-domains", emailDomains.empty);
  ok("/api/people-joins", peopleJoins.empty);
  // GitHub's connection form and what the server says about itself, as a fresh install answers them.
  ok("/api/connectors/github/settings", {
    access: operator,
    provider: "github",
    fields: [{ key: "OPEN_COMPLIANCE_GITHUB_APP_ID", label: "App ID", hint: "", secret: false, optional: false, alternative: false, source: "unset" }],
    turnedOff: false,
    canSaveSecrets: true,
    unreadable: [],
  });
  ok("/api/connectors/server-setup", { access: operator, origin: "http://127.0.0.1:4173", hostInstall: false });
  ok("/api/connectors/google-workspace/status", googleWorkspace.notConnected.status);
  ok("/api/connectors/google-workspace/latest", googleWorkspace.notConnected.latest);

  workspaceReplyCache.set(documentStorage, replies);
  return replies;
}

/**
 * Answers every request the operator's views make via a single route dispatcher (so callers' later `page.route`
 * overrides win via LIFO without registering ~70 routes per test). Returns any unanswered requests, each answered 503.
 */
export async function mockOperatorWorkspace(page: Page, { documentStorage = true }: WorkspaceOptions = {}) {
  const unanswered: string[] = [];
  const replies = buildWorkspaceReplies(documentStorage);
  await page.route("**/api/**", (route) => {
    const url = new URL(route.request().url());
    const exact = replies.get(url.pathname);
    if (exact) {
      return route.fulfill(exact.status === undefined ? { json: exact.json } : { status: exact.status, json: exact.json });
    }
    if (url.pathname === "/api/check-summaries") {
      return route.fulfill({ json: checkSummaryPage({ access: operator, checks: [] }, route.request().url()) });
    }
    if (/^\/api\/checks\/[^/?]+$/.test(url.pathname)) {
      return route.fulfill({ status: 404, json: { error: "not_found" } });
    }
    unanswered.push(`${route.request().method()} ${url.pathname}`);
    return route.fulfill({ status: 503, json: { error: "unavailable" } });
  });
  return { unanswered };
}
