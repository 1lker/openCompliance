import { translate } from "../i18n/securityOperations";
import type { ConnectorProvider } from "../connectors/transport";

export type FormattedPermission = {
  /** Localized description of what the permission reads. */
  label: string;
  /** Raw provider scope or IAM action shown as secondary text when distinct from `label`. */
  raw?: string;
};

/**
 * Map exact provider scope and action strings to catalogue keys. A provider-specific
 * key takes precedence when the same scope has different meanings.
 */
const PROVIDER_PERMISSION_KEYS: Partial<Record<ConnectorProvider, Record<string, string>>> = {
  linear: {
    read: "permissions.readWorkspaceIssuesAndProjects",
  },
  bamboohr: {
    employee: "permissions.readEmployeeDirectory",
  },
  kandji: {
    "Device information": "permissions.readDeviceInformation",
    FileVault: "permissions.readFileVaultEncryptionStatus",
  },
};

const EXACT_PERMISSION_KEYS: Record<string, string> = {
  // Cloud scopes whose original labels use the generic scope formatter.
  "autoscaling:DescribeLaunchConfigurations": "permissions.autoscalingDescribeLaunchConfigurations",
  "bedrock-agentcore:GetAgentRuntime": "permissions.bedrockAgentcoreGetAgentRuntime",
  "bedrock-agentcore:GetBrowser": "permissions.bedrockAgentcoreGetBrowser",
  "bedrock-agentcore:GetCodeInterpreter": "permissions.bedrockAgentcoreGetCodeInterpreter",
  "bedrock-agentcore:GetGateway": "permissions.bedrockAgentcoreGetGateway",
  "bedrock-agentcore:ListAgentRuntimes": "permissions.bedrockAgentcoreListAgentRuntimes",
  "bedrock-agentcore:ListBrowsers": "permissions.bedrockAgentcoreListBrowsers",
  "bedrock-agentcore:ListCodeInterpreters": "permissions.bedrockAgentcoreListCodeInterpreters",
  "bedrock-agentcore:ListGateways": "permissions.bedrockAgentcoreListGateways",
  "codebuild:BatchGetProjects": "permissions.codebuildBatchGetProjects",
  "codebuild:ListProjects": "permissions.codebuildListProjects",
  "dms:DescribeReplicationInstances": "permissions.dmsDescribeReplicationInstances",
  "elasticloadbalancing:DescribeLoadBalancers": "permissions.elasticloadbalancingDescribeLoadBalancers",
  "elasticloadbalancing:DescribeTargetGroups": "permissions.elasticloadbalancingDescribeTargetGroups",
  "elasticloadbalancing:DescribeTargetHealth": "permissions.elasticloadbalancingDescribeTargetHealth",
  "elasticmapreduce:DescribeCluster": "permissions.elasticmapreduceDescribeCluster",
  "elasticmapreduce:GetBlockPublicAccessConfiguration": "permissions.elasticmapreduceGetBlockPublicAccessConfiguration",
  "elasticmapreduce:ListClusters": "permissions.elasticmapreduceListClusters",
  "elasticmapreduce:ListInstances": "permissions.elasticmapreduceListInstances",
  "kafka:ListClustersV2": "permissions.kafkaListClustersV2",
  "sagemaker:DescribeNotebookInstance": "permissions.sagemakerDescribeNotebookInstance",
  "sagemaker:ListNotebookInstances": "permissions.sagemakerListNotebookInstances",
  "essentialcontacts.contacts.list": "permissions.essentialcontactsContactsList",
  "monitoring.alertPolicies.list": "permissions.monitoringAlertPoliciesList",
  "securitycentermanagement.securityCenterServices.list": "permissions.securitycentermanagementSecurityCenterServicesList",

  // GitHub
  "administration:read": "permissions.readRepositoryAdministration",
  "contents:read": "permissions.readRepositoryContents",
  "issues:read": "permissions.readIssues",
  "members:read": "permissions.readOrganizationMembers",
  "metadata:read": "permissions.readRepositoryMetadata",
  "organization_administration:read": "permissions.readOrganizationAdministration",
  "pull_requests:read": "permissions.readPullRequests",
  "secret_scanning_alerts:read": "permissions.readSecretScanningAlerts",
  "security_events:read": "permissions.readCodeScanningAlerts",
  "vulnerability_alerts:read": "permissions.readDependabotAlerts",

  // Google Workspace OAuth scopes
  "https://www.googleapis.com/auth/admin.directory.device.chromeos.readonly": "permissions.readChromeOSDevices",
  "https://www.googleapis.com/auth/admin.directory.device.mobile.readonly": "permissions.readMobileDevices",
  "https://www.googleapis.com/auth/admin.directory.group.member.readonly": "permissions.readGroupMemberships",
  "https://www.googleapis.com/auth/admin.directory.orgunit.readonly": "permissions.readOrganizationalUnits",
  "https://www.googleapis.com/auth/admin.directory.rolemanagement.readonly": "permissions.readAdminRoleAssignments",
  "https://www.googleapis.com/auth/admin.directory.user.readonly": "permissions.readDirectoryUsers",
  "https://www.googleapis.com/auth/apps.alerts": "permissions.readAlertCenterAlerts",
  "https://www.googleapis.com/auth/chrome.management.policy.readonly": "permissions.readChromeBrowserPolicies",
  "https://www.googleapis.com/auth/chrome.management.reports.readonly": "permissions.readChromeBrowserAndExtensionReports",
  "https://www.googleapis.com/auth/cloud-identity.policies.readonly": "permissions.readCloudIdentitySecurityPolicies",

  // Microsoft Graph / Entra / Intune / Defender
  "AuditLog.Read.All": "permissions.readAuditAndSignInLogs",
  "AuditLogsQuery-Entra.Read.All": "permissions.readEntraAuditLogQueries",
  "AuditLogsQuery-Exchange.Read.All": "permissions.readExchangeAuditLogQueries",
  "AuditLogsQuery-OneDrive.Read.All": "permissions.readOneDriveAuditLogQueries",
  "AuditLogsQuery-SharePoint.Read.All": "permissions.readSharePointAuditLogQueries",
  "BackupRestore-Configuration.Read.All": "permissions.readMicrosoft365BackupConfiguration",
  "BackupRestore-Control.Read.All": "permissions.readMicrosoft365BackupStatus",
  "BackupRestore-Restore.Read.All": "permissions.readMicrosoft365RestoreSessions",
  "Device.Read.All": "permissions.readDirectoryDevices",
  "DeviceManagementConfiguration.Read.All": "permissions.readIntuneDeviceConfigurations",
  "DeviceManagementManagedDevices.Read.All": "permissions.readIntuneManagedDevices",
  "Directory.Read.All": "permissions.readDirectoryData",
  "GroupMember.ReadBasic.All": "permissions.readGroupMemberships",
  "IdentityRiskEvent.Read.All": "permissions.readIdentityRiskDetections",
  "Machine.Read.All": "permissions.readDefenderDevices",
  "Policy.Read.All": "permissions.readTenantSecurityPolicies",
  "RoleEligibilitySchedule.Read.Directory": "permissions.readPrivilegedRoleEligibilitySchedules",
  "PrivilegedEligibilitySchedule.Read.AzureADGroup": "permissions.readPrivilegedGroupEligibilitySchedules",
  "RoleManagement.Read.Directory": "permissions.readDirectoryRoleAssignments",
  "SecurityAlert.Read.All": "permissions.readSecurityAlerts",
  "SecurityEvents.Read.All": "permissions.readSecurityScoresAndEvents",
  "SecurityIncident.Read.All": "permissions.readSecurityIncidents",
  "SharePointTenantSettings.Read.All": "permissions.readSharePointTenantSettings",
  "User.Read.All": "permissions.readAllUsers",
  "Vulnerability.Read.All": "permissions.readDeviceVulnerabilities",

  // Azure DevOps
  "vso.advsec": "permissions.readAdvancedSecurityAlerts",
  "vso.auditlog": "permissions.readAuditLog",
  "vso.code": "permissions.readRepositoriesAndPullRequests",
  "vso.graph": "permissions.readUsersAndGroups",
  "vso.memberentitlementmanagement": "permissions.readMemberEntitlements",
  "vso.project": "permissions.readProjectsAndTeams",

  // Bitbucket
  "read:pullrequest:bitbucket": "permissions.readPullRequests",
  "read:repository:bitbucket": "permissions.readRepositories",
  "read:workspace:bitbucket": "permissions.readWorkspaceSettingsAndMembers",

  // Cloudflare
  "Account Settings Read": "permissions.readAccountSettings",
  "Zone Read": "permissions.readZones",
  "Zone Settings Read": "permissions.readZoneSettings",
  "Zone WAF Read": "permissions.readZoneWAFRules",

  // CrowdStrike Falcon
  "Alerts: READ": "permissions.readAlerts",
  "Assets: READ": "permissions.readAssets",
  "Hosts: READ": "permissions.readHosts",
  "Network scanning: READ": "permissions.readNetworkScanning",
  "Sensor update policies: READ": "permissions.readSensorUpdatePolicies",
  "Vulnerabilities: READ": "permissions.readVulnerabilities",

  // Datadog
  logs_read_archives: "permissions.readLogArchives",
  logs_read_config: "permissions.readLogConfiguration",
  monitors_read: "permissions.readMonitors",
  security_monitoring_rules_read: "permissions.readSecurityMonitoringRules",

  // Deel
  "people:read": "permissions.readPeopleDirectory",
  "worker:read": "permissions.readWorkerRecords",

  // DigitalOcean
  "actions:read": "permissions.readAccountActions",
  "app:read": "permissions.readAppPlatformApps",
  "block_storage:read": "permissions.readBlockStorageVolumes",
  "cdn:read": "permissions.readCDNEndpoints",
  "certificate:read": "permissions.readTLSCertificates",
  "database:read": "permissions.readManagedDatabases",
  "droplet:read": "permissions.readDroplets",
  "firewall:read": "permissions.readCloudFirewalls",
  "image:read": "permissions.readImages",
  "insights:read": "permissions.readUptimeAndInsights",
  "kubernetes:read": "permissions.readKubernetesClusters",
  "load_balancer:read": "permissions.readLoadBalancers",
  "microvm:read": "permissions.readMicroVMs",
  "monitoring:read": "permissions.readMonitoringAlerts",
  "project:read": "permissions.readProjects",
  "regions:read": "permissions.readRegions",
  "security:read": "permissions.readSecuritySettings",
  "sizes:read": "permissions.readInstanceSizes",
  "snapshot:read": "permissions.readSnapshots",
  "spaces:read": "permissions.readSpacesBuckets",
  "spaces_key:read": "permissions.readSpacesAccessKeys",
  "ssh_key:read": "permissions.readSSHKeys",
  "tag:read": "permissions.readTags",
  "vpc:read": "permissions.readVPCNetworks",

  // GitLab
  read_api: "permissions.readAPIAccess",

  // Jira
  "read:jira-user": "permissions.readJiraUsers",
  "read:jira-work": "permissions.readJiraProjectsAndIssues",
  "read:servicedesk-request": "permissions.readJiraServiceManagementRequests",

  // JumpCloud
  "directoryinsights.readonly": "permissions.readDirectoryInsightsEvents",
  "organizations.readonly": "permissions.readOrganizations",
  "providers.readonly": "permissions.readProviderDetails",
  "systeminsights.readonly": "permissions.readSystemInsightsData",
  "systems.readonly": "permissions.readManagedSystems",
  "users.readonly": "permissions.readDirectoryUsers",

  // MongoDB Atlas
  ORG_READ_ONLY: "permissions.organizationReadOnlyAccess",
  GROUP_READ_ONLY: "permissions.projectReadOnlyAccess",

  // Okta
  "okta.groups.read": "permissions.readGroups",
  "okta.logStreams.read": "permissions.readLogStreams",
  "okta.policies.read": "permissions.readSecurityPolicies",
  "okta.roles.read": "permissions.readAdminRoles",
  "okta.users.read": "permissions.readUsers",

  // 1Password
  "audit-events.view": "permissions.viewAuditEvents",
  "users.view": "permissions.viewUsers",

  // PagerDuty
  "audit_records.read": "permissions.readAuditRecords",
  "escalation_policies.read": "permissions.readEscalationPolicies",
  "incident_reviews.read": "permissions.readIncidentReviews",
  "incidents.read": "permissions.readIncidents",
  "oncalls.read": "permissions.readOnCallSchedules",
  "schedules.read": "permissions.readSchedules",
  "services.read": "permissions.readServices",
  "users.read": "permissions.readUsers",

  // People joins
  "inherited:hr-roster": "permissions.hRPeopleRosterAndUploadedRecords",

  // Rippling
  "devices.read": "permissions.readManagedDevices",
  "workers.read": "permissions.readWorkerDirectory",

  // Slack
  "admin.users:read": "permissions.readOrganizationUsers",
  "users:read": "permissions.readWorkspaceMembers",
  "users:read.email": "permissions.readMemberEmailAddresses",

  // Supabase
  advisors_read: "permissions.readSecurityAdvisors",
  auth_config_read: "permissions.readAuthenticationConfiguration",
  backups_read: "permissions.readDatabaseBackups",
  database_network_restrictions_read: "permissions.readDatabaseNetworkRestrictions",
  database_ssl_config_read: "permissions.readDatabaseSSLConfiguration",
  members_read: "permissions.readOrganizationMembers",
  organization_admin_read: "permissions.readOrganizationSettings",
  organization_projects_read: "permissions.readOrganizationProjects",
  storage_read: "permissions.readStorageBuckets",

  // Vercel
  "defaultDeploymentProtection:read": "permissions.readDefaultDeploymentProtection",
  "domainCertificate:list,read": "permissions.readDomainTLSCertificates",
  "drain:list,read": "permissions.readLogDrains",
  "ipBlocking:list,read": "permissions.readIPBlockingRules",
  "project:list,read": "permissions.readProjects",
  "projectDomain:list,read": "permissions.readProjectDomains",
  "projectEnvVars:list,read": "permissions.readProjectEnvironmentVariables",
  "samlConfig:read": "permissions.readSAMLSSOConfiguration",
  "sharedEnvVars:list,read": "permissions.readSharedEnvironmentVariables",
  "team:read": "permissions.readTeamSettings",
  "teamFellowMembership:list": "permissions.listTeamMembers",
};

const AWS_SERVICES: Record<string, string> = {
  "access-analyzer": "IAM Access Analyzer",
  account: "AWS Account",
  acm: "Certificate Manager",
  backup: "AWS Backup",
  cloudfront: "CloudFront",
  cloudtrail: "CloudTrail",
  cloudwatch: "CloudWatch",
  config: "AWS Config",
  dax: "DynamoDB Accelerator",
  ec2: "EC2",
  ecr: "ECR",
  elasticache: "ElastiCache",
  elasticfilesystem: "EFS",
  es: "OpenSearch",
  guardduty: "GuardDuty",
  iam: "IAM",
  identitystore: "IAM Identity Center",
  inspector2: "Amazon Inspector",
  kms: "KMS",
  lambda: "Lambda",
  logs: "CloudWatch Logs",
  rds: "RDS",
  redshift: "Redshift",
  "redshift-serverless": "Redshift Serverless",
  s3: "S3",
  securityhub: "Security Hub",
  sns: "SNS",
  sqs: "SQS",
  ssm: "Systems Manager",
  sso: "IAM Identity Center",
};

const GCP_SERVICES: Record<string, string> = {
  appengine: "App Engine",
  backupdr: "Backup and DR",
  bigquery: "BigQuery",
  cloudfunctions: "Cloud Functions",
  cloudkms: "Cloud KMS",
  cloudsecurityscanner: "Web Security Scanner",
  cloudsql: "Cloud SQL",
  compute: "Compute Engine",
  container: "GKE",
  iam: "IAM",
  logging: "Cloud Logging",
  osconfig: "OS Config",
  resourcemanager: "Resource Manager",
  run: "Cloud Run",
  securitycenter: "Security Command Center",
  serviceusage: "Service Usage",
  storage: "Cloud Storage",
};

const AZURE_NAMESPACES: Record<string, string> = {
  get "Microsoft.Authorization"() { return translate("permissions.rbac"); },
  "Microsoft.Compute": "Azure Compute",
  "Microsoft.ContainerService": "AKS",
  "Microsoft.DataProtection": "Azure Backup",
  "Microsoft.GuestConfiguration": "Azure Machine Configuration",
  "Microsoft.Insights": "Azure Monitor",
  "Microsoft.KeyVault": "Azure Key Vault",
  "Microsoft.Network": "Azure Networking",
  "Microsoft.OperationalInsights": "Log Analytics",
  "Microsoft.RecoveryServices": "Recovery Services",
  "Microsoft.ResourceGraph": "Azure Resource Graph",
  "Microsoft.Security": "Microsoft Defender for Cloud",
  "Microsoft.Sql": "Azure SQL",
  "Microsoft.Storage": "Azure Storage",
  "Microsoft.Web": "Azure App Service",
};

const ACRONYMS = new Map<string, string>([
  ["acl", "ACL"],
  ["api", "API"],
  ["cdn", "CDN"],
  ["db", "DB"],
  ["dns", "DNS"],
  ["dr", "DR"],
  ["ebs", "EBS"],
  ["ec2", "EC2"],
  ["ecr", "ECR"],
  ["efs", "EFS"],
  ["iam", "IAM"],
  ["id", "ID"],
  ["ip", "IP"],
  ["ips", "IPs"],
  ["kms", "KMS"],
  ["mfa", "MFA"],
  ["nsg", "NSG"],
  ["os", "OS"],
  ["pim", "PIM"],
  ["rbac", "RBAC"],
  ["rds", "RDS"],
  ["rdp", "RDP"],
  ["s3", "S3"],
  ["saml", "SAML"],
  ["scc", "SCC"],
  ["sql", "SQL"],
  ["ssh", "SSH"],
  ["ssl", "SSL"],
  ["ssm", "SSM"],
  ["sso", "SSO"],
  ["tls", "TLS"],
  ["url", "URL"],
  ["urls", "URLs"],
  ["vm", "VM"],
  ["vms", "VMs"],
  ["vpc", "VPC"],
  ["vpcs", "VPCs"],
  ["waf", "WAF"],
]);

function splitWords(token: string): string {
  const spaced = token
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .replace(/([A-Z]+)([A-Z][a-z])/g, "$1 $2")
    .replace(/[_-]+/g, " ")
    .trim();
  return spaced
    .split(/\s+/)
    .map((word) => {
      const lower = word.toLowerCase();
      return ACRONYMS.get(lower) ?? lower;
    })
    .join(" ");
}

function dedupeAdjacentWords(text: string): string {
  return text.replace(/\b([a-z0-9]+)\s+\1\b/gi, "$1").replace(/\s+/g, " ").trim();
}

/** Preserve the provider spelling for a resource we have not seen yet. */
function resourceLabel(resource: string, policy = false): string {
  const key = resource.toLowerCase().replaceAll(" ", "_");
  if (!/^[a-z0-9_]+$/.test(key)) return resource;
  const section = policy ? "policyResources" : "resources";
  return translate(`permissions.${section}.${key}`, { defaultValue: resource });
}

function formatAwsPermission(permission: string): string | null {
  const colon = permission.indexOf(":");
  if (colon <= 0) return null;
  const service = permission.slice(0, colon);
  const action = permission.slice(colon + 1);
  const serviceName = AWS_SERVICES[service];
  if (!serviceName) return null;

  const verbMatch = /^(BatchGet|Describe|Filter|Generate|Get|List|Lookup)([A-Z].*)$/.exec(action);
  const verb = verbMatch?.[1];
  const key = verb === "List" ? "permissions.list" : verb === "Generate" ? "permissions.generate" : "permissions.read";
  const resource = resourceLabel(splitWords(verbMatch?.[2] ?? action));
  return dedupeAdjacentWords(translate(key, { service: serviceName, resource }));
}

function formatAzurePermission(permission: string): string | null {
  if (!permission.startsWith("Microsoft.")) return null;
  const parts = permission.split("/");
  if (parts.length < 3) return null;
  const [namespace, ...rest] = parts;
  const action = rest.at(-1)?.toLowerCase();
  const resourceSegments = rest.slice(0, -1).filter((segment) => segment.toLowerCase() !== "latest");
  const service = AZURE_NAMESPACES[namespace!]
    ?? translate("permissions.azureService", { service: namespace!.replace(/^Microsoft\./, "") });
  const resource = resourceLabel(resourceSegments.map(splitWords).join(" "));
  return dedupeAdjacentWords(action === "read"
    ? translate("permissions.read", { service, resource })
    : translate("permissions.custom", { verb: splitWords(action ?? "read"), service, resource }));
}

function formatGcpPermission(permission: string): string | null {
  const parts = permission.split(".");
  if (parts.length !== 3) return null;
  const [service, resource, verbRaw] = parts;
  const serviceName = GCP_SERVICES[service!];
  if (!serviceName) return null;
  const target = { service: serviceName, resource: resourceLabel(splitWords(resource!), verbRaw === "getIamPolicy") };
  if (verbRaw === "getIamPolicy") return dedupeAdjacentWords(translate("permissions.iamPolicy", target));
  if (verbRaw === "list") return dedupeAdjacentWords(translate("permissions.list", target));
  if (verbRaw === "get") return dedupeAdjacentWords(translate("permissions.read", target));
  return dedupeAdjacentWords(translate("permissions.custom", { ...target, verb: splitWords(verbRaw!) }));
}

// Some providers supply descriptions instead of machine-readable scopes.
const DESCRIPTION_KEYS = [
  "permissions.viewOrganization",
  "permissions.viewProjects",
  "permissions.viewHistory",
  "permissions.reportingApi",
  "permissions.organizationAuditKey",
];

function permissionDescription(description: string): string {
  const key = DESCRIPTION_KEYS.find((candidate) => translate(candidate, { lng: "en" }) === description);
  return key ? translate(key) : description;
}

/**
 * Formats a provider permission string into a localized label and an optional raw scope token.
 * Strings that already include a parenthesized raw scope (e.g. `View Organization (org.read)`)
 * are split cleanly; descriptions with no machine scope omit `raw`.
 */
export function formatPermission(permission: string, provider?: ConnectorProvider): FormattedPermission {
  const trimmed = permission.trim();
  const overrides = provider ? PROVIDER_PERMISSION_KEYS[provider] : undefined;
  if (overrides && Object.hasOwn(overrides, trimmed)) {
    return { label: translate(overrides[trimmed]!), raw: trimmed };
  }
  if (Object.hasOwn(EXACT_PERMISSION_KEYS, trimmed)) {
    return { label: translate(EXACT_PERMISSION_KEYS[trimmed]!), raw: trimmed };
  }

  // Pattern like "View Organization (org.read)" where the scope sits in parentheses at the end.
  // Require a machine separator (`.`, `_`, or `:`) so hyphenated English qualifiers such as
  // `"KnowBe4 Reporting API (read-only)"` remain whole labels.
  const parenScope = /^(.+?)\s+\(([a-z0-9_.:-]+)\)$/.exec(trimmed);
  if (parenScope && /[._:]/.test(parenScope[2]!)) {
    return { label: permissionDescription(parenScope[1]!), raw: parenScope[2]! };
  }

  const aws = formatAwsPermission(trimmed);
  if (aws) return { label: aws, raw: trimmed };

  const azure = formatAzurePermission(trimmed);
  if (azure) return { label: azure, raw: trimmed };

  const gcp = formatGcpPermission(trimmed);
  if (gcp) return { label: gcp, raw: trimmed };

  // Already a human-readable description with spaces and no URL/machine separator pattern.
  if (/\s/.test(trimmed) && !/^https?:\/\//.test(trimmed)) {
    return { label: permissionDescription(trimmed) };
  }

  // Generic fallback for any future machine scope token.
  const stripped = trimmed.replace(/^https?:\/\/[^/]+\//, "");
  const humanized = splitWords(stripped.replace(/[/:.]/g, " "));
  const label = humanized ? humanized[0]!.toUpperCase() + humanized.slice(1) : trimmed;
  return label !== trimmed ? { label, raw: trimmed } : { label: trimmed };
}
