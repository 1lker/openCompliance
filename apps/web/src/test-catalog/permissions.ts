import type { ConnectorProvider } from "../connectors/transport";

export type FormattedPermission = {
  /** Plain-English description of what the permission reads. */
  label: string;
  /** Raw provider scope or IAM action shown as secondary text when distinct from `label`. */
  raw?: string;
};

/**
 * Known plain-English descriptions keyed by exact provider scope / action string.
 * Provider-specific ambiguities (such as `read` on Heroku vs Linear) are handled first via
 * `PROVIDER_PERMISSION_LABELS`.
 */
const PROVIDER_PERMISSION_LABELS: Partial<Record<ConnectorProvider, Record<string, string>>> = {
  heroku: {
    identity: "Read account identity",
    read: "Read account, teams, and apps",
  },
  linear: {
    read: "Read workspace issues and projects",
  },
  bamboohr: {
    employee: "Read employee directory",
  },
  kandji: {
    "Device information": "Read device information",
    FileVault: "Read FileVault encryption status",
  },
};

const EXACT_PERMISSION_LABELS: Record<string, string> = {
  // GitHub
  "administration:read": "Read repository administration",
  "contents:read": "Read repository contents",
  "issues:read": "Read issues",
  "members:read": "Read organization members",
  "metadata:read": "Read repository metadata",
  "organization_administration:read": "Read organization administration",
  "pull_requests:read": "Read pull requests",
  "secret_scanning_alerts:read": "Read secret scanning alerts",
  "security_events:read": "Read code scanning alerts",
  "vulnerability_alerts:read": "Read Dependabot alerts",

  // Google Workspace OAuth scopes
  "https://www.googleapis.com/auth/admin.directory.device.chromeos.readonly": "Read ChromeOS devices",
  "https://www.googleapis.com/auth/admin.directory.device.mobile.readonly": "Read mobile devices",
  "https://www.googleapis.com/auth/admin.directory.group.member.readonly": "Read group memberships",
  "https://www.googleapis.com/auth/admin.directory.orgunit.readonly": "Read organizational units",
  "https://www.googleapis.com/auth/admin.directory.rolemanagement.readonly": "Read admin role assignments",
  "https://www.googleapis.com/auth/admin.directory.user.readonly": "Read directory users",
  "https://www.googleapis.com/auth/apps.alerts": "Read Alert Center alerts",
  "https://www.googleapis.com/auth/chrome.management.policy.readonly": "Read Chrome browser policies",
  "https://www.googleapis.com/auth/chrome.management.reports.readonly": "Read Chrome browser and extension reports",
  "https://www.googleapis.com/auth/cloud-identity.policies.readonly": "Read Cloud Identity security policies",

  // Microsoft Graph / Entra / Intune / Defender
  "AuditLog.Read.All": "Read audit and sign-in logs",
  "AuditLogsQuery-Entra.Read.All": "Read Entra audit log queries",
  "AuditLogsQuery-Exchange.Read.All": "Read Exchange audit log queries",
  "AuditLogsQuery-OneDrive.Read.All": "Read OneDrive audit log queries",
  "AuditLogsQuery-SharePoint.Read.All": "Read SharePoint audit log queries",
  "BackupRestore-Configuration.Read.All": "Read Microsoft 365 Backup configuration",
  "BackupRestore-Control.Read.All": "Read Microsoft 365 Backup status",
  "BackupRestore-Restore.Read.All": "Read Microsoft 365 restore sessions",
  "Device.Read.All": "Read directory devices",
  "DeviceManagementConfiguration.Read.All": "Read Intune device configurations",
  "DeviceManagementManagedDevices.Read.All": "Read Intune managed devices",
  "Directory.Read.All": "Read directory data",
  "GroupMember.ReadBasic.All": "Read group memberships",
  "IdentityRiskEvent.Read.All": "Read identity risk detections",
  "Machine.Read.All": "Read Defender devices",
  "Policy.Read.All": "Read tenant security policies",
  "RoleEligibilitySchedule.Read.Directory": "Read privileged role eligibility schedules",
  "RoleManagement.Read.Directory": "Read directory role assignments",
  "SecurityAlert.Read.All": "Read security alerts",
  "SecurityEvents.Read.All": "Read security scores and events",
  "SecurityIncident.Read.All": "Read security incidents",
  "SharePointTenantSettings.Read.All": "Read SharePoint tenant settings",
  "User.Read.All": "Read all users",
  "Vulnerability.Read.All": "Read device vulnerabilities",

  // Azure DevOps
  "vso.advsec": "Read Advanced Security alerts",
  "vso.auditlog": "Read audit log",
  "vso.code": "Read repositories and pull requests",
  "vso.graph": "Read users and groups",
  "vso.memberentitlementmanagement": "Read member entitlements",
  "vso.project": "Read projects and teams",

  // Bitbucket
  "read:pullrequest:bitbucket": "Read pull requests",
  "read:repository:bitbucket": "Read repositories",
  "read:workspace:bitbucket": "Read workspace settings and members",

  // Cloudflare
  "Account Settings Read": "Read account settings",
  "Zone Read": "Read zones",
  "Zone Settings Read": "Read zone settings",
  "Zone WAF Read": "Read zone WAF rules",

  // CrowdStrike Falcon
  "Alerts: READ": "Read alerts",
  "Assets: READ": "Read assets",
  "Hosts: READ": "Read hosts",
  "Network scanning: READ": "Read network scanning",
  "Sensor update policies: READ": "Read sensor update policies",
  "Vulnerabilities: READ": "Read vulnerabilities",

  // Datadog
  logs_read_archives: "Read log archives",
  logs_read_config: "Read log configuration",
  monitors_read: "Read monitors",
  security_monitoring_rules_read: "Read security monitoring rules",

  // Deel
  "people:read": "Read people directory",
  "worker:read": "Read worker records",

  // DigitalOcean
  "actions:read": "Read account actions",
  "app:read": "Read App Platform apps",
  "block_storage:read": "Read block storage volumes",
  "cdn:read": "Read CDN endpoints",
  "certificate:read": "Read TLS certificates",
  "database:read": "Read managed databases",
  "droplet:read": "Read Droplets",
  "firewall:read": "Read cloud firewalls",
  "image:read": "Read images",
  "insights:read": "Read uptime and insights",
  "kubernetes:read": "Read Kubernetes clusters",
  "load_balancer:read": "Read load balancers",
  "microvm:read": "Read microVMs",
  "monitoring:read": "Read monitoring alerts",
  "project:read": "Read projects",
  "regions:read": "Read regions",
  "security:read": "Read security settings",
  "sizes:read": "Read instance sizes",
  "snapshot:read": "Read snapshots",
  "spaces:read": "Read Spaces buckets",
  "spaces_key:read": "Read Spaces access keys",
  "ssh_key:read": "Read SSH keys",
  "tag:read": "Read tags",
  "vpc:read": "Read VPC networks",

  // GitLab
  read_api: "Read API access",

  // Jira
  "read:jira-user": "Read Jira users",
  "read:jira-work": "Read Jira projects and issues",
  "read:servicedesk-request": "Read Jira Service Management requests",

  // JumpCloud
  "directoryinsights.readonly": "Read Directory Insights events",
  "organizations.readonly": "Read organizations",
  "providers.readonly": "Read provider details",
  "systeminsights.readonly": "Read System Insights data",
  "systems.readonly": "Read managed systems",
  "users.readonly": "Read directory users",

  // MongoDB Atlas
  ORG_READ_ONLY: "Organization read-only access",
  GROUP_READ_ONLY: "Project read-only access",

  // Okta
  "okta.groups.read": "Read groups",
  "okta.logStreams.read": "Read log streams",
  "okta.policies.read": "Read security policies",
  "okta.roles.read": "Read admin roles",
  "okta.users.read": "Read users",

  // 1Password
  "audit-events.view": "View audit events",
  "users.view": "View users",

  // PagerDuty
  "audit_records.read": "Read audit records",
  "escalation_policies.read": "Read escalation policies",
  "incident_reviews.read": "Read incident reviews",
  "incidents.read": "Read incidents",
  "oncalls.read": "Read on-call schedules",
  "schedules.read": "Read schedules",
  "services.read": "Read services",
  "users.read": "Read users",

  // People joins
  "inherited:hr-roster": "HR people roster and uploaded records",

  // Rippling
  "devices.read": "Read managed devices",
  "workers.read": "Read worker directory",

  // Slack
  "admin.users:read": "Read organization users",
  "users:read": "Read workspace members",
  "users:read.email": "Read member email addresses",

  // Supabase
  advisors_read: "Read security advisors",
  auth_config_read: "Read authentication configuration",
  backups_read: "Read database backups",
  database_network_restrictions_read: "Read database network restrictions",
  database_ssl_config_read: "Read database SSL configuration",
  members_read: "Read organization members",
  organization_admin_read: "Read organization settings",
  organization_projects_read: "Read organization projects",
  storage_read: "Read storage buckets",

  // Vercel
  "defaultDeploymentProtection:read": "Read default deployment protection",
  "domainCertificate:list,read": "Read domain TLS certificates",
  "drain:list,read": "Read log drains",
  "ipBlocking:list,read": "Read IP blocking rules",
  "project:list,read": "Read projects",
  "projectDomain:list,read": "Read project domains",
  "projectEnvVars:list,read": "Read project environment variables",
  "samlConfig:read": "Read SAML SSO configuration",
  "sharedEnvVars:list,read": "Read shared environment variables",
  "team:read": "Read team settings",
  "teamFellowMembership:list": "List team members",
};

const AWS_SERVICES: Record<string, string> = {
  "access-analyzer": "IAM Access Analyzer",
  account: "AWS Account",
  backup: "AWS Backup",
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
  "Microsoft.Authorization": "Azure RBAC and locks",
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

function formatAwsPermission(permission: string): string | null {
  const colon = permission.indexOf(":");
  if (colon <= 0) return null;
  const service = permission.slice(0, colon);
  const action = permission.slice(colon + 1);
  const serviceName = AWS_SERVICES[service];
  if (!serviceName) return null;

  const verbMatch = /^(BatchGet|Describe|Filter|Generate|Get|List|Lookup)([A-Z].*)$/.exec(action);
  if (!verbMatch) return dedupeAdjacentWords(`Read ${serviceName} ${splitWords(action)}`);
  const [, rawVerb, rest] = verbMatch;
  const verb = rawVerb === "List" ? "List" : rawVerb === "Generate" ? "Generate" : "Read";
  const noun = splitWords(rest ?? "");
  return dedupeAdjacentWords(`${verb} ${serviceName} ${noun}`);
}

function formatAzurePermission(permission: string): string | null {
  if (!permission.startsWith("Microsoft.")) return null;
  const parts = permission.split("/");
  if (parts.length < 3) return null;
  const [namespace, ...rest] = parts;
  const action = rest.at(-1)?.toLowerCase();
  const resourceSegments = rest.slice(0, -1).filter((segment) => segment.toLowerCase() !== "latest");
  const serviceName = AZURE_NAMESPACES[namespace!] ?? namespace!.replace(/^Microsoft\./, "Azure ");
  const resource = resourceSegments.map(splitWords).join(" ");
  const verb = action === "read" ? "Read" : splitWords(action ?? "read");
  return dedupeAdjacentWords(`${verb} ${serviceName} ${resource}`);
}

function formatGcpPermission(permission: string): string | null {
  const parts = permission.split(".");
  if (parts.length !== 3) return null;
  const [service, resource, verbRaw] = parts;
  const serviceName = GCP_SERVICES[service!];
  if (!serviceName) return null;
  if (verbRaw === "getIamPolicy") {
    return dedupeAdjacentWords(`Read ${serviceName} ${splitWords(resource!)} IAM policies`);
  }
  const verb = verbRaw === "list" ? "List" : verbRaw === "get" ? "Read" : splitWords(verbRaw!);
  return dedupeAdjacentWords(`${verb} ${serviceName} ${splitWords(resource!)}`);
}

/**
 * Formats a provider permission string into a plain-English label and an optional raw scope token.
 * Strings that already include a parenthesized raw scope (e.g. `View Organization (org.read)`)
 * are split cleanly; plain-English descriptions with no machine scope omit `raw`.
 */
export function formatPermission(permission: string, provider?: ConnectorProvider): FormattedPermission {
  const trimmed = permission.trim();
  const providerOverride = provider ? PROVIDER_PERMISSION_LABELS[provider]?.[trimmed] : undefined;
  if (providerOverride) return { label: providerOverride, raw: trimmed };

  const exact = EXACT_PERMISSION_LABELS[trimmed];
  if (exact) return { label: exact, raw: trimmed };

  // Pattern like "View Organization (org.read)" where the scope sits in parentheses at the end.
  // Require a machine separator (`.`, `_`, or `:`) so hyphenated English qualifiers such as
  // `"KnowBe4 Reporting API (read-only)"` remain plain-English labels.
  const parenScope = /^(.+?)\s+\(([a-z0-9_.:-]+)\)$/.exec(trimmed);
  if (parenScope && /[._:]/.test(parenScope[2]!)) {
    return { label: parenScope[1]!, raw: parenScope[2]! };
  }

  const aws = formatAwsPermission(trimmed);
  if (aws) return { label: aws, raw: trimmed };

  const azure = formatAzurePermission(trimmed);
  if (azure) return { label: azure, raw: trimmed };

  const gcp = formatGcpPermission(trimmed);
  if (gcp) return { label: gcp, raw: trimmed };

  // Already a human-readable description with spaces and no URL/machine separator pattern.
  if (/\s/.test(trimmed) && !/^https?:\/\//.test(trimmed)) {
    return { label: trimmed };
  }

  // Generic fallback for any future machine scope token.
  const stripped = trimmed.replace(/^https?:\/\/[^/]+\//, "");
  const humanized = splitWords(stripped.replace(/[/:.]/g, " "));
  const label = humanized ? humanized[0]!.toUpperCase() + humanized.slice(1) : trimmed;
  return label !== trimmed ? { label, raw: trimmed } : { label: trimmed };
}
