import { connectorSetupGuide } from "../../connector-coverage/display";
import { i18n } from "../../i18n";
import type { SetupSteps } from "./types";

const text = i18n.getFixedT(null, "connector-setup-cloud");

/** Project access for the default collectors. Organization discovery and opt-in log content are separate. */
const GCP_COMMANDS = [
  "P=PROJECT_ID",
  "(",
  "set -e",
  "SA=open-compliance-project-reader@$P.iam.gserviceaccount.com",
  "gcloud services enable iamcredentials.googleapis.com iam.googleapis.com cloudresourcemanager.googleapis.com serviceusage.googleapis.com storage.googleapis.com sqladmin.googleapis.com logging.googleapis.com run.googleapis.com cloudfunctions.googleapis.com cloudkms.googleapis.com bigquery.googleapis.com essentialcontacts.googleapis.com monitoring.googleapis.com --project $P",
  "ROLE=openComplianceProjectReader",
  "PERMS=appengine.services.list,appengine.versions.list,backupdr.backupPlanAssociations.list,backupdr.backupPlans.list,backupdr.backupVaults.list,backupdr.locations.list,backupdr.operations.list,bigquery.datasets.get,cloudfunctions.functions.getIamPolicy,cloudfunctions.functions.list,cloudkms.cryptoKeys.getIamPolicy,cloudkms.cryptoKeys.list,cloudkms.keyRings.getIamPolicy,cloudkms.keyRings.list,cloudkms.locations.list,cloudsecurityscanner.scanruns.list,cloudsecurityscanner.scans.list,cloudsql.instances.list,compute.firewalls.list,compute.instances.list,compute.networks.list,container.clusters.list,essentialcontacts.contacts.list,iam.serviceAccountKeys.list,iam.serviceAccounts.list,logging.buckets.list,logging.sinks.list,monitoring.alertPolicies.list,osconfig.inventories.list,osconfig.osPolicyAssignmentReports.list,osconfig.osPolicyAssignments.list,osconfig.vulnerabilityReports.list,resourcemanager.projects.get,resourcemanager.projects.getIamPolicy,run.locations.list,run.services.getIamPolicy,run.services.list,securitycenter.findings.list,securitycentermanagement.securityCenterServices.list,serviceusage.services.list,storage.buckets.getIamPolicy,storage.buckets.list",
  "if gcloud iam roles describe \"$ROLE\" --project \"$P\" >/dev/null 2>&1; then",
  "  gcloud iam roles update \"$ROLE\" --project \"$P\" --permissions \"$PERMS\" --stage GA --quiet",
  "else",
  "  gcloud iam roles create \"$ROLE\" --project \"$P\" --title 'Open Compliance project reader' --stage GA --permissions \"$PERMS\"",
  "fi",
  "gcloud iam service-accounts describe \"$SA\" --project \"$P\" >/dev/null 2>&1 ||",
  "  gcloud iam service-accounts create open-compliance-project-reader --project \"$P\" --display-name 'Open Compliance project reader'",
  "gcloud projects add-iam-policy-binding \"$P\" --member \"serviceAccount:$SA\" --role \"projects/$P/roles/$ROLE\" --condition None --quiet >/dev/null",
  "if [ -e key.json ]; then",
  "  python3 -c 'import json, sys; key = json.load(open(\"key.json\")); sys.exit(0 if key.get(\"client_email\") == sys.argv[1] and key.get(\"private_key_id\") else \"Move the unrelated key.json before retrying.\")' \"$SA\"",
  "else",
  "  gcloud iam service-accounts keys create key.json --iam-account \"$SA\" --project \"$P\"",
  "fi",
  "cloudshell download key.json",
  ")",
].join("\n");

/** An IAM user with AWS's read-only SecurityAudit policy and the one restore-job read it lacks (docs/connector-setup.md). */
const AWS_COMMANDS = [
  "(",
  "set -e; export AWS_PAGER=\"\"",
  "U=open-compliance-reader",
  "aws iam get-user --user-name $U >/dev/null 2>&1 || aws iam create-user --user-name $U >/dev/null",
  "aws iam attach-user-policy --user-name $U --policy-arn arn:aws:iam::aws:policy/SecurityAudit",
  "aws iam put-user-policy --user-name $U --policy-name OpenComplianceBackupRestoreReadOnly --policy-document '{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"backup:ListRestoreJobs\",\"Resource\":\"*\"}]}'",
  "echo \"Account ID: $(aws sts get-caller-identity --query Account --output text)\"",
  "K=$(aws iam list-access-keys --user-name $U --query 'length(AccessKeyMetadata)' --output text)",
  "[ \"$K\" -lt 2 ] || { echo \"$U already has 2 access keys (the AWS limit): delete one in IAM, then paste this again.\"; exit 1; }",
  "[ \"$K\" = 0 ] || echo \"$U already has a key: delete the old one in IAM once the new one is saved.\"",
  "aws iam create-access-key --user-name $U --output table",
  ")",
].join("\n");

/**
 * What deploy/azure/setup-read-only.sh does, written out: Reader on each subscription and Graph User.Read.All. It stops
 * at the first failure, reuses the app only when the signed-in person owns it, and writes the secret to a file only
 * they can read instead of printing it.
 */
const AZURE_COMMANDS = [
  "(",
  "set -e; SUBS=SUBSCRIPTION_ID; N=open-compliance-read-only",
  "[ \"$SUBS\" != SUBSCRIPTION_ID ] || { echo \"Replace SUBSCRIPTION_ID first.\"; exit 1; }",
  "APP=$(az ad app list --display-name $N --query '[0].appId' -o tsv)",
  "if [ -n \"$APP\" ]; then az ad app owner list --id $APP --query '[].id' -o tsv | grep -qx \"$(az ad signed-in-user show --query id -o tsv)\" || { echo \"$N exists and you do not own it.\"; exit 1; }",
  "else APP=$(az ad app create --display-name $N --sign-in-audience AzureADMyOrg --query appId -o tsv); fi",
  "SP=$(az ad sp list --filter \"appId eq '$APP'\" --query '[0].id' -o tsv)",
  "[ -n \"$SP\" ] || SP=$(az ad sp create --id $APP --query id -o tsv)",
  "for S in ${SUBS//,/ }; do az role assignment create --assignee-object-id $SP --assignee-principal-type ServicePrincipal --role Reader --scope /subscriptions/$S -o none; done",
  "az ad app permission add --id $APP --api 00000003-0000-0000-c000-000000000000 --api-permissions df021288-bdef-4463-88db-98f22de89214=Role -o none",
  "az ad app permission admin-consent --id $APP || echo \"Ask a Global Administrator to run: az ad app permission admin-consent --id $APP\"",
  "umask 077; az ad app credential reset --id $APP --append --display-name open-compliance --query password -o tsv > open-compliance-azure-client-secret",
  "echo \"Tenant ID: $(az account show --query tenantId -o tsv)\"; echo \"Client ID: $APP\"",
  ")",
].join("\n");

/** The read scopes the DigitalOcean connector asks for, with the companion scopes DigitalOcean requires beside them. */
const DIGITALOCEAN_SCOPES = [
  "account:read firewall:read security:read certificate:read cdn:read ssh_key:read tag:read project:read",
  "actions:read regions:read sizes:read image:read snapshot:read droplet:read block_storage:read vpc:read",
  "load_balancer:read database:read kubernetes:read app:read monitoring:read spaces:read spaces_key:read",
  "insights:read microvm:read",
].join("\n");

/** Render's permission rows the connector reads with, each granted Read only. */
const RENDER_ROWS = [
  "Workspaces > Members, notifications, webhooks, and log and metric streams",
  "Audit logs > Read workspace audit logs",
  "Services > Web and private services, static sites, background workers, and cron jobs",
  "Postgres > Postgres instances",
  "Key Value > Key Value instances",
  "Projects > Projects and environments",
  "Environment groups > Environment groups",
].join("\n");

/** Supabase's token permissions the connector reads with, each Read only. */
const SUPABASE_PERMISSIONS = [
  "Organization members",
  "Organization settings",
  "Organization projects",
  "Network restrictions",
  "SSL enforcement",
  "Backups",
  "Advisors",
  "Storage",
  "Auth config",
].join("\n");

const HEROKU_COMMANDS = [
  "heroku login",
  "heroku authorizations:create --scope=identity,read --description=\"Open Compliance read-only\"",
].join("\n");

const SNOWFLAKE_KEY_COMMANDS = [
  "openssl genrsa 2048 | openssl pkcs8 -topk8 -inform PEM -out open-compliance-snowflake.p8 -nocrypt",
  "openssl rsa -in open-compliance-snowflake.p8 -pubout -out open-compliance-snowflake.pub",
  "grep -v -- ----- open-compliance-snowflake.pub | tr -d '\\n'; echo",
].join("\n");

/** docs/snowflake-setup.md: the narrowest read-only role and a key-pair service user. */
const SNOWFLAKE_SQL = [
  "CREATE ROLE IF NOT EXISTS OPEN_COMPLIANCE_READER;",
  "GRANT DATABASE ROLE SNOWFLAKE.SECURITY_VIEWER TO ROLE OPEN_COMPLIANCE_READER;",
  "GRANT DATABASE ROLE SNOWFLAKE.GOVERNANCE_VIEWER TO ROLE OPEN_COMPLIANCE_READER;",
  "GRANT DATABASE ROLE SNOWFLAKE.OBJECT_VIEWER TO ROLE OPEN_COMPLIANCE_READER;",
  "GRANT USAGE ON WAREHOUSE COMPUTE_WH TO ROLE OPEN_COMPLIANCE_READER;",
  "CREATE USER IF NOT EXISTS OPEN_COMPLIANCE_SVC TYPE = SERVICE DEFAULT_ROLE = OPEN_COMPLIANCE_READER DEFAULT_WAREHOUSE = COMPUTE_WH;",
  "ALTER USER OPEN_COMPLIANCE_SVC SET RSA_PUBLIC_KEY = 'PUBLIC_KEY';",
  "GRANT ROLE OPEN_COMPLIANCE_READER TO USER OPEN_COMPLIANCE_SVC;",
].join("\n");

const guideLabel = () => i18n.t("evidence-connectors:setupSteps.openSetupGuide");

/** Cloud and hosting providers. */
export const cloudSetupSteps: SetupSteps = {
  oci: () => [
    { text: text("oci.role") },
    { text: text("oci.policy"), code: `Allow group Default/OCReaders to read users in tenancy
Allow group Default/OCReaders to inspect compartments in tenancy
Allow group Default/OCReaders to read buckets in tenancy
Allow group Default/OCReaders to read cloud-guard-config in tenancy
Allow group Default/OCReaders to read all-resources in tenancy where request.operation = 'GetConfiguration'` },
    { text: text("oci.key") },
    { text: text("oci.connect") },
    { text: text("oci.scope") },
  ],
  google_cloud: () => [
    {
      text: text("googleCloud.openCloudShell"),
      link: { href: "https://shell.cloud.google.com/?show=terminal", label: text("googleCloud.openCloudShellLink") },
    },
    {
      text: text("googleCloud.runScript"),
      code: GCP_COMMANDS,
    },
    {
      text: text("googleCloud.organization"),
      link: { href: connectorSetupGuide("set-up-with-the-script").site, label: guideLabel() },
    },
    { text: text("googleCloud.connect") },
  ],
  aws: () => [
    { text: text("aws.access") },
    {
      text: text("aws.openCloudShell"),
      link: { href: "https://console.aws.amazon.com/cloudshell/home", label: text("aws.openCloudShellLink") },
    },
    { text: text("aws.runCommands"), code: AWS_COMMANDS },
    { text: text("aws.connect") },
    {
      text: text("aws.role"),
      link: { href: connectorSetupGuide("create-the-role").site, label: guideLabel() },
    },
  ],
  azure: () => [
    { text: text("azure.access") },
    {
      text: text("azure.openCloudShell"),
      link: { href: "https://shell.azure.com/bash", label: text("azure.openCloudShellLink") },
    },
    { text: text("azure.runCommands"), code: AZURE_COMMANDS },
    { text: text("azure.connect") },
  ],
  cloudflare: () => [
    { text: text("cloudflare.access") },
    {
      text: text("cloudflare.createToken"),
      link: { href: "https://dash.cloudflare.com/", label: text("cloudflare.openDashboard") },
    },
    { text: text("cloudflare.permissions") },
    { text: text("cloudflare.accountId") },
    { text: text("cloudflare.connect") },
  ],
  digitalocean: () => [
    {
      text: text("digitalocean.createToken"),
      link: { href: "https://cloud.digitalocean.com/account/api/tokens", label: text("digitalocean.openTokens") },
    },
    { text: text("digitalocean.scopes"), code: DIGITALOCEAN_SCOPES },
    { text: text("digitalocean.connect") },
  ],
  heroku: () => [
    { text: text("heroku.user") },
    {
      text: text("heroku.installCli"),
      link: { href: "https://devcenter.heroku.com/articles/heroku-cli", label: text("heroku.getCli") },
    },
    { text: text("heroku.createToken"), code: HEROKU_COMMANDS },
    { text: text("heroku.connect") },
  ],
  render: () => [
    {
      text: text("render.createKey"),
      link: { href: "https://dashboard.render.com/u/settings?add-api-key", label: text("render.openApiKeys") },
    },
    { text: text("render.permissions"), code: RENDER_ROWS },
    { text: text("render.plan") },
    { text: text("render.auditLog") },
    { text: text("render.connect") },
  ],
  vercel: () => [
    { text: text("vercel.teamId") },
    { text: text("vercel.member") },
    {
      text: text("vercel.createToken"),
      link: { href: "https://vercel.com/account/settings/tokens", label: text("vercel.openTokens") },
    },
    { text: text("vercel.connect") },
  ],
  netlify: () => [
    { text: text("netlify.teamSlug") },
    { text: text("netlify.access") },
    {
      text: text("netlify.createToken"),
      link: { href: "https://app.netlify.com/user/applications#personal-access-tokens", label: text("netlify.openTokens") },
    },
    { text: text("netlify.saml") },
    { text: text("netlify.connect") },
  ],
  supabase: () => [
    { text: text("supabase.access") },
    {
      text: text("supabase.orgSlug"),
      link: { href: "https://supabase.com/dashboard/organizations", label: text("supabase.openDashboard") },
    },
    {
      text: text("supabase.createToken"),
      link: { href: "https://supabase.com/dashboard/account/tokens", label: text("supabase.openTokens") },
    },
    { text: text("supabase.permissions"), code: SUPABASE_PERMISSIONS },
    { text: text("supabase.connect") },
  ],
  mongodb_atlas: () => [
    { text: text("mongodbAtlas.access") },
    {
      text: text("mongodbAtlas.orgId"),
      link: { href: "https://cloud.mongodb.com/", label: text("mongodbAtlas.openAtlas") },
    },
    { text: text("mongodbAtlas.serviceAccount") },
    { text: text("mongodbAtlas.accessList") },
    { text: text("mongodbAtlas.connect") },
  ],
  snowflake: () => [
    { text: text("snowflake.keyPair"), code: SNOWFLAKE_KEY_COMMANDS },
    {
      text: text("snowflake.access"),
      link: { href: "https://app.snowflake.com/", label: text("snowflake.openSnowsight") },
    },
    { text: text("snowflake.runSql"), code: SNOWFLAKE_SQL },
    { text: text("snowflake.account") },
    { text: text("snowflake.connect") },
  ],
};
