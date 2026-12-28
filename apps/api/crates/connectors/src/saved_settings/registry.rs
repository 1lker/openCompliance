//! The settings an administrator may save in the app for each connector: what the connection
//! form shows, which values are secrets, and nothing else. A name outside this list is never
//! saved, so the app cannot set a server setting that is not a connector's.

use crate::connector_contract::Provider;

/// One setting of a connector's connection form.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Field {
    /// The server setting it fills, such as `OPEN_COMPLIANCE_DATADOG_SITE`.
    pub key: &'static str,
    /// What the form calls it.
    pub label: &'static str,
    /// A secret (a token, key or password): the server seals it and hands the connector a file.
    pub secret: bool,
    /// The connector starts without it.
    pub optional: bool,
    /// One of the form's alternatives: the connector needs one of them (an API key or an OAuth
    /// app, a client secret or a certificate), so none is optional by itself.
    pub alternative: bool,
    /// One line under the field: the shape of the value or where to find it.
    pub hint: &'static str,
}

/// A connector's connection form.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Connection {
    pub provider: Provider,
    /// The name the server logs a refusal under (`startup::enabled_or_off`).
    pub startup_name: &'static str,
    /// The setting that names the workspace the connector belongs to; the app fills it in.
    pub workspace: &'static str,
    pub fields: &'static [Field],
}

const fn text(key: &'static str, label: &'static str, hint: &'static str) -> Field {
    Field {
        key,
        label,
        secret: false,
        optional: false,
        alternative: false,
        hint,
    }
}

const fn optional(key: &'static str, label: &'static str, hint: &'static str) -> Field {
    Field {
        key,
        label,
        secret: false,
        optional: true,
        alternative: false,
        hint,
    }
}

const fn secret(key: &'static str, label: &'static str, hint: &'static str) -> Field {
    Field {
        key,
        label,
        secret: true,
        optional: false,
        alternative: false,
        hint,
    }
}

const fn optional_secret(key: &'static str, label: &'static str, hint: &'static str) -> Field {
    Field {
        key,
        label,
        secret: true,
        optional: true,
        alternative: false,
        hint,
    }
}

/// A secret that is one of the form's alternatives.
const fn either_secret(key: &'static str, label: &'static str, hint: &'static str) -> Field {
    Field {
        key,
        label,
        secret: true,
        optional: true,
        alternative: true,
        hint,
    }
}

macro_rules! connection {
    ($provider:ident, $name:literal, $workspace:literal, [$($field:expr),* $(,)?]) => {
        Connection {
            provider: Provider::$provider,
            startup_name: $name,
            workspace: $workspace,
            fields: &[$($field),*],
        }
    };
}

/// Every connector the app can connect, in the order the Connectors page lists them.
pub const CONNECTIONS: &[Connection] = &[
    connection!(
        Onepassword,
        "1Password",
        "OPEN_COMPLIANCE_ONEPASSWORD_WORKSPACE",
        [
            text(
                "OPEN_COMPLIANCE_ONEPASSWORD_BASE_URL",
                "API address",
                "Your region's address, such as https://api.1password.com"
            ),
            text(
                "OPEN_COMPLIANCE_ONEPASSWORD_ACCOUNT_ID",
                "Account ID",
                "26 uppercase letters and digits"
            ),
            text(
                "OPEN_COMPLIANCE_ONEPASSWORD_CLIENT_ID",
                "Client ID",
                "Integrations > Directory > OAuth Application, grant type Client credentials"
            ),
            secret(
                "OPEN_COMPLIANCE_ONEPASSWORD_CLIENT_SECRET_FILE",
                "Client secret",
                "Shown when that app is created; give it only users.view and audit-events.view"
            ),
        ]
    ),
    connection!(
        Aws,
        "AWS",
        "OPEN_COMPLIANCE_AWS_WORKSPACE",
        [
            text(
                "OPEN_COMPLIANCE_AWS_ACCOUNT_ID",
                "Account ID",
                "12 digits, from the account menu at the top right of the AWS console"
            ),
            optional(
                "OPEN_COMPLIANCE_AWS_ACCESS_KEY_ID",
                "Access key ID",
                "An IAM user's key, such as AKIA... Empty uses the server's own AWS identity"
            ),
            optional_secret(
                "OPEN_COMPLIANCE_AWS_SECRET_ACCESS_KEY_FILE",
                "Secret access key",
                "Shown once, when the access key is created"
            ),
            optional(
                "OPEN_COMPLIANCE_AWS_ROLE_ARN",
                "Read-only role ARN",
                "A role to assume, with SecurityAudit. Empty reads with the key itself"
            ),
            optional(
                "OPEN_COMPLIANCE_AWS_EXTERNAL_ID",
                "External ID",
                "The role's external ID, needed with a role"
            ),
            optional(
                "OPEN_COMPLIANCE_AWS_REGIONS",
                "Regions",
                "Comma-separated, such as eu-west-1,us-east-1. The first is where the server signs in"
            ),
        ]
    ),
    connection!(
        Azure,
        "Azure",
        "OPEN_COMPLIANCE_AZURE_WORKSPACE",
        [
            text(
                "OPEN_COMPLIANCE_AZURE_TENANT_ID",
                "Tenant ID",
                "Directory (tenant) ID, on the app registration's Overview page"
            ),
            text(
                "OPEN_COMPLIANCE_AZURE_SUBSCRIPTIONS",
                "Subscriptions",
                "Comma-separated subscription IDs, from az account list -o table"
            ),
            text(
                "OPEN_COMPLIANCE_AZURE_CLIENT_ID",
                "Client ID",
                "Application (client) ID, on the app registration's Overview page"
            ),
            either_secret(
                "OPEN_COMPLIANCE_AZURE_CLIENT_SECRET_FILE",
                "Client secret",
                "A client secret's Value, from Certificates & secrets. Or a certificate below"
            ),
            either_secret(
                "OPEN_COMPLIANCE_AZURE_CLIENT_CERTIFICATE_FILE",
                "Client certificate",
                "PEM with the private key, instead of a secret"
            ),
        ]
    ),
    connection!(
        Auth0,
        "Auth0",
        "OPEN_COMPLIANCE_AUTH0_WORKSPACE",
        [
            text(
                "OPEN_COMPLIANCE_AUTH0_DOMAIN",
                "Tenant domain",
                "Domain on the application's Settings tab, such as example.eu.auth0.com. Not a custom domain"
            ),
            text(
                "OPEN_COMPLIANCE_AUTH0_CLIENT_ID",
                "Client ID",
                "On the same Settings tab of the machine-to-machine application"
            ),
            secret(
                "OPEN_COMPLIANCE_AUTH0_CLIENT_SECRET_FILE",
                "Client secret",
                "Authorized for read:mfa_policies and read:guardian_factors"
            ),
        ]
    ),
    connection!(
        AzureDevops,
        "Azure DevOps",
        "OPEN_COMPLIANCE_AZURE_DEVOPS_WORKSPACE",
        [
            optional(
                "OPEN_COMPLIANCE_AZURE_DEVOPS_CLIENT_ID",
                "Client ID",
                "With a client secret or certificate"
            ),
            optional_secret(
                "OPEN_COMPLIANCE_AZURE_DEVOPS_CLIENT_SECRET_FILE",
                "Client secret",
                "From the app registration's Certificates & secrets page in Microsoft Entra"
            ),
            optional_secret(
                "OPEN_COMPLIANCE_AZURE_DEVOPS_CLIENT_CERTIFICATE_FILE",
                "Client certificate",
                "PEM with the private key"
            ),
            optional_secret(
                "OPEN_COMPLIANCE_AZURE_DEVOPS_PAT_FILE",
                "Personal access token",
                "From User settings > Personal access tokens; read-only, one organization; instead of an app"
            ),
        ]
    ),
    connection!(
        Bamboohr,
        "BambooHR",
        "OPEN_COMPLIANCE_BAMBOOHR_WORKSPACE",
        [
            text(
                "OPEN_COMPLIANCE_BAMBOOHR_SUBDOMAIN",
                "Company subdomain",
                "The part before .bamboohr.com"
            ),
            either_secret(
                "OPEN_COMPLIANCE_BAMBOOHR_API_KEY_FILE",
                "API key",
                "From the account menu > API Keys of a view-only user; or an access token below"
            ),
            either_secret(
                "OPEN_COMPLIANCE_BAMBOOHR_ACCESS_TOKEN_FILE",
                "OAuth access token",
                "A Bearer token from your BambooHR OAuth app, instead of an API key"
            ),
        ]
    ),
    connection!(
        Bitbucket,
        "Bitbucket",
        "OPEN_COMPLIANCE_BITBUCKET_WORKSPACE",
        [secret(
            "OPEN_COMPLIANCE_BITBUCKET_TOKEN_FILE",
            "Scoped API token",
            "A scoped Bitbucket token from id.atlassian.com > Security > API tokens, read scopes only"
        ),]
    ),
    connection!(
        Cloudflare,
        "Cloudflare",
        "OPEN_COMPLIANCE_CLOUDFLARE_WORKSPACE",
        [
            text(
                "OPEN_COMPLIANCE_CLOUDFLARE_ACCOUNT_ID",
                "Account ID",
                "32 characters: press Ctrl+K in the Cloudflare dashboard and choose Copy account ID"
            ),
            secret(
                "OPEN_COMPLIANCE_CLOUDFLARE_TOKEN_FILE",
                "Account API token",
                "Read-only, from Manage account > Account API tokens"
            ),
        ]
    ),
    connection!(
        CrowdstrikeFalcon,
        "CrowdStrike Falcon",
        "OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_WORKSPACE",
        [
            text(
                "OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_BASE_URL",
                "API address",
                "Your cloud's API address: https://api.crowdstrike.com (US-1), https://api.us-2.crowdstrike.com, https://api.eu-1.crowdstrike.com or https://api.laggar.gcw.crowdstrike.com"
            ),
            text(
                "OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_CLIENT_ID",
                "Client ID",
                "From Support and resources > API clients and keys in the Falcon console"
            ),
            secret(
                "OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_CLIENT_SECRET_FILE",
                "Client secret",
                "Shown once when that API client is created, with read-only scopes"
            ),
        ]
    ),
    connection!(
        Datadog,
        "Datadog",
        "OPEN_COMPLIANCE_DATADOG_WORKSPACE",
        [
            text(
                "OPEN_COMPLIANCE_DATADOG_SITE",
                "Site",
                "The domain in your Datadog address, such as datadoghq.com or datadoghq.eu"
            ),
            secret(
                "OPEN_COMPLIANCE_DATADOG_API_KEY_FILE",
                "API key",
                "From Organization Settings > API Keys in Datadog"
            ),
            secret(
                "OPEN_COMPLIANCE_DATADOG_APP_KEY_FILE",
                "Application key",
                "From the service account's Application Keys, scoped to the four read permissions"
            ),
        ]
    ),
    connection!(
        Deel,
        "Deel",
        "OPEN_COMPLIANCE_DEEL_WORKSPACE",
        [secret(
            "OPEN_COMPLIANCE_DEEL_TOKEN_FILE",
            "Organization API token",
            "An Organization token with the Read-only preset, from Deel's Developer Center"
        ),]
    ),
    connection!(
        Digitalocean,
        "DigitalOcean",
        "OPEN_COMPLIANCE_DIGITALOCEAN_WORKSPACE",
        [secret(
            "OPEN_COMPLIANCE_DIGITALOCEAN_TOKEN_FILE",
            "Read-only token",
            "Starts with dop_v1_, from API > Tokens with custom read scopes"
        ),]
    ),
    connection!(
        Fleet,
        "Fleet",
        "OPEN_COMPLIANCE_FLEET_WORKSPACE",
        [
            text(
                "OPEN_COMPLIANCE_FLEET_URL",
                "Server address",
                "Such as https://fleet.example.com"
            ),
            optional(
                "OPEN_COMPLIANCE_FLEET_TEAM_ID",
                "Team ID",
                "The number after team_id= in the team page's address. Empty checks every host"
            ),
            secret(
                "OPEN_COMPLIANCE_FLEET_API_TOKEN_FILE",
                "API token",
                "Of an API-only user with the Observer role"
            ),
        ]
    ),
    connection!(
        Oci,
        "Oracle Cloud Infrastructure",
        "OPEN_COMPLIANCE_OCI_WORKSPACE",
        [
            text(
                "OPEN_COMPLIANCE_OCI_TENANCY",
                "Tenancy OCID",
                "From the API key configuration preview"
            ),
            text(
                "OPEN_COMPLIANCE_OCI_USER",
                "User OCID",
                "The dedicated read-only user"
            ),
            text(
                "OPEN_COMPLIANCE_OCI_REGION",
                "Region",
                "Commercial region identifier, such as eu-frankfurt-1"
            ),
            text(
                "OPEN_COMPLIANCE_OCI_FINGERPRINT",
                "Fingerprint",
                "The API signing key fingerprint"
            ),
            secret(
                "OPEN_COMPLIANCE_OCI_PRIVATE_KEY_FILE",
                "Private key",
                "Unencrypted RSA private key in PEM format"
            ),
        ]
    ),
    connection!(
        Anthropic,
        "Anthropic",
        "OPEN_COMPLIANCE_ANTHROPIC_WORKSPACE",
        [
            text(
                "OPEN_COMPLIANCE_ANTHROPIC_ORGANIZATION",
                "Organization ID",
                "The Claude Console organization ID"
            ),
            secret(
                "OPEN_COMPLIANCE_ANTHROPIC_ADMIN_KEY_FILE",
                "Admin API key",
                "This key can make changes. The connector only reads data."
            ),
        ]
    ),
    connection!(
        Openai,
        "OpenAI",
        "OPEN_COMPLIANCE_OPENAI_WORKSPACE",
        [
            text(
                "OPEN_COMPLIANCE_OPENAI_ORGANIZATION",
                "Organization ID",
                "The organization ID in General settings"
            ),
            secret(
                "OPEN_COMPLIANCE_OPENAI_ADMIN_KEY_FILE",
                "Admin key",
                "An organization admin key with read access only"
            ),
        ]
    ),
    connection!(
        Clerk,
        "Clerk",
        "OPEN_COMPLIANCE_CLERK_WORKSPACE",
        [
            text(
                "OPEN_COMPLIANCE_CLERK_INSTANCE_ID",
                "Instance ID",
                "The ID starting with ins_ returned by GET /v1/instance."
            ),
            secret(
                "OPEN_COMPLIANCE_CLERK_SECRET_KEY_FILE",
                "Secret key",
                "Clerk has no read-only instance key. This key also allows writes. Open Compliance only sends GET requests."
            ),
        ]
    ),
    connection!(
        Doppler,
        "Doppler",
        "OPEN_COMPLIANCE_DOPPLER_WORKSPACE",
        [
            text(
                "OPEN_COMPLIANCE_DOPPLER_WORKPLACE_ID",
                "Workplace ID",
                "The part after dashboard.doppler.com/workplace/ in your Doppler address."
            ),
            secret(
                "OPEN_COMPLIANCE_DOPPLER_AUDIT_TOKEN_FILE",
                "Audit token",
                "Starts with dp.audit. Read-only: it cannot see secrets or change anything."
            ),
            optional_secret(
                "OPEN_COMPLIANCE_DOPPLER_SERVICE_ACCOUNT_TOKEN_FILE",
                "Service account token",
                "Starts with dp.sa. Only for the token test; its role needs only View Service Accounts and View Service Account API Tokens."
            ),
        ]
    ),
    connection!(
        Hetzner,
        "Hetzner",
        "OPEN_COMPLIANCE_HETZNER_WORKSPACE",
        [
            text(
                "OPEN_COMPLIANCE_HETZNER_PROJECT",
                "Project name",
                "The name you see in Hetzner Console. Hetzner does not send it, so results use the name you enter here."
            ),
            secret(
                "OPEN_COMPLIANCE_HETZNER_TOKEN_FILE",
                "API token",
                "Made in this project under Security, API tokens, with the Read permission."
            ),
            optional("OPEN_COMPLIANCE_HETZNER_PROJECT_2", "Name of project 2", ""),
            optional_secret(
                "OPEN_COMPLIANCE_HETZNER_TOKEN_2_FILE",
                "API token of project 2",
                "Made in that project, with the Read permission."
            ),
            optional("OPEN_COMPLIANCE_HETZNER_PROJECT_3", "Name of project 3", ""),
            optional_secret(
                "OPEN_COMPLIANCE_HETZNER_TOKEN_3_FILE",
                "API token of project 3",
                "Made in that project, with the Read permission."
            ),
            optional("OPEN_COMPLIANCE_HETZNER_PROJECT_4", "Name of project 4", ""),
            optional_secret(
                "OPEN_COMPLIANCE_HETZNER_TOKEN_4_FILE",
                "API token of project 4",
                "Made in that project, with the Read permission."
            ),
            optional("OPEN_COMPLIANCE_HETZNER_PROJECT_5", "Name of project 5", ""),
            optional_secret(
                "OPEN_COMPLIANCE_HETZNER_TOKEN_5_FILE",
                "API token of project 5",
                "Made in that project, with the Read permission."
            ),
        ]
    ),
    connection!(
        Kubernetes,
        "Kubernetes",
        "OPEN_COMPLIANCE_KUBERNETES_WORKSPACE",
        [
            text(
                "OPEN_COMPLIANCE_KUBERNETES_URL",
                "API server",
                "HTTPS address with a DNS name and optional port"
            ),
            secret(
                "OPEN_COMPLIANCE_KUBERNETES_CA_FILE",
                "Cluster CA",
                "PEM certificate for the API server"
            ),
            secret(
                "OPEN_COMPLIANCE_KUBERNETES_AUTH_TOKEN_FILE",
                "ServiceAccount token",
                "Bound to a ClusterRole that only lists namespaces, pods, NetworkPolicies and ClusterRoleBindings"
            ),
        ]
    ),
    connection!(
        Sentry,
        "Sentry",
        "OPEN_COMPLIANCE_SENTRY_WORKSPACE",
        [
            optional(
                "OPEN_COMPLIANCE_SENTRY_URL",
                "Sentry address",
                "Leave empty for sentry.io; a self-hosted Sentry such as https://sentry.example.com"
            ),
            text(
                "OPEN_COMPLIANCE_SENTRY_ORGANIZATION",
                "Organization slug",
                "The name in your Sentry address, such as example in example.sentry.io"
            ),
            secret(
                "OPEN_COMPLIANCE_SENTRY_AUTH_TOKEN_FILE",
                "Auth token",
                "From Settings > Custom Integrations: an internal integration with Member set to Read"
            ),
        ]
    ),
    connection!(
        Terraform,
        "Terraform",
        "OPEN_COMPLIANCE_TERRAFORM_WORKSPACE",
        [
            optional(
                "OPEN_COMPLIANCE_TERRAFORM_URL",
                "Terraform address",
                "Leave empty for app.terraform.io; https://app.eu.terraform.io for Europe, or your own Terraform Enterprise address"
            ),
            text(
                "OPEN_COMPLIANCE_TERRAFORM_ORGANIZATION",
                "Organization name",
                "The part after /app/ in your Terraform address, such as example in app.terraform.io/app/example"
            ),
            secret(
                "OPEN_COMPLIANCE_TERRAFORM_TOKEN_FILE",
                "Team API token",
                "From a team that can only read: runs Read, variables and state No access"
            ),
            optional_secret(
                "OPEN_COMPLIANCE_TERRAFORM_CA_FILE",
                "Private certificate authority",
                "PEM certificate, only for a Terraform Enterprise server that a public authority did not sign"
            ),
        ]
    ),
    connection!(
        Posthog,
        "PostHog",
        "OPEN_COMPLIANCE_POSTHOG_WORKSPACE",
        [
            optional(
                "OPEN_COMPLIANCE_POSTHOG_URL",
                "PostHog address",
                "Leave empty for US Cloud, enter https://eu.posthog.com for EU Cloud or use your public HTTPS origin"
            ),
            text(
                "OPEN_COMPLIANCE_POSTHOG_ORGANIZATION",
                "Organization UUID",
                "The ID of the organization that owns the project"
            ),
            text(
                "OPEN_COMPLIANCE_POSTHOG_PROJECT",
                "Project ID",
                "Numeric ID from project settings"
            ),
            secret(
                "OPEN_COMPLIANCE_POSTHOG_AUTH_TOKEN_FILE",
                "Personal API key",
                "Read scopes only: organization:read, organization_member:read, project:read, access_control:read"
            ),
        ]
    ),
    connection!(
        Notion,
        "Notion",
        "OPEN_COMPLIANCE_NOTION_WORKSPACE",
        [
            text(
                "OPEN_COMPLIANCE_NOTION_NAME",
                "Notion workspace name",
                "The name of the workspace the integration belongs to"
            ),
            secret(
                "OPEN_COMPLIANCE_NOTION_TOKEN_FILE",
                "Integration token",
                "The Internal Integration Secret of an integration that may read user information with email addresses"
            ),
        ]
    ),
    connection!(
        Confluence,
        "Confluence",
        "OPEN_COMPLIANCE_CONFLUENCE_WORKSPACE",
        [
            text(
                "OPEN_COMPLIANCE_CONFLUENCE_SITE",
                "Site",
                "The first part of your Confluence address, such as example for example.atlassian.net. A pasted address works too."
            ),
            text(
                "OPEN_COMPLIANCE_CONFLUENCE_EMAIL",
                "Account email",
                "Of the Atlassian account the API token belongs to"
            ),
            secret(
                "OPEN_COMPLIANCE_CONFLUENCE_API_TOKEN_FILE",
                "API token",
                "A classic token from id.atlassian.com > Security > API tokens, of an account that can view every space"
            ),
        ]
    ),
    connection!(
        Zendesk,
        "Zendesk",
        "OPEN_COMPLIANCE_ZENDESK_WORKSPACE",
        [
            text(
                "OPEN_COMPLIANCE_ZENDESK_SUBDOMAIN",
                "Subdomain",
                "The first part of your zendesk.com address, such as example"
            ),
            optional(
                "OPEN_COMPLIANCE_ZENDESK_CLIENT_ID",
                "OAuth client ID",
                "Identifier of the confidential OAuth client"
            ),
            either_secret(
                "OPEN_COMPLIANCE_ZENDESK_CLIENT_SECRET_FILE",
                "OAuth client secret",
                "Use the client secret with the client ID for users:read"
            ),
            optional(
                "OPEN_COMPLIANCE_ZENDESK_EMAIL",
                "Admin email",
                "Only for an existing API token"
            ),
            either_secret(
                "OPEN_COMPLIANCE_ZENDESK_API_TOKEN_FILE",
                "API token",
                "Use an existing token with the admin email instead of OAuth"
            ),
        ]
    ),
    connection!(
        Github,
        "GitHub",
        "OPEN_COMPLIANCE_GITHUB_WORKSPACE",
        [
            text(
                "OPEN_COMPLIANCE_GITHUB_APP_ID",
                "App ID",
                "On the App's settings page on GitHub, under About"
            ),
            text(
                "OPEN_COMPLIANCE_GITHUB_INSTALLATION_ID",
                "Installation ID",
                "The number at the end of the App's installation page address"
            ),
            secret(
                "OPEN_COMPLIANCE_GITHUB_PRIVATE_KEY_FILE",
                "Private key",
                "The .pem file GitHub gave you"
            ),
            optional(
                "OPEN_COMPLIANCE_GITHUB_URL",
                "GitHub address",
                "Leave empty for github.com; your GitHub Enterprise such as https://github.example.com or https://example.ghe.com"
            ),
            optional_secret(
                "OPEN_COMPLIANCE_GITHUB_CA_FILE",
                "Certificate authority",
                "Only when your GitHub's certificate comes from your company's own authority: its PEM certificate"
            ),
        ]
    ),
    connection!(
        Gitlab,
        "GitLab",
        "OPEN_COMPLIANCE_GITLAB_WORKSPACE",
        [secret(
            "OPEN_COMPLIANCE_GITLAB_TOKEN_FILE",
            "Access token",
            "From Settings > Access tokens, with read_api only"
        ),]
    ),
    connection!(
        GoogleCloud,
        "Google Cloud",
        "OPEN_COMPLIANCE_GCP_WORKSPACE",
        [
            optional(
                "OPEN_COMPLIANCE_GCP_ORGANIZATION_ID",
                "Organization ID",
                "Numeric, from gcloud organizations list. Fill in this or Projects, not both"
            ),
            optional(
                "OPEN_COMPLIANCE_GCP_PROJECTS",
                "Projects",
                "Project IDs (not names), comma-separated, from gcloud projects list. Fill in this or Organization ID, not both"
            ),
            secret(
                "OPEN_COMPLIANCE_GCP_CREDENTIALS_FILE",
                "Service account key",
                "Paste all of key.json, which the setup script wrote"
            ),
        ]
    ),
    connection!(
        GoogleWorkspace,
        "Google Workspace",
        "OPEN_COMPLIANCE_GOOGLE_WORKSPACE",
        [
            text(
                "OPEN_COMPLIANCE_GOOGLE_CUSTOMER",
                "Customer ID",
                "Google Admin console > Account settings > Profile. Such as C01234567, not my_customer"
            ),
            text(
                "OPEN_COMPLIANCE_GOOGLE_CLIENT_ID",
                "OAuth client ID",
                "Google Auth Platform > Clients: a client of type Web application with the redirect address above"
            ),
            secret(
                "OPEN_COMPLIANCE_GOOGLE_CLIENT_SECRET_FILE",
                "OAuth client secret",
                "Shown with the client ID when the OAuth client is created"
            ),
        ]
    ),
    connection!(
        Hibob,
        "HiBob",
        "OPEN_COMPLIANCE_HIBOB_WORKSPACE",
        [
            text(
                "OPEN_COMPLIANCE_HIBOB_SERVICE_USER_ID",
                "Service user ID",
                "From Settings > Integrations > Service users in HiBob"
            ),
            secret(
                "OPEN_COMPLIANCE_HIBOB_TOKEN_FILE",
                "Service user token",
                "HiBob shows it once, when you create the service user"
            ),
        ]
    ),
    connection!(
        JamfPro,
        "Jamf Pro",
        "OPEN_COMPLIANCE_JAMF_PRO_WORKSPACE",
        [
            text(
                "OPEN_COMPLIANCE_JAMF_PRO_URL",
                "Server address",
                "Such as https://example.jamfcloud.com"
            ),
            text(
                "OPEN_COMPLIANCE_JAMF_PRO_CLIENT_ID",
                "API client ID",
                "From Settings > API roles and clients in Jamf Pro"
            ),
            secret(
                "OPEN_COMPLIANCE_JAMF_PRO_CLIENT_SECRET_FILE",
                "API client secret",
                "Shown when that client's secret is generated; give its role read privileges only"
            ),
        ]
    ),
    connection!(
        Jira,
        "Jira",
        "OPEN_COMPLIANCE_JIRA_WORKSPACE",
        [
            text(
                "OPEN_COMPLIANCE_JIRA_CLOUD_ID",
                "Cloud ID",
                "A UUID; open https://<site>.atlassian.net/_edge/tenant_info to see it"
            ),
            secret(
                "OPEN_COMPLIANCE_JIRA_TOKEN_FILE",
                "API token",
                "A scoped API token from id.atlassian.com > Security > API tokens, or an OAuth access token"
            ),
            optional(
                "OPEN_COMPLIANCE_JIRA_ACCOUNT_EMAIL",
                "Account email",
                "Of the Atlassian account the API token belongs to"
            ),
            optional(
                "OPEN_COMPLIANCE_JIRA_SITE_URL",
                "Site address",
                "Such as https://example.atlassian.net"
            ),
        ]
    ),
    connection!(
        Jumpcloud,
        "JumpCloud",
        "OPEN_COMPLIANCE_JUMPCLOUD_WORKSPACE",
        [
            secret(
                "OPEN_COMPLIANCE_JUMPCLOUD_API_KEY_FILE",
                "Administrator API key",
                "From your account menu > My API Key in the JumpCloud Admin Portal"
            ),
            optional(
                "OPEN_COMPLIANCE_JUMPCLOUD_REGION",
                "Region",
                "us (default), eu or in"
            ),
        ]
    ),
    connection!(
        Kandji,
        "Kandji",
        "OPEN_COMPLIANCE_KANDJI_WORKSPACE",
        [
            text(
                "OPEN_COMPLIANCE_KANDJI_URL",
                "API address",
                "Your organization's API URL, from Settings > Access, such as https://example.api.kandji.io"
            ),
            secret(
                "OPEN_COMPLIANCE_KANDJI_API_TOKEN_FILE",
                "API token",
                "From Settings > Access > API Token, with only Device information, FileVault and, optionally, Application firewall read permissions"
            ),
        ]
    ),
    connection!(
        Knowbe4,
        "KnowBe4",
        "OPEN_COMPLIANCE_KNOWBE4_WORKSPACE",
        [
            text(
                "OPEN_COMPLIANCE_KNOWBE4_BASE_URL",
                "Reporting API address",
                "By region: https://us.api.knowbe4.com, or the eu, ca, uk or de address"
            ),
            secret(
                "OPEN_COMPLIANCE_KNOWBE4_API_KEY_FILE",
                "Reporting API key",
                "From Account Settings > Account Integrations > API > Reporting API in KnowBe4"
            ),
        ]
    ),
    connection!(
        Linear,
        "Linear",
        "OPEN_COMPLIANCE_LINEAR_WORKSPACE",
        [
            text(
                "OPEN_COMPLIANCE_LINEAR_ORGANIZATION",
                "Organization",
                "The part after linear.app/ in your Linear address"
            ),
            either_secret(
                "OPEN_COMPLIANCE_LINEAR_TOKEN_FILE",
                "API key",
                "From Settings > Account > Security & Access in Linear, created with Read only; or an OAuth access token with the read scope"
            ),
            optional(
                "OPEN_COMPLIANCE_LINEAR_CLIENT_ID",
                "OAuth client ID",
                "Only for a Linear OAuth app, with its client secret; leave empty when you use an API key"
            ),
            either_secret(
                "OPEN_COMPLIANCE_LINEAR_CLIENT_SECRET_FILE",
                "OAuth client secret",
                "Of a Linear OAuth app with Client credentials turned on and the read scope only"
            ),
        ]
    ),
    connection!(
        MicrosoftDefenderEndpoint,
        "Microsoft Defender for Endpoint",
        "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_WORKSPACE",
        [
            text(
                "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_TENANT_ID",
                "Tenant ID",
                "The Directory (tenant) ID on the app registration's Overview page in Microsoft Entra"
            ),
            text(
                "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_ID",
                "Client ID",
                "The Application (client) ID on the same Overview page"
            ),
            either_secret(
                "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_SECRET_FILE",
                "Client secret",
                "The secret's Value (not its ID) from Certificates & secrets, or a certificate below"
            ),
            either_secret(
                "OPEN_COMPLIANCE_MICROSOFT_DEFENDER_ENDPOINT_CLIENT_CERTIFICATE_FILE",
                "Client certificate",
                "PEM with the private key"
            ),
        ]
    ),
    connection!(
        Entra,
        "Microsoft Entra ID",
        "OPEN_COMPLIANCE_ENTRA_WORKSPACE",
        [
            text(
                "OPEN_COMPLIANCE_ENTRA_TENANT_ID",
                "Tenant ID",
                "The Directory (tenant) ID on the app registration's Overview page in Microsoft Entra"
            ),
            text(
                "OPEN_COMPLIANCE_ENTRA_CLIENT_ID",
                "Client ID",
                "The Application (client) ID on the same Overview page"
            ),
            either_secret(
                "OPEN_COMPLIANCE_ENTRA_CLIENT_SECRET_FILE",
                "Client secret",
                "The secret's Value (not its ID) from Certificates & secrets, or a certificate below"
            ),
            either_secret(
                "OPEN_COMPLIANCE_ENTRA_CLIENT_CERTIFICATE_FILE",
                "Client certificate",
                "PEM with the private key"
            ),
        ]
    ),
    connection!(
        Intune,
        "Microsoft Intune",
        "OPEN_COMPLIANCE_INTUNE_WORKSPACE",
        [
            text(
                "OPEN_COMPLIANCE_INTUNE_TENANT_ID",
                "Tenant ID",
                "The Directory (tenant) ID on the app registration's Overview page in Microsoft Entra"
            ),
            text(
                "OPEN_COMPLIANCE_INTUNE_CLIENT_ID",
                "Client ID",
                "The Application (client) ID on the same Overview page"
            ),
            either_secret(
                "OPEN_COMPLIANCE_INTUNE_CLIENT_SECRET_FILE",
                "Client secret",
                "The secret's Value (not its ID) from Certificates & secrets, or a certificate below"
            ),
            either_secret(
                "OPEN_COMPLIANCE_INTUNE_CLIENT_CERTIFICATE_FILE",
                "Client certificate",
                "PEM with the private key"
            ),
        ]
    ),
    connection!(
        MongodbAtlas,
        "MongoDB Atlas",
        "OPEN_COMPLIANCE_MONGODB_ATLAS_WORKSPACE",
        [
            text(
                "OPEN_COMPLIANCE_MONGODB_ATLAS_ORG_ID",
                "Organization ID",
                "24 hexadecimal characters, from Organization Settings in Atlas"
            ),
            text(
                "OPEN_COMPLIANCE_MONGODB_ATLAS_CLIENT_ID",
                "Service account client ID",
                "Of a service account, from Identity & Access > Applications in Atlas"
            ),
            secret(
                "OPEN_COMPLIANCE_MONGODB_ATLAS_CLIENT_SECRET_FILE",
                "Service account secret",
                "Shown once when the service account is created; give it Organization Read Only"
            ),
        ]
    ),
    connection!(
        Netlify,
        "Netlify",
        "OPEN_COMPLIANCE_NETLIFY_WORKSPACE",
        [
            text(
                "OPEN_COMPLIANCE_NETLIFY_ACCOUNT_SLUG",
                "Team slug",
                "The name after /teams/ in your team's app.netlify.com address"
            ),
            secret(
                "OPEN_COMPLIANCE_NETLIFY_TOKEN_FILE",
                "Personal access token",
                "From User settings > Applications > Personal access tokens in Netlify"
            ),
        ]
    ),
    connection!(
        Okta,
        "Okta",
        "OPEN_COMPLIANCE_OKTA_WORKSPACE",
        [
            text(
                "OPEN_COMPLIANCE_OKTA_ORG_URL",
                "Org address",
                "Such as https://example.okta.com, without -admin"
            ),
            text(
                "OPEN_COMPLIANCE_OKTA_CLIENT_ID",
                "Service app client ID",
                "On the General tab of the API Services app in the Okta Admin Console"
            ),
            secret(
                "OPEN_COMPLIANCE_OKTA_PRIVATE_KEY_FILE",
                "Private key",
                "PEM private key: the one Okta generates (shown once) or your own RSA or P-256 key"
            ),
            optional(
                "OPEN_COMPLIANCE_OKTA_KEY_ID",
                "Key ID",
                "Needed when the app has more than one key"
            ),
        ]
    ),
    connection!(
        Pagerduty,
        "PagerDuty",
        "OPEN_COMPLIANCE_PAGERDUTY_WORKSPACE",
        [
            text(
                "OPEN_COMPLIANCE_PAGERDUTY_REGION",
                "Region",
                "us, or eu if your PagerDuty address ends in .eu.pagerduty.com"
            ),
            either_secret(
                "OPEN_COMPLIANCE_PAGERDUTY_API_KEY_FILE",
                "Read-only API key",
                "From Integrations > API Access Keys, read-only; or an OAuth app below"
            ),
            optional(
                "OPEN_COMPLIANCE_PAGERDUTY_SUBDOMAIN",
                "Subdomain",
                "Needed with an OAuth app"
            ),
            optional(
                "OPEN_COMPLIANCE_PAGERDUTY_CLIENT_ID",
                "OAuth client ID",
                "Of a private OAuth app, from Integrations > App Registration in PagerDuty"
            ),
            either_secret(
                "OPEN_COMPLIANCE_PAGERDUTY_CLIENT_SECRET_FILE",
                "OAuth client secret",
                "Shown when that app's OAuth credentials are created"
            ),
        ]
    ),
    connection!(
        Personio,
        "Personio",
        "OPEN_COMPLIANCE_PERSONIO_WORKSPACE",
        [
            text(
                "OPEN_COMPLIANCE_PERSONIO_CLIENT_ID",
                "Client ID",
                "Of an API credential, from Settings > Integrations > API credentials"
            ),
            secret(
                "OPEN_COMPLIANCE_PERSONIO_CLIENT_SECRET_FILE",
                "Client secret",
                "Of an API credential with read access to Persons"
            ),
        ]
    ),
    connection!(
        QualysVmdr,
        "Qualys VMDR",
        "OPEN_COMPLIANCE_QUALYS_VMDR_WORKSPACE",
        [
            text(
                "OPEN_COMPLIANCE_QUALYS_VMDR_PLATFORM",
                "Platform",
                "From the address you sign in at: qualysguard.qualys.com is US1, qualysguard.qualys.eu is EU1"
            ),
            secret(
                "OPEN_COMPLIANCE_QUALYS_VMDR_USERNAME_FILE",
                "Username",
                "Of a dedicated Qualys user with the Reader role and API access"
            ),
            secret(
                "OPEN_COMPLIANCE_QUALYS_VMDR_PASSWORD_FILE",
                "Password",
                "That user's password"
            ),
        ]
    ),
    connection!(
        Render,
        "Render",
        "OPEN_COMPLIANCE_RENDER_WORKSPACE",
        [
            secret(
                "OPEN_COMPLIANCE_RENDER_TOKEN_FILE",
                "API key",
                "From Account Settings > API Keys in the Render Dashboard"
            ),
            optional(
                "OPEN_COMPLIANCE_RENDER_ORG_ID",
                "Organization ID",
                "Your Render organization's ID, only with an audit log key"
            ),
            optional_secret(
                "OPEN_COMPLIANCE_RENDER_ORG_AUDIT_TOKEN_FILE",
                "Audit log API key",
                "From Organization Settings > Audit Logs > Audit Log API Keys, on Scale or Enterprise plans"
            ),
        ]
    ),
    connection!(
        Rippling,
        "Rippling",
        "OPEN_COMPLIANCE_RIPPLING_WORKSPACE",
        [secret(
            "OPEN_COMPLIANCE_RIPPLING_TOKEN_FILE",
            "API token",
            "From Developer > API credentials > New API token in Rippling, owned by an account that stays"
        ),]
    ),
    connection!(
        Sentinelone,
        "SentinelOne",
        "OPEN_COMPLIANCE_SENTINELONE_WORKSPACE",
        [
            text(
                "OPEN_COMPLIANCE_SENTINELONE_URL",
                "Console address",
                "Such as https://usea1-example.sentinelone.net"
            ),
            secret(
                "OPEN_COMPLIANCE_SENTINELONE_API_TOKEN_FILE",
                "API token",
                "Of a service user with the Viewer role"
            ),
        ]
    ),
    connection!(
        Slack,
        "Slack",
        "OPEN_COMPLIANCE_SLACK_WORKSPACE",
        [
            text(
                "OPEN_COMPLIANCE_SLACK_TEAM_ID",
                "Team ID",
                "The part of app.slack.com/client/… that starts with T, or E for an Enterprise organization"
            ),
            optional(
                "OPEN_COMPLIANCE_SLACK_CLIENT_ID",
                "App client ID",
                "From the app's Basic Information > App Credentials, with a client secret; or a token below"
            ),
            either_secret(
                "OPEN_COMPLIANCE_SLACK_CLIENT_SECRET_FILE",
                "App client secret",
                "Needs an HTTPS address"
            ),
            either_secret(
                "OPEN_COMPLIANCE_SLACK_TOKEN_FILE",
                "User OAuth token",
                "From the app's Install App page; starts with xoxp-"
            ),
        ]
    ),
    connection!(
        Snowflake,
        "Snowflake",
        "OPEN_COMPLIANCE_SNOWFLAKE_WORKSPACE",
        [
            text(
                "OPEN_COMPLIANCE_SNOWFLAKE_ACCOUNT",
                "Account identifier",
                "Such as myorg-myaccount, from your account menu > Account > View account details in Snowsight"
            ),
            text(
                "OPEN_COMPLIANCE_SNOWFLAKE_USER",
                "User",
                "A service user with key-pair sign-in, such as OPEN_COMPLIANCE_SVC"
            ),
            text(
                "OPEN_COMPLIANCE_SNOWFLAKE_ROLE",
                "Role",
                "Read-only, such as OPEN_COMPLIANCE_READER"
            ),
            text(
                "OPEN_COMPLIANCE_SNOWFLAKE_WAREHOUSE",
                "Warehouse",
                "A warehouse that role may use, such as COMPUTE_WH"
            ),
            secret(
                "OPEN_COMPLIANCE_SNOWFLAKE_PRIVATE_KEY_FILE",
                "Private key",
                "The PEM private key, such as open-compliance-snowflake.p8"
            ),
        ]
    ),
    connection!(
        Snyk,
        "Snyk",
        "OPEN_COMPLIANCE_SNYK_WORKSPACE",
        [
            text(
                "OPEN_COMPLIANCE_SNYK_REGION",
                "Region",
                "SNYK-US-01 for app.snyk.io, or SNYK-US-02, SNYK-EU-01, SNYK-AU-01"
            ),
            secret(
                "OPEN_COMPLIANCE_SNYK_API_TOKEN_FILE",
                "Service account token",
                "Of a service account with a read-only role, from your Snyk group or organization settings"
            ),
            optional(
                "OPEN_COMPLIANCE_SNYK_ORG_ID",
                "Organization ID",
                "From the organization's Settings > General. Empty reads every organization the token reaches"
            ),
        ]
    ),
    connection!(
        SophosCentral,
        "Sophos Central",
        "OPEN_COMPLIANCE_SOPHOS_CENTRAL_WORKSPACE",
        [
            text(
                "OPEN_COMPLIANCE_SOPHOS_CENTRAL_CLIENT_ID",
                "API client ID",
                "From Global Settings > API Credentials Management in Sophos Central"
            ),
            secret(
                "OPEN_COMPLIANCE_SOPHOS_CENTRAL_CLIENT_SECRET_FILE",
                "API client secret",
                "Shown when that credential is added with the Service Principal Read-Only role"
            ),
        ]
    ),
    connection!(
        Supabase,
        "Supabase",
        "OPEN_COMPLIANCE_SUPABASE_WORKSPACE",
        [
            text(
                "OPEN_COMPLIANCE_SUPABASE_ORG_SLUG",
                "Organization slug",
                "The name after /org/ in your organization's Supabase dashboard address"
            ),
            secret(
                "OPEN_COMPLIANCE_SUPABASE_TOKEN_FILE",
                "Scoped access token",
                "Read-only, starts with sbp_, from Account Settings > Access Tokens"
            ),
        ]
    ),
    connection!(
        Tailscale,
        "Tailscale",
        "OPEN_COMPLIANCE_TAILSCALE_WORKSPACE",
        [
            text(
                "OPEN_COMPLIANCE_TAILSCALE_TAILNET",
                "Tailnet name",
                "Such as example.com, from Settings > General"
            ),
            text(
                "OPEN_COMPLIANCE_TAILSCALE_CLIENT_ID",
                "OAuth client ID",
                "From Settings > Trust credentials > Credential > OAuth"
            ),
            secret(
                "OPEN_COMPLIANCE_TAILSCALE_CLIENT_SECRET_FILE",
                "OAuth client secret",
                "Shown once; give the credential only Devices: Core with Read"
            ),
        ]
    ),
    connection!(
        TenableVm,
        "Tenable VM",
        "OPEN_COMPLIANCE_TENABLE_VM_WORKSPACE",
        [
            secret(
                "OPEN_COMPLIANCE_TENABLE_VM_ACCESS_KEY_FILE",
                "Access key",
                "From Settings > My Account > API Keys in Tenable Vulnerability Management"
            ),
            secret(
                "OPEN_COMPLIANCE_TENABLE_VM_SECRET_KEY_FILE",
                "Secret key",
                "Generated with the access key and shown once"
            ),
            optional(
                "OPEN_COMPLIANCE_TENABLE_VM_DEPLOYMENT",
                "Deployment",
                "Empty for cloud.tenable.com, or fedcloud"
            ),
        ]
    ),
    connection!(
        Vercel,
        "Vercel",
        "OPEN_COMPLIANCE_VERCEL_WORKSPACE",
        [
            text(
                "OPEN_COMPLIANCE_VERCEL_TEAM_ID",
                "Team ID",
                "Starts with team_, from Team Settings > General in Vercel"
            ),
            secret(
                "OPEN_COMPLIANCE_VERCEL_TOKEN_FILE",
                "Team access token",
                "From Account Settings > Tokens in Vercel, scoped to that team"
            ),
        ]
    ),
];

/// The connection form of `provider`, when the app can connect it.
pub fn connection(provider: Provider) -> Option<&'static Connection> {
    CONNECTIONS
        .iter()
        .find(|connection| connection.provider == provider)
}

impl Connection {
    /// Every setting the connector reads for its connection: the workspace and each field.
    pub fn keys(&self) -> impl Iterator<Item = &'static str> {
        std::iter::once(self.workspace).chain(self.fields.iter().map(|field| field.key))
    }

    /// The field that fills `key`, if the form has one.
    pub fn field(&self, key: &str) -> Option<&'static Field> {
        self.fields.iter().find(|field| field.key == key)
    }
}

/// The provider an app-connectable connector is stored under, by its stored name.
pub fn provider_named(name: &str) -> Option<Provider> {
    CONNECTIONS
        .iter()
        .map(|connection| connection.provider)
        .find(|provider| provider.as_str() == name)
}
