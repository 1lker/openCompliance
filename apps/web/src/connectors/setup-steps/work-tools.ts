import { connectorSetupGuide } from "../../connector-coverage/display";
import { i18n } from "../../i18n";
import type { SetupStep, SetupSteps } from "./types";

const text = i18n.getFixedT(null, "connector-setup-work-tools");

const ATLASSIAN_TOKENS = "https://id.atlassian.com/manage-profile/security/api-tokens";

/** Where Atlassian API tokens are made (Jira, Confluence and Bitbucket all use them). */
function atlassianTokens(): SetupStep["link"] {
  return { href: ATLASSIAN_TOKENS, label: text("links.atlassianTokens") };
}

/** A section of the connector setup guide, for what does not fit on the page (scope tables, a second sign-in mode). */
function guideLink(anchor: string): SetupStep["link"] {
  return { guide: connectorSetupGuide(anchor), label: i18n.t("evidence-connectors:setupSteps.openSetupGuide") };
}

/**
 * deploy/slack/app-manifest.json cut to what Slack needs. On HTTPS it carries this Open Compliance's own callback as its
 * redirect address: the page's origin is the server's, since sign-in refuses any other origin. Slack takes only HTTPS
 * redirects, and the token path that a plain HTTP install uses needs none, so there the manifest leaves it out.
 */
function slackManifest(): string {
  const { origin, protocol } = window.location;
  return [
    "{",
    "  \"display_information\": { \"name\": \"Open Compliance\" },",
    "  \"oauth_config\": {",
    ...(protocol === "https:" ? [`    "redirect_urls": ["${origin}/api/connectors/slack/callback"],`] : []),
    "    \"scopes\": { \"user\": [\"users:read\", \"users:read.email\"] }",
    "  }",
    "}",
  ].join("\n");
}

/** Code, ticketing, chat, documentation and monitoring tools. Facts follow each crate and docs/connector-setup.md. */
export const workToolsSetupSteps: SetupSteps = {
  github: () => [
    { text: text("github.owner") },
    { text: text("github.create") },
    { text: text("github.save") },
    { text: text("github.install") },
    { text: text("github.connect", { button: i18n.t("evidence-connectors:connectors.connectDetail") }) },
    { text: text("github.enterprise", { button: i18n.t("evidence-connectors:connectors.connectDetail") }) },
  ],
  gitlab: () => [
    {
      text: text("gitlab.plan"),
      link: { href: "https://gitlab.com/-/user_settings/personal_access_tokens", label: text("links.gitlabTokens") },
    },
    { text: text("gitlab.openTokens") },
    { text: text("gitlab.create") },
    { text: text("gitlab.connect") },
    { text: text("gitlab.address") },
  ],
  bitbucket: () => [
    { text: text("bitbucket.admin") },
    { text: text("bitbucket.openTokens"), link: atlassianTokens() },
    { text: text("bitbucket.create") },
    { text: text("bitbucket.connect") },
    { text: text("bitbucket.workspace") },
  ],
  azure_devops: () => [
    { text: text("azureDevOps.permissions") },
    { text: text("azureDevOps.auditing") },
    { text: text("azureDevOps.openTokens"), link: { href: "https://dev.azure.com", label: text("links.azureDevOps") } },
    { text: text("azureDevOps.create"), link: guideLink("azure-devops-permissions-and-scopes") },
    { text: text("azureDevOps.connect") },
    { text: text("azureDevOps.organization") },
  ],
  jira: () => [
    { text: text("jira.cloudId"), code: "https://YOUR-SITE.atlassian.net/_edge/tenant_info" },
    { text: text("jira.openTokens"), link: atlassianTokens() },
    { text: text("jira.create") },
    { text: text("jira.plan") },
    { text: text("jira.connect") },
  ],
  linear: () => [
    { text: text("linear.create"), link: { href: "https://linear.app/settings/account/security", label: text("links.linearApi") } },
    { text: text("linear.scope") },
    { text: text("linear.oauth"), link: { href: "https://linear.app/settings/api/applications/new", label: text("links.linearOAuth") } },
    { text: text("linear.connect") },
    { text: text("linear.teams") },
  ],
  slack: () => [
    { text: text("slack.role") },
    { text: text("slack.create"), link: { href: "https://api.slack.com/apps", label: text("links.slackApps") } },
    { text: text("slack.manifest"), code: slackManifest() },
    { text: text("slack.credentials") },
    { text: text("slack.teamId") },
    { text: text("slack.connect") },
  ],
  notion: () => [
    { text: text("notion.owner") },
    {
      text: text("notion.create"),
      link: { href: "https://app.notion.com/developers/connections", label: text("links.notionIntegrations") },
    },
    { text: text("notion.capabilities") },
    { text: text("notion.connect") },
  ],
  confluence: () => [
    { text: text("confluence.site") },
    { text: text("confluence.token"), link: atlassianTokens() },
    { text: text("confluence.connect") },
  ],
  zendesk: () => [
    { text: text("zendesk.admin") },
    { text: text("zendesk.subdomain") },
    { text: text("zendesk.turnOn"), link: { href: "https://developer.zendesk.com/documentation/authentication/oauth-migration/", label: text("zendesk.guide") } },
    { text: text("zendesk.token") },
    { text: text("zendesk.connect") },
    { text: text("zendesk.legacy") },
  ],
  anthropic: () => [
    { text: text("anthropic.role") },
    { text: text("anthropic.create") },
    { text: text("anthropic.permissions") },
    { text: text("anthropic.organization") },
    { text: text("anthropic.connect") },
  ],
  openai: () => [
    { text: text("openai.role") },
    { text: text("openai.create") },
    { text: text("openai.permissions") },
    { text: text("openai.slug") },
    { text: text("openai.connect") },
  ],
  clerk: () => [
    { text: text("clerk.role") },
    { text: text("clerk.create") },
    { text: text("clerk.permissions") },
    { text: text("clerk.instance") },
    { text: text("clerk.connect") },
  ],
  doppler: () => [
    { text: text("doppler.role") },
    { text: text("doppler.create") },
    { text: text("doppler.workplace") },
    { text: text("doppler.serviceAccount") },
    { text: text("doppler.connect") },
  ],
  terraform: () => [
    { text: text("terraform.plan") },
    { text: text("terraform.team") },
    { text: text("terraform.project") },
    { text: text("terraform.owners") },
    { text: text("terraform.token") },
    { text: text("terraform.connect") },
  ],
  kubernetes: () => [
    { text: text("kubernetes.role") },
    { text: text("kubernetes.create") },
    { text: text("kubernetes.permissions") },
    { text: text("kubernetes.slug") },
    { text: text("kubernetes.connect") },
  ],
  sentry: () => [
    { text: text("sentry.role") },
    { text: text("sentry.create") },
    { text: text("sentry.permissions") },
    { text: text("sentry.slug") },
    { text: text("sentry.connect") },
  ],
  posthog: () => [
    { text: text("posthog.role") },
    { text: text("posthog.create") },
    { text: text("posthog.permissions") },
    { text: text("posthog.ids") },
    { text: text("posthog.connect") },
  ],
  pagerduty: () => [
    { text: text("pagerduty.role") },
    { text: text("pagerduty.plan") },
    { text: text("pagerduty.create") },
    { text: text("pagerduty.key"), link: guideLink("mode-b--scoped-oauth-20-private-app-client_credentials") },
    { text: text("pagerduty.connect") },
  ],
  datadog: () => [
    { text: text("datadog.admin") },
    { text: text("datadog.plan") },
    { text: text("datadog.role"), link: guideLink("datadog-permissions") },
    { text: text("datadog.serviceAccount") },
    { text: text("datadog.appKey") },
    { text: text("datadog.apiKey") },
    { text: text("datadog.connect") },
  ],
};
