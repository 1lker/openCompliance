import { connectorText } from "../connectors/connectorText";
import { formatCount } from "../ui/format";
import { useTranslation } from "react-i18next";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { useIsNarrow } from "../ui/breakpoints";
import { Identifier } from "../ui/Identifier";
import { Facts, MachineText, Region, Rows, TightStack } from "../ui/layout";
import { LifecycleText } from "../ui/status/LifecycleText";
import type { JiraAuthMode, JiraScope } from "./transport";

const REQUIRED_JIRA_SCOPES: readonly JiraScope[] = [
  {
    scope: "read:jira-work",
    get purpose() { return connectorText("providers.jira.searchIssuesInConfiguredProjectsReadStatusTransition"); },
    granted: null,
  },
  {
    scope: "read:servicedesk-request",
    get purpose() { return connectorText("providers.jira.readJiraServiceManagementApprovalRecordsForService"); },
    granted: null,
  },
  {
    scope: "read:jira-user",
    get purpose() { return connectorText("providers.jira.readRequesterAndApproverAccountIdentitiesOnIssues"); },
    granted: null,
  },
];

function authModeLabel(authMode: JiraAuthMode | null): string {
  if (authMode === "scoped_api_token") {
    return connectorText("providers.jira.atlassianScopedAPIToken");
  }
  if (authMode === "oauth_bearer") {
    return connectorText("providers.common.oauth20BearerToken");
  }
  return connectorText("providers.jira.atlassianAPIToken");
}

export function jiraSiteHost(siteUrl: string | null): string | null {
  const host = siteUrl?.trim().replace(/^https?:\/\//, "").replace(/\/+$/, "").trim() ?? "";
  return host.length > 0 ? host : null;
}

/**
 * The Jira Cloud read-only API scopes, authentication mode, and project access notes.
 */
export default function JiraAccessRegion({
  scopes,
  authMode,
  cloudId,
  siteUrl,
  description,
  configured,
}: {
  scopes: readonly JiraScope[];
  authMode: JiraAuthMode | null;
  cloudId: string | null;
  siteUrl: string | null;
  description: string;
  configured: boolean;
}) {
  const { t } = useTranslation("evidence-connectors");
  const narrow = useIsNarrow();
  const displayedScopes = scopes.length > 0 ? scopes : REQUIRED_JIRA_SCOPES;
  const hasSiteHost = jiraSiteHost(siteUrl) !== null;

  return (
    <Region
      title={t("providers.common.access")}
      meta={t("providers.common.scopes", { count: displayedScopes.length, amount: formatCount(displayedScopes.length) })}
      description={description}
    >
      {configured && (
        <Facts placement="page" aria-label={t("providers.common.credentialModel")}>
          <MetadataListItem label={t("providers.common.signsInWith")}>{authModeLabel(authMode)}</MetadataListItem>
          {cloudId && hasSiteHost && (
            <MetadataListItem label={t("providers.jira.cloudID")}>
              <Identifier value={cloudId} label={t("providers.jira.cloudID2")} />
            </MetadataListItem>
          )}
        </Facts>
      )}
      <Rows aria-label={t("providers.jira.jiraCloudScopes")}>
        {displayedScopes.map((item) => {
          const status = (
            <LifecycleText
              kind="connector_scope"
              state={item.granted === null ? "unchecked" : item.granted ? "granted" : "missing"}
            />
          );
          return (
            <ListItem
              key={item.scope}
              label={<MachineText><BreakAtSeparators value={item.scope} /></MachineText>}
              description={(
                <TightStack>
                  <Text color="secondary">{item.purpose}</Text>
                  {narrow && status}
                </TightStack>
              )}
              endContent={narrow ? undefined : status}
            />
          );
        })}
      </Rows>
      <Text color="secondary">
        {t("providers.jira.theAtlassianAccountNeedsBrowseProjectsAccessAnd")}
      </Text>
    </Region>
  );
}
