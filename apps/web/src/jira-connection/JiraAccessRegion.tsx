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
    purpose: "Search issues in configured projects, read status transition history, and read remote pull request links.",
    granted: null,
  },
  {
    scope: "read:servicedesk-request",
    purpose: "Read Jira Service Management approval records for service_desk projects; not requested for other Jira project types.",
    granted: null,
  },
  {
    scope: "read:jira-user",
    purpose: "Read requester and approver account identities on issues, changelogs, and approval records to verify separation of duties.",
    granted: null,
  },
];

function authModeLabel(authMode: JiraAuthMode | null): string {
  if (authMode === "scoped_api_token") {
    return "Atlassian Scoped API Token";
  }
  if (authMode === "oauth_bearer") {
    return "OAuth 2.0 bearer token";
  }
  return "Atlassian API token";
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
  const narrow = useIsNarrow();
  const displayedScopes = scopes.length > 0 ? scopes : REQUIRED_JIRA_SCOPES;
  const hasSiteHost = jiraSiteHost(siteUrl) !== null;

  return (
    <Region
      title="Access"
      meta={displayedScopes.length === 1 ? "1 scope" : `${displayedScopes.length} scopes`}
      description={description}
    >
      {configured && (
        <Facts placement="page" aria-label="Credential model">
          <MetadataListItem label="Signs in with">{authModeLabel(authMode)}</MetadataListItem>
          {cloudId && hasSiteHost && (
            <MetadataListItem label="Cloud ID">
              <Identifier value={cloudId} label="cloud ID" />
            </MetadataListItem>
          )}
        </Facts>
      )}
      <Rows aria-label="Jira Cloud scopes">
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
        The Atlassian account needs Browse projects access and visibility into relevant issue security levels; Jira
        Service Management approvals also require customer-request access and a JSM plan with approvals.
      </Text>
    </Region>
  );
}
