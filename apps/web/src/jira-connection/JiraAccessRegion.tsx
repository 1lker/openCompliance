import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { useIsNarrow } from "../ui/breakpoints";
import { Facts, MachineText, Region, Rows, TightStack } from "../ui/layout";
import { LifecycleText } from "../ui/status/LifecycleText";
import type { JiraAuthMode, JiraScope } from "./transport";

const REQUIRED_JIRA_SCOPES: readonly JiraScope[] = [
  {
    scope: "read:jira-work",
    purpose: "Search issues in configured projects, read status transition history, and read linked pull requests.",
    granted: null,
  },
  {
    scope: "read:servicedesk-request",
    purpose: "Read Jira Service Management approval records, decisions, approvers, and completion timestamps.",
    granted: null,
  },
  {
    scope: "read:jira-user",
    purpose: "Read requester and approver account identities on issues, changelogs, and approval records to verify separation of duties.",
    granted: null,
  },
];

function authModeLabel(authMode: JiraAuthMode | null, configured: boolean): string {
  if (!configured) {
    return "OAuth 2.0 bearer token or Atlassian Scoped API Token file on the server";
  }
  if (authMode === "scoped_api_token") {
    return "Atlassian Scoped API Token file on the server";
  }
  if (authMode === "oauth_bearer") {
    return "OAuth 2.0 bearer token file on the server";
  }
  return "Token file on the server";
}

export function jiraSiteLabel(siteUrl: string | null, cloudId: string | null): string {
  if (siteUrl) return siteUrl.replace(/^https?:\/\//, "").replace(/\/+$/, "");
  if (cloudId) return cloudId;
  return "Not available";
}

/**
 * The Jira Cloud read-only API scopes, credential model, project permissions, and JSM plan notes.
 * Open Compliance never accepts or stores Jira tokens in the browser; each run reads the
 * operator-managed server token file fresh against the official Atlassian Cloud API gateway.
 */
export default function JiraAccessRegion({
  scopes,
  authMode,
  cloudId,
  description,
  configured,
}: {
  scopes: readonly JiraScope[];
  authMode: JiraAuthMode | null;
  cloudId: string | null;
  description: string;
  configured: boolean;
}) {
  const narrow = useIsNarrow();
  const displayedScopes = scopes.length > 0 ? scopes : REQUIRED_JIRA_SCOPES;

  return (
    <Region
      title="Access"
      meta={displayedScopes.length === 1 ? "1 scope" : `${displayedScopes.length} scopes`}
      description={description}
    >
      <Facts placement="page" aria-label="Credential model">
        <MetadataListItem label="Signs in with">{authModeLabel(authMode, configured)}</MetadataListItem>
        {configured && cloudId && (
          <MetadataListItem label="Cloud ID">
            <MachineText><BreakAtSeparators value={cloudId} /></MachineText>
          </MetadataListItem>
        )}
        <MetadataListItem label="Plan requirement">
          JSM for approval records; JSM Premium or Enterprise for Change Management
        </MetadataListItem>
      </Facts>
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
        The dedicated read-only Atlassian account also needs Browse projects permission on each configured project,
        access to any issue security levels covering sampled changes or access requests, and customer-request view
        permission for Jira Service Management approvals. Approval records require Jira Service Management (JSM
        Premium or Enterprise for Change Management); projects without JSM approval records report insufficient
        evidence.
      </Text>
    </Region>
  );
}
