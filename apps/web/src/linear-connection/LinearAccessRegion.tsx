import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { useIsNarrow } from "../ui/breakpoints";
import { Facts, MachineText, Region, Rows, TightStack } from "../ui/layout";
import { LifecycleText } from "../ui/status/LifecycleText";
import type { LinearScope } from "./transport";

const REQUIRED_LINEAR_SCOPES: readonly LinearScope[] = [
  {
    scope: "read",
    purpose: "Read-only GraphQL access to workspace identity, accessible teams, issues in configured teams, workflow state transitions, and pull-request attachments.",
    granted: null,
  },
];

/**
 * The Linear read-only OAuth scope, credential model, private-team visibility, and plan notes.
 * Open Compliance never accepts Linear Personal API Keys (`lin_api_`) or browser credentials;
 * each run reads the operator-managed server OAuth token file fresh against `api.linear.app/graphql`.
 */
export default function LinearAccessRegion({
  scopes,
  organization,
  description,
  configured,
}: {
  scopes: readonly LinearScope[];
  organization: string | null;
  description: string;
  configured: boolean;
}) {
  const narrow = useIsNarrow();
  const displayedScopes = scopes.length > 0 ? scopes : REQUIRED_LINEAR_SCOPES;

  return (
    <Region
      title="Access"
      meta={displayedScopes.length === 1 ? "1 scope" : `${displayedScopes.length} scopes`}
      description={description}
    >
      <Facts placement="page" aria-label="Credential model">
        <MetadataListItem label="Signs in with">OAuth 2.0 bearer token file on the server</MetadataListItem>
        {configured && organization && (
          <MetadataListItem label="Organization">
            <MachineText><BreakAtSeparators value={organization} /></MachineText>
          </MetadataListItem>
        )}
        <MetadataListItem label="Personal API keys">Not accepted (grant read/write access)</MetadataListItem>
        <MetadataListItem label="Plan requirement">Every Linear plan including Free</MetadataListItem>
      </Facts>
      <Rows aria-label="Linear scopes">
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
        Works on every Linear plan including Free. Personal API Keys (lin_api_) are rejected because they grant
        read/write access; only a read-only OAuth 2.0 token with the read scope is accepted. Linear has no native
        approval object, so approvals are verified from workflow state transitions into configured approved states by an
        actor other than the issue creator before implementation. Private teams are invisible to the API unless the
        OAuth token&apos;s user belongs to them. Linear workspace Audit Logs require Linear Enterprise and are not read
        by this check.
      </Text>
    </Region>
  );
}
