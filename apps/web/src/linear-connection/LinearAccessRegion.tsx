import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { useIsNarrow } from "../ui/breakpoints";
import { Facts, MachineText, Region, Rows, TightStack } from "../ui/layout";
import { LifecycleText } from "../ui/status/LifecycleText";
import type { LinearAuthMode, LinearScope } from "./transport";

const REQUIRED_LINEAR_SCOPES: readonly LinearScope[] = [
  {
    scope: "read",
    purpose: "Read-only GraphQL access to workspace identity, accessible teams, active and archived issues in configured teams, workflow state transitions, and pull request attachments.",
    granted: null,
  },
];

function authModeLabel(authMode: LinearAuthMode | null): string {
  if (authMode === "oauth_app") return "OAuth 2.0 client credentials";
  if (authMode === "token_file") return "OAuth 2.0 bearer token";
  return "Not configured";
}

/**
 * The Linear read-only OAuth scope, authentication mode, private-team visibility, and plan support.
 */
export default function LinearAccessRegion({
  scopes,
  description,
  configured,
  authMode,
}: {
  scopes: readonly LinearScope[];
  description: string;
  configured: boolean;
  authMode: LinearAuthMode | null;
}) {
  const narrow = useIsNarrow();
  const displayedScopes = scopes.length > 0 ? scopes : REQUIRED_LINEAR_SCOPES;

  return (
    <Region
      title="Access"
      meta={displayedScopes.length === 1 ? "1 scope" : `${displayedScopes.length} scopes`}
      description={description}
    >
      {configured && (
        <Facts placement="page" aria-label="Credential model">
          <MetadataListItem label="Signs in with">{authModeLabel(authMode)}</MetadataListItem>
          <MetadataListItem label="Plan support">Every Linear plan, including Free</MetadataListItem>
        </Facts>
      )}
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
        {authMode === "oauth_app"
          ? "Grant the OAuth app access to each configured private team on its Linear app settings page."
          : authMode === "token_file"
            ? "Grant the token access to each configured private team; switch to an OAuth client credentials app to avoid manual token renewal."
            : "Works on every Linear plan, including Free. Private teams must be granted to the OAuth app or token."}
      </Text>
    </Region>
  );
}
