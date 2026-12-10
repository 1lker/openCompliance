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
  if (authMode === "oauth_app") return "OAuth 2.0 client credentials app";
  if (authMode === "token_file") return "OAuth 2.0 bearer token file";
  return "Not configured";
}

/**
 * The Linear read-only OAuth scope, credential model, private-team visibility, and plan notes.
 * Open Compliance never accepts Linear Personal API Keys (`lin_api_`) or browser credentials;
 * each run reads server-managed OAuth credentials fresh (exchanging `client_credentials` or reading
 * the bearer token file) against `api.linear.app/graphql`.
 */
export default function LinearAccessRegion({
  scopes,
  description,
  configured,
  authMode,
  credentialSource,
}: {
  scopes: readonly LinearScope[];
  description: string;
  configured: boolean;
  authMode: LinearAuthMode | null;
  credentialSource: string | null;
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
          <MetadataListItem label="Credential source">{credentialSource ?? "Server secret file"}</MetadataListItem>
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
        {!configured ? "Works on every Linear plan, including Free. " : ""}
        Personal API keys (lin_api_) are refused because they use a different authentication header format and their
        scopes cannot be checked from the key string.{" "}
        {authMode === "oauth_app"
          ? "Each run obtains a fresh 30-day read-only app token in memory from Linear's OAuth client credentials endpoint using the server client secret file, so scheduled runs keep working without manual token rotation; private teams must be granted to the OAuth app on its app details page."
          : authMode === "token_file"
            ? "OAuth bearer tokens expire (24 hours for authorization-code tokens; 30 days for client_credentials app tokens), so rotate the server token file externally or switch to OAuth client credentials for unattended runs; private teams must be granted to the token's user or OAuth app."
            : "Configure an OAuth 2.0 client credentials app so scheduled runs mint fresh 30-day read-only app tokens automatically without manual rotation, or point to an externally rotated OAuth bearer token file (24-hour authorization-code tokens; 30-day app tokens). Private teams must be granted to the OAuth app on its app details page or to the token's user."}
        {" "}Approvals are verified from workflow state transitions into configured approved states by an actor other
        than the issue creator, and Enterprise Audit Logs are not read.
      </Text>
    </Region>
  );
}
