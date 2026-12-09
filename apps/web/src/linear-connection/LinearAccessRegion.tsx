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
    purpose: "Read-only GraphQL access to workspace identity, accessible teams, active and archived issues in configured teams, workflow state transitions, and pull request attachments.",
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
  description,
  configured,
}: {
  scopes: readonly LinearScope[];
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
      {configured && (
        <Facts placement="page" aria-label="Credential model">
          <MetadataListItem label="Signs in with">OAuth 2.0 bearer token file on the server</MetadataListItem>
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
        scopes cannot be checked from the key string. OAuth bearer tokens expire (24 hours for authorization-code
        tokens; 30 days for client_credentials app tokens), so rotate the server token file externally. Approvals are
        verified from workflow state transitions into configured approved states by an actor other than the issue
        creator; private teams must be granted to the token&apos;s user or OAuth app, and Enterprise Audit Logs are not
        read.
      </Text>
    </Region>
  );
}
