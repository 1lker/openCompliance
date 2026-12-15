import { Code } from "@astryxdesign/core/Code";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import type { WorkspaceAccess } from "../api";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { DateText } from "../ui/DateText";
import { Facts, Region, Rows } from "../ui/layout";
import { NotSetUp } from "../ui/NotSetUp";
import { Person } from "../ui/Person";
import { LifecycleText } from "../ui/status/LifecycleText";
import { GOOGLE_SCOPE_NAMES } from "./transport";
import type { GoogleWorkspaceStatus } from "./types";

/** The scope URL, wrapping between its parts. */
function ScopeUrl({ scope }: { scope: string }) {
  return (
    <Code size="inherit">
      <BreakAtSeparators value={scope} />
    </Code>
  );
}

/** Stored consent and the read-only scopes Google Workspace uses (DESIGN.md pattern 18 Access section). */
export default function GoogleConnectionSection({
  status,
  access,
  showScheduledNotSetUp = false,
}: {
  status: GoogleWorkspaceStatus;
  access: WorkspaceAccess;
  showScheduledNotSetUp?: boolean;
}) {
  const { grant } = status;
  const unattended = status.unattended === "available";
  const grantedSet = new Set(grant?.grantedScopes ?? []);
  const missingSet = new Set(status.missingScopes);
  const scopes = [...new Set([...status.requestedScopes, ...(grant?.grantedScopes ?? []), ...status.missingScopes])];

  return (
    <Region
      title="Access"
      description={unattended
        ? "Open Compliance keeps an encrypted refresh token from an operator's consent so scheduled collections run without a browser. The token is never shown, logged or exported."
        : "Each collection needs an operator to approve read-only access in Google. Open Compliance keeps no Google token."}
    >
      <Facts placement="page">
        <MetadataListItem label="Stored access">
          {grant ? (
            <Person
              person={grant.consentedBy}
              secondary={<>Consented <DateText value={grant.consentedAt} withTime /></>}
            />
          ) : (
            <Text as="span">No token stored</Text>
          )}
        </MetadataListItem>
      </Facts>
      {showScheduledNotSetUp && (
        <NotSetUp
          capability="Scheduled collection"
          consequence="Scheduled collections without a browser cannot run yet."
          access={access}
          inSetupCheck={false}
        />
      )}
      {scopes.length > 0 && (
        <Rows aria-label="Google Workspace permissions">
          {scopes.map((scope) => {
            const state = !grant
              ? "unchecked"
              : missingSet.has(scope)
                ? "missing"
                : grantedSet.has(scope)
                  ? "granted"
                  : "missing";
            return (
              <ListItem
                key={scope}
                label={GOOGLE_SCOPE_NAMES[scope] ?? "Read-only access"}
                description={<ScopeUrl scope={scope} />}
                endContent={<LifecycleText kind="connector_scope" state={state} />}
              />
            );
          })}
        </Rows>
      )}
    </Region>
  );
}
