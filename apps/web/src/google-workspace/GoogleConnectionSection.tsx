import { Code } from "@astryxdesign/core/Code";
import { HStack } from "@astryxdesign/core/HStack";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { ConnectionFacts } from "../connectors/ConnectionFacts";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { DateText } from "../ui/DateText";
import { Panel } from "../ui/Panel";
import { Person } from "../ui/Person";
import { Region } from "../ui/Region";
import { LifecycleText } from "../ui/status/LifecycleText";
import { GOOGLE_SCOPE_NAMES } from "./transport";
import type { GoogleWorkspaceStatus } from "./types";

/** The scope URL, wrapping between its parts. */
function ScopeUrl({ scope }: { scope: string }) {
  return (
    <Code size="inherit" className="oc-break-at-separators">
      <BreakAtSeparators value={scope} />
    </Code>
  );
}

/** Stored consent and the read-only scopes Google Workspace uses (DESIGN.md pattern 18 Access section). */
export default function GoogleConnectionSection({ status }: { status: GoogleWorkspaceStatus }) {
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
      <VStack gap={3}>
        <Panel>
          <ConnectionFacts>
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
          </ConnectionFacts>
        </Panel>
        {scopes.length > 0 && (
          <Panel as="ul" layout="rows" aria-label="Google Workspace permissions">
            {scopes.map((scope) => {
              const state = !grant
                ? "unchecked"
                : missingSet.has(scope)
                  ? "missing"
                  : grantedSet.has(scope)
                    ? "granted"
                    : "missing";
              return (
                <li key={scope}>
                  <HStack gap={3} justify="between" vAlign="center" wrap="wrap">
                    <VStack gap={1}>
                      <Text>{GOOGLE_SCOPE_NAMES[scope] ?? "Read-only access"}</Text>
                      <Text type="supporting" color="secondary"><ScopeUrl scope={scope} /></Text>
                    </VStack>
                    <LifecycleText kind="connector_scope" state={state} />
                  </HStack>
                </li>
              );
            })}
          </Panel>
        )}
      </VStack>
    </Region>
  );
}
