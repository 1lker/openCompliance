import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { useIsNarrow } from "../ui/breakpoints";
import { ContentStack, Facts, MachineText, Region, Rows, SettingCode, TightStack } from "../ui/layout";
import { LifecycleText } from "../ui/status/LifecycleText";
import type { BamboohrCredentialSource, BamboohrScope } from "./transport";

function credentialSourceLabel(source: BamboohrCredentialSource | null): string {
  if (source === "api_key") return "API key file on the server";
  if (source === "access_token") return "OAuth access token file on the server";
  return "API key or OAuth access token file on the server";
}

/**
 * The BambooHR scopes, credential modes, read-only user caveat, plan floor note,
 * and single-active-HR-source guidance. Rendered in both not-configured and configured states.
 */
export default function BambooHRAccessRegion({
  scopes,
  configured,
  subdomain,
  credentialSource,
}: {
  scopes: readonly BamboohrScope[];
  configured: boolean;
  subdomain: string | null;
  credentialSource: BamboohrCredentialSource | null;
}) {
  const narrow = useIsNarrow();

  return (
    <Region
      title="Access"
      meta={scopes.length === 1 ? "1 scope" : `${scopes.length} scopes`}
      description="The BambooHR scopes documented for this connector, showing what is required today versus optional for future checks."
    >
      {configured && (
        <Facts placement="page" aria-label="Credential model">
          <MetadataListItem label="Signs in with">{credentialSourceLabel(credentialSource)}</MetadataListItem>
          <MetadataListItem label="Company host">
            <BreakAtSeparators value={subdomain ? `${subdomain}.bamboohr.com` : "Not available"} />
          </MetadataListItem>
        </Facts>
      )}
      {scopes.length > 0 && (
        <Rows aria-label="BambooHR scopes">
          {scopes.map((item) => {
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
      )}
      <ContentStack>
        <Text color="secondary">
          Configure strictly one server credential file — either an API key (<SettingCode value="OPEN_COMPLIANCE_BAMBOOHR_API_KEY_FILE" />) or an OAuth 2.0 Bearer access token (<SettingCode value="OPEN_COMPLIANCE_BAMBOOHR_ACCESS_TOKEN_FILE" />). No credential is entered or stored in Open Compliance.
        </Text>
        <Text color="secondary">
          Read-only verification caveat: BambooHR&apos;s API documentation still lists the plain employee scope on write endpoints (Update Employee), and an API key inherits its BambooHR user&apos;s access level. Create a dedicated BambooHR user with a custom View-only access level (no Edit permissions on any employee fields) and verify that writes are refused before production use.
        </Text>
        <Text color="secondary">
          BambooHR offers Core, Pro, and Elite plans (BambooHR does not publish a minimum plan for Open API access). Connect one active HR source per workspace at a time — disconnect any unused HR connector on Connectors so downstream offboarding checks use only the active people roster.
        </Text>
      </ContentStack>
    </Region>
  );
}
