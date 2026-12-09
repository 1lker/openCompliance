import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { useIsNarrow } from "../ui/breakpoints";
import { ContentStack, Facts, MachineText, Region, Rows, SettingCode, TightStack } from "../ui/layout";
import { LifecycleText } from "../ui/status/LifecycleText";
import type { DeelScope } from "./transport";

/**
 * The Deel Read-only preset scopes, Organization token setup, Customer Due Diligence (CDD) requirement,
 * privacy toggle guidance, 90-day token expiry, and single-active-HR-source guidance.
 * Rendered in both not-configured and configured states.
 */
export default function DeelAccessRegion({
  scopes,
  configured,
}: {
  scopes: readonly DeelScope[];
  configured: boolean;
}) {
  const narrow = useIsNarrow();

  return (
    <Region
      title="Access"
      meta={scopes.length === 1 ? "1 scope" : `${scopes.length} scopes`}
      description="The Deel Organization API token Read-only preset scopes, showing what is required today versus included in the preset for future checks."
    >
      {configured && (
        <Facts placement="page" aria-label="Credential model">
          <MetadataListItem label="Signs in with">Organization API token file on the server</MetadataListItem>
          <MetadataListItem label="Token preset">Read-only</MetadataListItem>
        </Facts>
      )}
      {scopes.length > 0 && (
        <Rows aria-label="Deel scopes">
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
          Create a Deel Organization token with the Read-only preset (survives staff turnover and uses immutable scopes) and store it in the server file named by <SettingCode value="OPEN_COMPLIANCE_DEEL_TOKEN_FILE" />. No token is entered or stored in Open Compliance.
        </Text>
        <Text color="secondary">
          Customer Due Diligence (CDD) requirement: creating Deel API tokens requires a completed Customer Due Diligence (CDD) check for your organization and the <MachineText>developer_center.manage</MachineText> permission. If Deel returns HTTP 403 when creating a token, contact your Deel representative.
        </Text>
        <Text color="secondary">
          Privacy and expiry: enable Hide compensation data when generating the token, and do not enable Hide personally identifiable information (hiding work emails makes the roster incomplete). Organization tokens default to 90-day expiry — rotate the server token file before expiry. Connect one active HR source per workspace at a time — disconnect any unused HR connector on Connectors so downstream offboarding checks use only the active people roster.
        </Text>
      </ContentStack>
    </Region>
  );
}
