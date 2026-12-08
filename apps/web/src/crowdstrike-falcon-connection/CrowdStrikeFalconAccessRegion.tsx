import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { useIsNarrow } from "../ui/breakpoints";
import { Facts, MachineText, Region, Rows, TightStack } from "../ui/layout";
import { LifecycleText } from "../ui/status/LifecycleText";
import type { CrowdstrikeFalconScope } from "./transport";

const OFFICIAL_FALCON_CLOUDS: Readonly<Record<string, string>> = {
  "https://api.crowdstrike.com": "US-1 (api.crowdstrike.com)",
  "https://api.us-2.crowdstrike.com": "US-2 (api.us-2.crowdstrike.com)",
  "https://api.eu-1.crowdstrike.com": "EU-1 (api.eu-1.crowdstrike.com)",
  "https://api.laggar.gcw.crowdstrike.com": "US-GOV-1 (api.laggar.gcw.crowdstrike.com)",
};

export function falconCloudLabel(baseUrl: string | null): string {
  if (!baseUrl) return "Not available";
  return OFFICIAL_FALCON_CLOUDS[baseUrl] ?? baseUrl.replace(/^https?:\/\//, "");
}

/**
 * The CrowdStrike Falcon read-only API client scope and credential model.
 * Open Compliance never accepts or stores Falcon client secrets in the browser;
 * each run reads the operator-managed server secret file fresh against the official Falcon cloud.
 */
export default function CrowdStrikeFalconAccessRegion({ scopes, description, configured }: {
  scopes: readonly CrowdstrikeFalconScope[];
  description: string;
  configured: boolean;
}) {
  const narrow = useIsNarrow();

  return (
    <Region
      title="Access"
      meta={scopes.length === 1 ? "1 scope" : `${scopes.length} scopes`}
      description={description}
    >
      {configured && (
        <Facts placement="page" aria-label="Credential model">
          <MetadataListItem label="Signs in with">Client secret file on the server</MetadataListItem>
          <MetadataListItem label="Supported clouds">
            <BreakAtSeparators value="api.crowdstrike.com, api.us-2.crowdstrike.com, api.eu-1.crowdstrike.com, api.laggar.gcw.crowdstrike.com" />
          </MetadataListItem>
        </Facts>
      )}
      {scopes.length > 0 && (
        <Rows aria-label="CrowdStrike Falcon scopes">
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
                    <Text type="supporting" color="secondary">{item.purpose}</Text>
                    {narrow && status}
                  </TightStack>
                )}
                endContent={narrow ? undefined : status}
              />
            );
          })}
        </Rows>
      )}
    </Region>
  );
}
