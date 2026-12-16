import { connectorText } from "../connectors/connectorText";
import { formatCount } from "../ui/format";
import { useTranslation } from "react-i18next";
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
  if (!baseUrl) return connectorText("providers.common.notAvailable");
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
  const { t: tProvider } = useTranslation("evidence-connectors");
  const narrow = useIsNarrow();

  return (
    <Region
      title={tProvider("providers.common.access")}
      meta={tProvider("providers.common.scopesCount", { count: scopes.length, amount: formatCount(scopes.length) })}
      description={description}
    >
      {configured && (
        <Facts placement="page" aria-label={tProvider("providers.common.credentialModel")}>
          <MetadataListItem label={tProvider("providers.common.signsInWith")}>{tProvider("providers.crowdstrikeFalcon.clientSecretFileOnTheServer")}</MetadataListItem>
          <MetadataListItem label={tProvider("providers.crowdstrikeFalcon.supportedClouds")}>{tProvider("providers.crowdstrikeFalcon.usClouds")}</MetadataListItem>
        </Facts>
      )}
      {scopes.length > 0 && (
        <Rows aria-label={tProvider("providers.crowdstrikeFalcon.crowdstrikeFalconScopes")}>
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
    </Region>
  );
}
