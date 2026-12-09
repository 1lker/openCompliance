import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { useIsNarrow } from "../ui/breakpoints";
import { Facts, MachineText, Region, Rows, SettingCode, TightStack } from "../ui/layout";
import { LifecycleText } from "../ui/status/LifecycleText";
import { knowBe4RegionLabel } from "./knowbe4Meta";
import type { Knowbe4Scope } from "./transport";

const SERVER_SETTINGS = [
  {
    name: "OPEN_COMPLIANCE_KNOWBE4_WORKSPACE",
    purpose: "Workspace ID that owns this KnowBe4 connection (never demo).",
  },
  {
    name: "OPEN_COMPLIANCE_KNOWBE4_BASE_URL",
    purpose: "Official HTTPS regional Reporting API origin: https://us.api.knowbe4.com, https://eu.api.knowbe4.com, https://ca.api.knowbe4.com, https://uk.api.knowbe4.com, or https://de.api.knowbe4.com.",
  },
  {
    name: "OPEN_COMPLIANCE_KNOWBE4_API_KEY_FILE",
    purpose: "Path to an operator-managed regular file on the server holding the KnowBe4 Reporting API Bearer token (never the write-capable User Event API key).",
  },
] as const;

/**
 * The KnowBe4 Reporting API read-only authentication model, required subscription plans,
 * official regional origins, and GET-only endpoint scopes.
 */
export default function KnowBe4AccessRegion({
  scopes,
  baseUrl,
  regionLabel,
  configured,
  description,
}: {
  scopes: readonly Knowbe4Scope[];
  baseUrl: string | null;
  regionLabel: string | null;
  configured: boolean;
  description: string;
}) {
  const narrow = useIsNarrow();

  return (
    <Region
      title="Access & permissions"
      meta={scopes.length > 0 ? (scopes.length === 1 ? "1 endpoint" : `${scopes.length} endpoints`) : undefined}
      description={description}
    >
      <Facts placement="page" aria-label="KnowBe4 Reporting API requirements">
        <MetadataListItem label="Token type">
          Reporting API Bearer token (read-only; never User Event API key)
        </MetadataListItem>
        <MetadataListItem label="Required plan">
          Platinum, Diamond, SAT Foundation, or SAT Advanced
        </MetadataListItem>
        <MetadataListItem label={configured ? "Regional base URL" : "Supported regions"}>
          {configured
            ? <BreakAtSeparators value={knowBe4RegionLabel(baseUrl, regionLabel)} />
            : "US, EU, CA, UK, DE (official *.api.knowbe4.com origins)"}
        </MetadataListItem>
        <MetadataListItem label="API access">
          GET-only across all 24 Reporting API endpoints
        </MetadataListItem>
      </Facts>

      {scopes.length > 0 && (
        <Rows aria-label="KnowBe4 Reporting API endpoints">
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

      {!configured && (
        <Region
          level={3}
          title="Server configuration"
          description="Set these three server-side environment variables and keep the Reporting API Bearer token in a server-managed file. Open Compliance never accepts KnowBe4 tokens in the browser."
        >
          <Rows aria-label="KnowBe4 server environment variables">
            {SERVER_SETTINGS.map((setting) => (
              <ListItem
                key={setting.name}
                label={<SettingCode value={setting.name} />}
                description={<Text color="secondary">{setting.purpose}</Text>}
              />
            ))}
          </Rows>
        </Region>
      )}
    </Region>
  );
}
