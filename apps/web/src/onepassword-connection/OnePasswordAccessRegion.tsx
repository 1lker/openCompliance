import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { useIsNarrow } from "../ui/breakpoints";
import { Facts, MachineText, Region, Rows, TightStack } from "../ui/layout";
import { LifecycleText } from "../ui/status/LifecycleText";
import type { OnepasswordScope } from "./transport";

const OFFICIAL_ONEPASSWORD_REGIONS: Readonly<Record<string, string>> = {
  "https://api.1password.com": "1Password.com (US)",
  "https://api.1password.ca": "1Password.ca (CA)",
  "https://api.1password.eu": "1Password.eu (EU)",
  "https://api.ent.1password.com": "ent.1password.com (Enterprise)",
};

export function onePasswordRegionLabel(baseUrl: string | null): string {
  if (!baseUrl) return "Not available";
  return OFFICIAL_ONEPASSWORD_REGIONS[baseUrl] ?? baseUrl.replace(/^https?:\/\//, "");
}

/**
 * The 1Password read-only OAuth scopes, regional endpoints, plan requirement and SCIM caveat.
 * Open Compliance never accepts or stores 1Password credentials in the browser, and never reads
 * or stores vault item contents or secrets.
 */
export default function OnePasswordAccessRegion({ scopes, description, configured }: {
  scopes: readonly OnepasswordScope[];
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
          <MetadataListItem label="Plan required">Business or Enterprise</MetadataListItem>
          <MetadataListItem label="Supported regions">US, CA, EU, Enterprise</MetadataListItem>
        </Facts>
      )}
      {scopes.length > 0 && (
        <Rows aria-label="1Password scopes">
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
      <Text color="secondary">
        Requires a 1Password Business or Enterprise account (not Teams). Accounts using automated account provisioning
        from an identity provider (SCIM) cannot list accounts for this check, so runs record insufficient evidence. No
        vault item contents or secrets are ever read or stored.
      </Text>
    </Region>
  );
}
