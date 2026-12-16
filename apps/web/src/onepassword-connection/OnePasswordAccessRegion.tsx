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
import type { OnepasswordScope } from "./transport";

const OFFICIAL_ONEPASSWORD_REGIONS: Readonly<Record<string, string>> = {
  get "https://api.1password.com"() { return connectorText("providers.onepassword.1passwordComUS"); },
  get "https://api.1password.ca"() { return connectorText("providers.onepassword.1passwordCaCA"); },
  get "https://api.1password.eu"() { return connectorText("providers.onepassword.1passwordEuEU"); },
  get "https://api.ent.1password.com"() { return connectorText("providers.onepassword.ent1passwordComEnterprise"); },
};

export function onePasswordRegionLabel(baseUrl: string | null): string {
  if (!baseUrl) return connectorText("providers.common.notAvailable");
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
  const { t } = useTranslation("evidence-connectors");
  const narrow = useIsNarrow();

  return (
    <Region
      title={t("providers.common.access")}
      meta={t("providers.common.scopes", { count: scopes.length, amount: formatCount(scopes.length) })}
      description={description}
    >
      {configured && (
        <Facts placement="page" aria-label={t("providers.common.credentialModel")}>
          <MetadataListItem label={t("providers.common.signsInWith")}>{t("providers.onepassword.clientSecretFileOnTheServer")}</MetadataListItem>
          <MetadataListItem label={t("providers.onepassword.planRequired")}>{t("providers.onepassword.businessOrEnterprise")}</MetadataListItem>
          <MetadataListItem label={t("providers.onepassword.supportedRegions")}>{t("providers.onepassword.usCAEUEnterprise")}</MetadataListItem>
        </Facts>
      )}
      {scopes.length > 0 && (
        <Rows aria-label={t("providers.onepassword.1passwordScopes")}>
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
        {t("providers.onepassword.requiresA1PasswordBusinessOrEnterpriseAccountNot")}
      </Text>
    </Region>
  );
}
