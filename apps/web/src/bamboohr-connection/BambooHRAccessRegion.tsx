import { connectorText } from "../connectors/connectorText";
import { formatCount } from "../ui/format";
import { useTranslation } from "react-i18next";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { useIsNarrow } from "../ui/breakpoints";
import { ContentStack, Facts, MachineText, Region, Rows, TightStack } from "../ui/layout";
import { LifecycleText } from "../ui/status/LifecycleText";
import type { BamboohrCredentialSource, BamboohrScope } from "./transport";

function credentialSourceLabel(source: BamboohrCredentialSource | null): string {
  if (source === "api_key") return connectorText("providers.bamboohr.apiKeyFileOnTheServer");
  if (source === "access_token") return connectorText("providers.bamboohr.oauthAccessTokenFileOnTheServer");
  return connectorText("providers.bamboohr.apiKeyOrOAuthAccessTokenFileOn");
}

/**
 * The BambooHR scopes, credential modes, read-only user caveat, plan floor note,
 * and multi-HR roster composition guidance. Rendered in both not-configured and configured states.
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
  const { t: tProvider } = useTranslation("evidence-connectors");
  const narrow = useIsNarrow();

  return (
    <Region
      title={tProvider("providers.common.access")}
      meta={tProvider("providers.common.scopesCount", { count: scopes.length, amount: formatCount(scopes.length) })}
      description={tProvider("providers.bamboohr.theBambooHRScopesDocumentedForThisConnectorShowing")}
    >
      {configured && (
        <Facts placement="page" aria-label={tProvider("providers.common.credentialModel")}>
          <MetadataListItem label={tProvider("providers.common.signsInWith")}>{credentialSourceLabel(credentialSource)}</MetadataListItem>
          <MetadataListItem label={tProvider("providers.bamboohr.companyHost")}>
            <BreakAtSeparators value={subdomain ? `${subdomain}.bamboohr.com` : tProvider("providers.common.notAvailable")} />
          </MetadataListItem>
        </Facts>
      )}
      {scopes.length > 0 && (
        <Rows aria-label={tProvider("providers.bamboohr.bamboohrScopes")}>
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
          {tProvider("providers.bamboohr.theServerAdministratorConfiguresOneCredentialFileOn")}
        </Text>
        <Text color="secondary">
          {tProvider("providers.bamboohr.readOnlyVerificationCaveatBambooHRSAPIDocumentation")}
        </Text>
        <Text color="secondary">
          {tProvider("providers.bamboohr.bamboohrOffersCoreProAndElitePlansBambooHR")}
        </Text>
      </ContentStack>
    </Region>
  );
}
