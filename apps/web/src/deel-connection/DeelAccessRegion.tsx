import { formatCount } from "../ui/format";
import { Trans, useTranslation } from "react-i18next";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { useIsNarrow } from "../ui/breakpoints";
import { ContentStack, Facts, MachineText, Region, Rows, TightStack } from "../ui/layout";
import { LifecycleText } from "../ui/status/LifecycleText";
import type { DeelScope } from "./transport";

/**
 * The Deel Read-only preset scopes, Organization token setup, Customer Due Diligence (CDD) requirement,
 * privacy toggle guidance, 90-day token expiry, and multi-HR roster composition guidance.
 * Rendered in both not-configured and configured states.
 */
export default function DeelAccessRegion({
  scopes,
  configured,
}: {
  scopes: readonly DeelScope[];
  configured: boolean;
}) {
  const { t: tProvider } = useTranslation("evidence-connectors");
  const narrow = useIsNarrow();

  return (
    <Region
      title={tProvider("providers.common.access")}
      meta={tProvider("providers.common.scopesCount", { count: scopes.length, amount: formatCount(scopes.length) })}
      description={tProvider("providers.deel.theDeelOrganizationAPITokenReadOnlyPreset")}
    >
      {configured && (
        <Facts placement="page" aria-label={tProvider("providers.common.credentialModel")}>
          <MetadataListItem label={tProvider("providers.common.signsInWith")}>{tProvider("providers.deel.organizationAPITokenFileOnTheServer")}</MetadataListItem>
          <MetadataListItem label={tProvider("providers.deel.tokenPreset")}>{tProvider("providers.common.readOnly")}</MetadataListItem>
        </Facts>
      )}
      {scopes.length > 0 && (
        <Rows aria-label={tProvider("providers.deel.deelScopes")}>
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
          {tProvider("providers.deel.createADeelOrganizationTokenWithTheRead")}
        </Text>
        <Text color="secondary">
          <Trans ns="evidence-connectors" i18nKey="providers.deel.dueDiligence" components={{ part0: <MachineText>{tProvider("providers.deel.developerCenter")}</MachineText> }} />
        </Text>
        <Text color="secondary">
          {tProvider("providers.deel.privacyAndExpiryEnableHideCompensationDataWhen")}
        </Text>
      </ContentStack>
    </Region>
  );
}
