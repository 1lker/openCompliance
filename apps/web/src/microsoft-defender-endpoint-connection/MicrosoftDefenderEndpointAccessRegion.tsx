import { connectorCount } from "../connectors/connectorText";
import { useTranslation } from "react-i18next";
import { Code } from "@astryxdesign/core/Code";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import type { ReactNode } from "react";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { useIsNarrow } from "../ui/breakpoints";
import { Identifier } from "../ui/Identifier";
import { Facts, Region, Rows, TightStack } from "../ui/layout";
import { LifecycleText } from "../ui/status/LifecycleText";
import { CREDENTIAL_LABELS } from "./defenderMeta";
import type {
  MicrosoftDefenderEndpointCredentialSource,
  MicrosoftDefenderEndpointPermission,
} from "./transport";

/**
 * The Microsoft Defender for Endpoint Entra app registration details (drawn once here, never
 * duplicated in page Facts) and the read-only WindowsDefenderATP and Microsoft Graph application
 * permissions used by the connector.
 */
export default function MicrosoftDefenderEndpointAccessRegion({
  permissions,
  description,
  clientId,
  credentialSource,
}: {
  permissions: readonly MicrosoftDefenderEndpointPermission[];
  description: ReactNode;
  clientId?: string | null;
  credentialSource?: MicrosoftDefenderEndpointCredentialSource | null;
}) {
  const { t } = useTranslation("evidence-connectors");
  const narrow = useIsNarrow();
  const hasAppFacts = Boolean(clientId || credentialSource);

  return (
    <Region
      title={t("providers.common.access")}
      meta={t("providers.common.permissions", { count: permissions.length, amount: connectorCount(permissions.length) })}
      description={description}
    >
      {hasAppFacts && (
        <Facts placement="page">
          {clientId && (
            <MetadataListItem label={t("providers.common.application")}>
              <Identifier value={clientId} label={t("providers.common.applicationClientID")} />
            </MetadataListItem>
          )}
          {credentialSource && (
            <MetadataListItem label={t("providers.common.signsInWith")}>{CREDENTIAL_LABELS[credentialSource]}</MetadataListItem>
          )}
        </Facts>
      )}
      {permissions.length > 0 && (
        <Rows aria-label={t("providers.microsoftDefenderEndpoint.microsoftDefenderForEndpointPermissions")}>
          {permissions.map((item) => {
            const status = item.optional
              ? item.granted === null
                ? <LifecycleText kind="connector_scope" state="unchecked" detail={t("providers.microsoftDefenderEndpoint.optional")} />
                : item.granted
                  ? <LifecycleText kind="connector_scope" state="granted" detail={t("providers.microsoftDefenderEndpoint.optional")} />
                  : <Text color="secondary">{t("providers.microsoftDefenderEndpoint.optionalNotGranted")}</Text>
              : (
                <LifecycleText
                  kind="connector_scope"
                  state={item.granted === null ? "unchecked" : item.granted ? "granted" : "missing"}
                />
              );
            return (
              <ListItem
                key={item.permission}
                label={<Code size="inherit"><BreakAtSeparators value={item.permission} /></Code>}
                description={(
                  <TightStack>
                    <Text color="secondary">
                      <BreakAtSeparators value={item.purpose} />
                    </Text>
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
