import { PermissionLabel } from "../ui/layout/ConnectorHelp";
import { connectorCount } from "../connectors/connectorText";
import { useTranslation } from "react-i18next";
import { Code } from "@astryxdesign/core/Code";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { useIsNarrow } from "../ui/breakpoints";
import { Identifier } from "../ui/Identifier";
import { Facts, Region, Rows, TightStack } from "../ui/layout";
import { LifecycleText } from "../ui/status/LifecycleText";
import { CREDENTIAL_LABELS } from "./intuneMeta";
import type { IntuneCredentialSource, IntunePermissionStatus } from "./transport";

/**
 * The Microsoft Intune app registration details (drawn once here, never duplicated in page Facts)
 * and the Microsoft Graph application permissions required by the connector.
 */
export default function IntuneAccessRegion({ permissions, description, clientId, credentialSource }: {
  permissions: readonly IntunePermissionStatus[];
  description?: string;
  clientId?: string | null;
  credentialSource?: IntuneCredentialSource | null;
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
        <Rows aria-label={t("providers.intune.microsoftIntunePermissions")}>
          {permissions.map((item) => {
            const status = (
              <LifecycleText
                kind="connector_scope"
                state={item.granted === null ? "unchecked" : item.granted ? "granted" : "missing"}
              />
            );
            return (
              <ListItem
                key={item.permission}
                label={<PermissionLabel name={item.permission} purpose={item.unlocks}><Code size="inherit"><BreakAtSeparators value={item.permission} /></Code></PermissionLabel>}
                description={(
                  <TightStack>
                    <Text type="supporting" color="secondary">{item.licence}</Text>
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
