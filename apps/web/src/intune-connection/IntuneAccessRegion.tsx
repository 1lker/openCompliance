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
  description: string;
  clientId?: string | null;
  credentialSource?: IntuneCredentialSource | null;
}) {
  const narrow = useIsNarrow();
  const hasAppFacts = Boolean(clientId || credentialSource);

  return (
    <Region
      title="Access"
      meta={permissions.length === 1 ? "1 permission" : `${permissions.length} permissions`}
      description={description}
    >
      {hasAppFacts && (
        <Facts placement="page">
          {clientId && (
            <MetadataListItem label="Application">
              <Identifier value={clientId} label="application client ID" />
            </MetadataListItem>
          )}
          {credentialSource && (
            <MetadataListItem label="Signs in with">{CREDENTIAL_LABELS[credentialSource]}</MetadataListItem>
          )}
        </Facts>
      )}
      {permissions.length > 0 && (
        <Rows aria-label="Microsoft Intune permissions">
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
                label={<Code size="inherit"><BreakAtSeparators value={item.permission} /></Code>}
                description={(
                  <TightStack>
                    <Text type="supporting" color="secondary">{item.unlocks}</Text>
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
