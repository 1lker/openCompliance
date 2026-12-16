import { connectorText } from "../connectors/connectorText";
import { formatCount } from "../ui/format";
import { useTranslation } from "react-i18next";
import { Code } from "@astryxdesign/core/Code";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { useIsNarrow } from "../ui/breakpoints";
import { Identifier } from "../ui/Identifier";
import { Facts, Region, Rows, TightStack } from "../ui/layout";
import { CoverageText } from "../ui/status/CoverageText";
import type { NotObservedRead } from "./notObserved";
import type { EntraCredentialSource, EntraPermission } from "./transport";

const credentialLabels: Record<EntraCredentialSource, string> = {
  get client_secret() { return connectorText("providers.common.clientSecretFile"); },
  get client_certificate() { return connectorText("providers.common.clientCertificateFile"); },
};

function NotObservedState({ state }: { state: NotObservedRead["state"] }) {
  const { t: tProvider } = useTranslation("evidence-connectors");
  return state === "refused"
    ? <CoverageText coverage="not_collected" detail={tProvider("providers.entra.microsoftRefusedTheReadThePermissionOrThe")} />
    : <CoverageText coverage="partly_collected" detail={tProvider("providers.entra.microsoftGraphDidNotAnswerInFull")} />;
}

/**
 * Every application permission the test reads with, the fact it unlocks and the licence that fact needs.
 * A read the latest run did not observe is marked on its own row.
 */
export default function EntraPermissions({ permissions, description, notObserved = [], clientId, credentialSource }: {
  permissions: EntraPermission[];
  description: string;
  notObserved?: NotObservedRead[];
  clientId?: string | null;
  credentialSource?: EntraCredentialSource | null;
}) {
  const { t: tProvider } = useTranslation("evidence-connectors");
  const narrow = useIsNarrow();
  const hasAppFacts = Boolean(clientId || credentialSource);
  return (
    <Region
      title={tProvider("providers.common.access")}
      meta={tProvider("providers.common.permissionsCount", { count: permissions.length, amount: formatCount(permissions.length) })}
      description={description}
    >
      {hasAppFacts && (
        <Facts placement="page">
          {clientId && (
            <MetadataListItem label={tProvider("providers.common.application")}>
              <Identifier value={clientId} label={tProvider("providers.common.applicationClientID")} />
            </MetadataListItem>
          )}
          {credentialSource && (
            <MetadataListItem label={tProvider("providers.common.signsInWith")}>{credentialLabels[credentialSource]}</MetadataListItem>
          )}
        </Facts>
      )}
      <Rows aria-label={tProvider("providers.entra.microsoftEntraIDPermissions")}>
        {permissions.map((item) => {
          const missed = notObserved.find((read) => read.permission === item.permission);
          const licence = <Text type="supporting" color="secondary">{item.licence ?? tProvider("providers.entra.noLicenceNeeded")}</Text>;
          return (
            <ListItem
              key={item.permission}
              label={<Code size="inherit"><BreakAtSeparators value={item.permission} /></Code>}
              description={(
                <TightStack>
                  <Text type="supporting" color="secondary">{item.unlocks}</Text>
                  {missed && <NotObservedState state={missed.state} />}
                  {narrow && licence}
                </TightStack>
              )}
              endContent={narrow ? undefined : licence}
            />
          );
        })}
      </Rows>
    </Region>
  );
}
