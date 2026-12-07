import { Code } from "@astryxdesign/core/Code";
import { HStack } from "@astryxdesign/core/HStack";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { ConnectionFacts } from "../connectors/ConnectionFacts";
import { Identifier } from "../ui/Identifier";
import { Panel } from "../ui/Panel";
import { Region } from "../ui/Region";
import { CoverageText } from "../ui/status/CoverageText";
import type { NotObservedRead } from "./notObserved";
import type { EntraCredentialSource, EntraPermission } from "./transport";

const credentialLabels: Record<EntraCredentialSource, string> = {
  client_secret: "Client secret file",
  client_certificate: "Client certificate file",
};

function NotObservedState({ state }: { state: NotObservedRead["state"] }) {
  return state === "refused"
    ? <CoverageText coverage="not_collected" detail="Microsoft refused the read: the permission or the licence is missing" />
    : <CoverageText coverage="partly_collected" detail="Microsoft Graph did not answer in full" />;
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
  const hasAppFacts = Boolean(clientId || credentialSource);
  return (
    <Region
      title="Access"
      meta={permissions.length === 1 ? "1 permission" : `${permissions.length} permissions`}
      description={description}
    >
      <VStack gap={3}>
        {hasAppFacts && (
          <Panel>
            <ConnectionFacts>
              {clientId && (
                <MetadataListItem label="Application">
                  <Identifier value={clientId} label="application client ID" />
                </MetadataListItem>
              )}
              {credentialSource && (
                <MetadataListItem label="Signs in with">{credentialLabels[credentialSource]}</MetadataListItem>
              )}
            </ConnectionFacts>
          </Panel>
        )}
        <Panel as="ul" layout="rows" aria-label="Microsoft Entra ID permissions">
          {permissions.map((item) => {
            const missed = notObserved.find((read) => read.permission === item.permission);
            return (
              <li key={item.permission}>
                <HStack gap={3} justify="between" vAlign="center" wrap="wrap">
                  <VStack gap={0.5}>
                    <Text><Code size="inherit">{item.permission}</Code></Text>
                    <Text type="supporting" color="secondary">{item.unlocks}</Text>
                    {missed && <NotObservedState state={missed.state} />}
                  </VStack>
                  <Text type="supporting" color="secondary">{item.licence ?? "No licence needed"}</Text>
                </HStack>
              </li>
            );
          })}
        </Panel>
      </VStack>
    </Region>
  );
}
