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
            <MetadataListItem label="Signs in with">{credentialLabels[credentialSource]}</MetadataListItem>
          )}
        </Facts>
      )}
      <Rows aria-label="Microsoft Entra ID permissions">
        {permissions.map((item) => {
          const missed = notObserved.find((read) => read.permission === item.permission);
          const licence = <Text type="supporting" color="secondary">{item.licence ?? "No licence needed"}</Text>;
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
