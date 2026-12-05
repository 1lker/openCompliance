import { Code } from "@astryxdesign/core/Code";
import { HStack } from "@astryxdesign/core/HStack";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { Panel } from "../ui/Panel";
import { Region } from "../ui/Region";
import { CoverageText } from "../ui/status/CoverageText";
import type { NotObservedRead } from "./notObserved";
import type { EntraPermission } from "./transport";

function NotObservedState({ state }: { state: NotObservedRead["state"] }) {
  return state === "refused"
    ? <CoverageText coverage="not_collected" detail="Microsoft refused the read: the permission or the licence is missing" />
    : <CoverageText coverage="partly_collected" detail="Microsoft Graph did not answer in full" />;
}

/**
 * Every application permission the test reads with, the fact it unlocks and the licence that fact needs.
 * A read the latest run did not observe is marked on its own row.
 */
export default function EntraPermissions({ permissions, description, notObserved = [] }: {
  permissions: EntraPermission[];
  description: string;
  notObserved?: NotObservedRead[];
}) {
  return (
    <Region
      title="Permissions"
      meta={permissions.length === 1 ? "1 permission" : `${permissions.length} permissions`}
      description={description}
    >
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
    </Region>
  );
}
