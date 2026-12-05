import { Code } from "@astryxdesign/core/Code";
import { HStack } from "@astryxdesign/core/HStack";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { Panel } from "../ui/Panel";
import { Region } from "../ui/Region";
import type { EntraPermission } from "./transport";

/** Every application permission the test reads with, the fact it unlocks and the licence that fact needs. */
export default function EntraPermissions({ permissions, description }: {
  permissions: EntraPermission[];
  description: string;
}) {
  return (
    <Region
      title="Permissions"
      meta={permissions.length === 1 ? "1 permission" : `${permissions.length} permissions`}
      description={description}
    >
      <Panel as="ul" layout="rows" aria-label="Microsoft Entra ID permissions">
        {permissions.map((item) => (
          <li key={item.permission}>
            <HStack gap={3} justify="between" vAlign="center" wrap="wrap">
              <VStack gap={0.5}>
                <Text><Code size="inherit">{item.permission}</Code></Text>
                <Text type="supporting" color="secondary">{item.unlocks}</Text>
              </VStack>
              <Text type="supporting" color="secondary">{item.licence ?? "No licence needed"}</Text>
            </HStack>
          </li>
        ))}
      </Panel>
    </Region>
  );
}
