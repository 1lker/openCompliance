import { HStack } from "@astryxdesign/core/HStack";
import { Icon } from "@astryxdesign/core/Icon";
import { Text } from "@astryxdesign/core/Text";

/** Marks the synthetic example workspace as plain text with an icon, never as a status. */
export default function ExampleWorkspaceTag() {
  return (
    <HStack as="span" gap={1} vAlign="center">
      <Icon icon="info" size="sm" />
      <Text type="supporting">Example workspace</Text>
    </HStack>
  );
}
