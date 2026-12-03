import { HStack } from "@astryxdesign/core/HStack";
import { Icon } from "@astryxdesign/core/Icon";
import { Text } from "@astryxdesign/core/Text";

/** Marks manual evidence that records a reference and hash but holds no stored file. */
export function ReferenceOnly() {
  return (
    <HStack gap={1} vAlign="center" wrap="nowrap">
      <Icon icon="externalLink" size="sm" color="secondary" />
      <Text type="supporting" color="secondary">Reference only, no stored file</Text>
    </HStack>
  );
}
