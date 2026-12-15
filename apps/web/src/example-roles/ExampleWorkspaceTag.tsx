import { Icon } from "@astryxdesign/core/Icon";
import { Text } from "@astryxdesign/core/Text";
import { InlineRow } from "../ui/layout";

/** Marks the synthetic example workspace as plain text with an icon, never as a status. */
export default function ExampleWorkspaceTag() {
  return (
    <InlineRow>
      <Icon icon="info" size="sm" />
      <Text type="supporting">Example workspace</Text>
    </InlineRow>
  );
}
