import { Icon } from "@astryxdesign/core/Icon";
import { Text } from "@astryxdesign/core/Text";
import { InlineRow } from "../ui/layout";

/** Marks the synthetic example workspace as plain text with an icon, never as a status. */
export default function ExampleWorkspaceTag({ readOnly = false }: { readOnly?: boolean }) {
  return (
    <InlineRow>
      <Icon icon="info" size="sm" />
      <Text type="supporting">{readOnly ? "Example workspace, read-only" : "Example workspace"}</Text>
    </InlineRow>
  );
}
