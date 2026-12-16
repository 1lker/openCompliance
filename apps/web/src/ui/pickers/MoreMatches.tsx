import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";

/** The line under a server-searched list that says the answer left matches out, and how to reach them. */
export function MoreMatches({ children }: { children: string }) {
  return (
    <VStack paddingInline={3} paddingBlock={2}>
      <Text as="p" type="supporting" color="secondary">{children}</Text>
    </VStack>
  );
}
