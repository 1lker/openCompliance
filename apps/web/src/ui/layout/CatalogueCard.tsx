import { Card } from "@astryxdesign/core/Card";
import { HStack } from "@astryxdesign/core/HStack";
import { StackItem } from "@astryxdesign/core/Stack";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import type { ReactNode } from "react";

export type CatalogueCardProps = {
  /** The item's mark: a `Mark` for a connector or a framework, in the same slot and size on every card. */
  mark: ReactNode;
  /** The item's name, one line. */
  name: string;
  /** The name as a link that opens the item's preview, in place of the plain name. */
  nameLink?: ReactNode;
  /** One line that says what the item does. It wraps to two lines at most. */
  description: ReactNode;
  /** One short muted fact, such as `93 requirements` or `Identity`. */
  meta?: ReactNode;
  /** The one action: a secondary `Button` (`Connect`, `Activate`), or the item's state when there is nothing to do. */
  action?: ReactNode;
};

/**
 * One item of a catalogue to add from (Frameworks, Add connector), laid out like a plugin in claude.ai's directory.
 * It goes inside `TileGrid`; `Tile` stays for count tiles (DESIGN.md 4.1).
 *
 * Anatomy, top to bottom: the mark and, beside it, the name over the muted meta fact, with the action at the end of
 * that row; then the description. Nothing else goes in a card: no second action, no badge beside the name, no link
 * inside the description. The card is not itself a link; its action is the one thing to press. Cards in one grid
 * share their height.
 */
export function CatalogueCard({ mark, name, nameLink, description, meta, action }: CatalogueCardProps) {
  return (
    <Card padding={4} height="100%">
      <VStack gap={3}>
        <HStack gap={3} vAlign="center">
          <StackItem size="static">{mark}</StackItem>
          <StackItem size="fill">
            <VStack gap={0}>
              <Text weight="medium" maxLines={1}>{nameLink ?? name}</Text>
              {meta !== undefined && meta !== null && meta !== false && (
                <Text type="supporting" color="secondary" maxLines={1}>{meta}</Text>
              )}
            </VStack>
          </StackItem>
          {action && <StackItem size="static">{action}</StackItem>}
        </HStack>
        <Text color="secondary" maxLines={2}>{description}</Text>
      </VStack>
    </Card>
  );
}
