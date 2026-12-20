import { Card } from "@astryxdesign/core/Card";
import { HStack } from "@astryxdesign/core/HStack";
import { StackItem } from "@astryxdesign/core/Stack";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import type { ReactNode } from "react";
import "./page.css";

export type CatalogueCardProps = {
  /** The item's mark: a `Mark` for a connector or a framework, in the same slot and size on every card. */
  mark: ReactNode;
  /** Preserve complete names, metadata and descriptions when they carry scope or counts. */
  wrapText?: boolean;
  /** The item's name. */
  name: string;
  /**
   * Opens the item's preview. The whole card is then the target: pressing anywhere on it opens the preview, the card
   * shows the hover fill, and its name is the button a keyboard or a screen reader reaches.
   */
  onOpen?: () => void;
  /** What the item does. Two lines by default. */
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
 * inside the description. With `onOpen` the whole card opens the preview (the name is a button whose hit area covers
 * the card, the action stays above it); the name is never underlined, at rest or on hover. Cards in one grid share
 * their height.
 */
export function CatalogueCard({ mark, name, onOpen, description, meta, action, wrapText }: CatalogueCardProps) {
  return (
    <Card padding={4} height="100%" className={onOpen ? "oc-catalogue-card oc-catalogue-card-opens" : "oc-catalogue-card"}>
      <VStack gap={3} data-oc-wrap-text={wrapText || undefined}>
        <HStack gap={3} vAlign="center">
          <StackItem size="static">{mark}</StackItem>
          <StackItem size="fill">
            <VStack gap={0}>
              {onOpen
                ? <Text as="div" weight="medium"><button type="button" className="oc-catalogue-card-open" onClick={onOpen}>{name}</button></Text>
                : <Text weight="medium" maxLines={wrapText ? undefined : 1}>{name}</Text>}
              {meta !== undefined && meta !== null && meta !== false && (
                <Text type="supporting" color="secondary" maxLines={wrapText ? undefined : 1}>{meta}</Text>
              )}
            </VStack>
          </StackItem>
          {action && <StackItem size="static"><div className="oc-catalogue-card-action">{action}</div></StackItem>}
        </HStack>
        <Text color="secondary" maxLines={wrapText ? undefined : 2}>{description}</Text>
      </VStack>
    </Card>
  );
}
