import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import type { ReactNode } from "react";

export type ItemLinesProps = {
  /** Primary line of the entry: plain strings render as semibold body Text; pass a Link or heading node directly. */
  lead?: ReactNode;
  /** Single supporting metadata line (timestamps, counts, people, states). */
  supporting?: ReactNode;
  /** Body text or secondary detail under the supporting line. */
  body?: ReactNode;
  /** Additional lines inside the same item, bound at `gap={1}`. */
  children?: ReactNode;
};

/**
 * One entry's three layers (LAYOUT-SPEC §1 and §3, DESIGN-GATE check 5):
 * tight `VStack gap={1}` binding lead, supporting metadata line, and body ([spacing] Rhythm, [T:work-item-detail:741]).
 */
export function ItemLines({ lead, supporting, body, children }: ItemLinesProps) {
  return (
    <VStack gap={1}>
      {lead !== undefined && lead !== null && lead !== false && (
        typeof lead === "string" || typeof lead === "number"
          ? <Text weight="semibold">{lead}</Text>
          : lead
      )}
      {supporting !== undefined && supporting !== null && supporting !== false && (
        typeof supporting === "string" || typeof supporting === "number"
          ? <Text type="supporting" color="secondary">{supporting}</Text>
          : supporting
      )}
      {body !== undefined && body !== null && body !== false && (
        typeof body === "string" || typeof body === "number"
          ? <Text>{body}</Text>
          : body
      )}
      {children}
    </VStack>
  );
}
