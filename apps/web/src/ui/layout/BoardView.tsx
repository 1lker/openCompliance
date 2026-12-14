import { HStack } from "@astryxdesign/core/HStack";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useState, type DragEvent, type ReactNode } from "react";
import "./board.css";

export type BoardColumn<T> = {
  key: string;
  /** The state the column holds, drawn with the status kit (`LifecycleText` and the like). */
  title: ReactNode;
  /** Plain words for the column, for its list label and the drop announcement. */
  label: string;
  items: readonly T[];
  /** One quiet line under the column's heading (`Close after an effectiveness review`). */
  hint?: string;
};

export type BoardCard = {
  /** The record's title as a `Link` to its peek, as a register row's title is. */
  title: ReactNode;
  /** One line of facts (`NC-3 · High severity`). */
  meta?: ReactNode;
  /** The owner and the governing date, at the card's foot. */
  footer?: ReactNode;
  isCurrent?: boolean;
};

/**
 * A register's second view (List | Board): one column per state of a status flow, each with its count, and the
 * register's records as cards in it. Cards are the same facts a register row shows, in two or three lines.
 * PREVIEW (catalog 16): dragging a card to another column only moves it on screen (`onMove` is told, nothing is saved);
 * the built version saves the status change through the record's own transition, and offers the same move from the
 * card's `MoreMenu` for keyboard and touch. From 640 px the columns sit side by side; below it they scroll sideways,
 * one column to a screen, snapping to each.
 */
export function BoardView<T>({
  columns,
  getKey,
  renderCard,
  onMove,
  "aria-label": ariaLabel,
}: {
  columns: readonly BoardColumn<T>[];
  getKey: (item: T) => string;
  renderCard: (item: T) => BoardCard;
  onMove?: (key: string, toColumn: string) => void;
  "aria-label": string;
}) {
  const [dragging, setDragging] = useState<{ key: string; from: string } | null>(null);
  const [over, setOver] = useState<string | null>(null);

  function dropOn(column: string) {
    if (dragging && dragging.from !== column) onMove?.(dragging.key, column);
    setDragging(null);
    setOver(null);
  }

  return (
    <div className="oc-board" role="region" aria-label={ariaLabel}>
      {columns.map((column) => (
        <section
          key={column.key}
          className="oc-board-column"
          aria-label={`${column.label}, ${column.items.length}`}
          data-drop-target={over === column.key && dragging?.from !== column.key ? "true" : undefined}
          onDragOver={(event: DragEvent) => {
            if (!dragging) return;
            event.preventDefault();
            if (over !== column.key) setOver(column.key);
          }}
          onDragLeave={(event: DragEvent) => {
            if (!event.currentTarget.contains(event.relatedTarget as Node | null)) setOver(null);
          }}
          onDrop={(event: DragEvent) => {
            event.preventDefault();
            dropOn(column.key);
          }}
        >
          <VStack gap={0.5} className="oc-board-column-head">
            <HStack gap={2} vAlign="center" justify="between">
              {column.title}
              <Text type="supporting" color="secondary" hasTabularNumbers>{column.items.length}</Text>
            </HStack>
            {column.hint && <Text type="supporting" color="secondary">{column.hint}</Text>}
          </VStack>
          {column.items.length === 0 ? (
            <div className="oc-board-empty">
              <Text type="supporting" color="secondary">Nothing here</Text>
            </div>
          ) : (
            <ul className="oc-board-cards">
              {column.items.map((item) => {
                const key = getKey(item);
                const card = renderCard(item);
                return (
                  <li
                    key={key}
                    className="oc-board-card"
                    draggable={Boolean(onMove)}
                    aria-current={card.isCurrent ? "true" : undefined}
                    data-dragging={dragging?.key === key ? "true" : undefined}
                    onDragStart={(event: DragEvent) => {
                      event.dataTransfer.effectAllowed = "move";
                      event.dataTransfer.setData("text/plain", key);
                      setDragging({ key, from: column.key });
                    }}
                    onDragEnd={() => {
                      setDragging(null);
                      setOver(null);
                    }}
                  >
                    <VStack gap={1}>
                      <Text weight="medium" className="oc-board-card-title">{card.title}</Text>
                      {card.meta && <Text type="supporting" color="secondary">{card.meta}</Text>}
                      {card.footer && (
                        <HStack gap={2} vAlign="center" justify="between" wrap="wrap" className="oc-board-card-foot">
                          {card.footer}
                        </HStack>
                      )}
                    </VStack>
                  </li>
                );
              })}
            </ul>
          )}
        </section>
      ))}
    </div>
  );
}
