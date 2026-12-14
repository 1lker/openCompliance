import { Button } from "@astryxdesign/core/Button";
import { HStack } from "@astryxdesign/core/HStack";
import { Icon } from "@astryxdesign/core/Icon";
import { Link } from "@astryxdesign/core/Link";
import { Popover } from "@astryxdesign/core/Popover";
import { SegmentedControl, SegmentedControlItem } from "@astryxdesign/core/SegmentedControl";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { Text } from "@astryxdesign/core/Text";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { VStack } from "@astryxdesign/core/VStack";
import { useState, type ReactNode } from "react";
import { useIsNarrow } from "../breakpoints";
import "./notification-center.css";

/** One entry of the in-app inbox: what happened, one line on why it matters, when, and where to act on it. */
export type InboxItem = {
  id: string;
  title: string;
  /** One supporting line: the kind of record and what is asked. */
  line: ReactNode;
  /** When, as short supporting text (`10 days late`, `Today`, `Since 1 Dec 2026`). */
  time: ReactNode;
  href: string;
  /** The link's words: what the reader does there (`Open corrective action`). */
  actionLabel: string;
  isUnread: boolean;
};

type InboxFilter = "all" | "unread";

function countText(unread: number): string {
  return unread === 0 ? "All read" : `${unread} new`;
}

function InboxRow({ item, onMarkRead }: { item: InboxItem; onMarkRead: (id: string) => void }) {
  return (
    <li className="oc-inbox-row" data-unread={item.isUnread ? "true" : undefined}>
      <span className="oc-inbox-dot" aria-hidden="true" />
      <VStack gap={0.5} className="oc-inbox-body">
        <HStack gap={2} vAlign="start" justify="between">
          <Text weight={item.isUnread ? "semibold" : undefined} className="oc-inbox-title">
            {item.isUnread && <VisuallyHidden>Unread: </VisuallyHidden>}
            {item.title}
          </Text>
          <Text type="supporting" color="secondary" className="oc-inbox-time">{item.time}</Text>
        </HStack>
        <Text type="supporting" color="secondary">{item.line}</Text>
        <HStack gap={2} vAlign="center" justify="between">
          <Link href={item.href} onClick={() => onMarkRead(item.id)}>{item.actionLabel}</Link>
          {item.isUnread && (
            <Button
              label={`Mark ${item.title} as read`}
              variant="ghost"
              size="sm"
              isIconOnly
              icon={<Icon icon="check" size="sm" />}
              tooltip="Mark as read"
              onClick={() => onMarkRead(item.id)}
            />
          )}
        </HStack>
      </VStack>
    </li>
  );
}

/**
 * The in-app inbox (preview): a bell with the unread count that opens a list of what changed for the reader, each with
 * its one action, read and unread marks, and `Mark all as read`. It lives in the rail's heading row (beside Search and
 * Collapse), under Expand on the collapsed rail and in the top bar below 1024 px, so the rail gains no item and no height.
 */
export function NotificationCenter({
  items,
  isLoading = false,
  onMarkRead,
  onMarkAllRead,
  viewAllHref,
  viewAllLabel = "View all in My work",
  placement = "below",
}: {
  items: readonly InboxItem[];
  isLoading?: boolean;
  onMarkRead: (id: string) => void;
  onMarkAllRead: () => void;
  viewAllHref: string;
  viewAllLabel?: string;
  placement?: "below" | "end";
}) {
  const [isOpen, setOpen] = useState(false);
  const [filter, setFilter] = useState<InboxFilter>("all");
  const isNarrow = useIsNarrow();
  const unread = items.filter((item) => item.isUnread).length;
  const shown = filter === "unread" ? items.filter((item) => item.isUnread) : items;
  const label = unread > 0 ? `Notifications, ${unread} new` : "Notifications";

  const content = (
    <VStack gap={0} className="oc-inbox">
      <HStack gap={2} vAlign="center" justify="between" className="oc-inbox-header">
        <HStack gap={2} vAlign="center">
          <Text as="h2" type="label" weight="medium">Notifications</Text>
          <Text type="supporting" color="secondary">{countText(unread)}</Text>
        </HStack>
        <Button
          label="Mark all as read"
          variant="ghost"
          size="sm"
          isDisabled={unread === 0}
          onClick={onMarkAllRead}
        />
      </HStack>
      <div className="oc-inbox-filter">
        <SegmentedControl label="Show" value={filter} onChange={(value) => setFilter(value as InboxFilter)} size="sm">
          <SegmentedControlItem value="all" label="All" />
          <SegmentedControlItem value="unread" label={unread > 0 ? `Unread (${unread})` : "Unread"} />
        </SegmentedControl>
      </div>
      {isLoading ? (
        <VStack gap={3} className="oc-inbox-loading" aria-label="Loading notifications">
          {[0, 1, 2].map((key) => <Skeleton key={key} width="100%" height="var(--spacing-12)" radius={1} />)}
        </VStack>
      ) : shown.length === 0 ? (
        <Text color="secondary" className="oc-inbox-empty">
          {filter === "unread" ? "Nothing new. Everything here has been read." : "Nothing is waiting for you."}
        </Text>
      ) : (
        <ul className="oc-inbox-list" aria-label="Notifications">
          {shown.map((item) => <InboxRow key={item.id} item={item} onMarkRead={onMarkRead} />)}
        </ul>
      )}
      <div className="oc-inbox-footer">
        <Link href={viewAllHref} onClick={() => setOpen(false)}>{viewAllLabel}</Link>
      </div>
    </VStack>
  );

  return (
    <Popover
      isOpen={isOpen}
      onOpenChange={setOpen}
      content={content}
      label="Notifications"
      placement={placement}
      alignment={isNarrow || placement === "end" ? "end" : "start"}
      width={isNarrow ? "calc(100vw - 2 * var(--spacing-3))" : "26rem"}
      padding={0}
      presentation="adaptive"
    >
      <span className="oc-inbox-trigger" data-has-unread={unread > 0 ? "true" : undefined}>
        <Button
          label={label}
          variant="ghost"
          size="sm"
          isIconOnly
          icon={<Icon icon="oc:notifications" size="sm" />}
          tooltip={isOpen ? undefined : "Notifications"}
          className="oc-command-trigger-icon"
        />
        {unread > 0 && (
          <span className="oc-inbox-count" aria-hidden="true">
            <Text type="supporting" weight="semibold" hasTabularNumbers>{unread > 9 ? "9+" : unread}</Text>
          </span>
        )}
      </span>
    </Popover>
  );
}
