import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { HStack } from "@astryxdesign/core/HStack";
import { List, ListItem } from "@astryxdesign/core/List";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import type { WorkspaceAccess } from "../api";
import { usePagedRecordsQuery } from "../data/usePagedRecordsQuery";
import { DateText } from "../ui/DateText";
import { InfoDrawer } from "../ui/overlay/InfoDrawer";
import { Person } from "../ui/Person";
import { StatusMark } from "../ui/status/StatusMark";
import { evidenceItemKeys } from "./queryKeys";
import { ITEM_STATUS_LABELS, listEvidenceItemRevisions, type EvidenceItem, type EvidenceItemRevision } from "./transport";

function Revisions({ access, controlId, item, onAccessError }: {
  access: WorkspaceAccess;
  controlId: string;
  item: EvidenceItem;
  onAccessError: (failure: unknown) => boolean;
}) {
  const list = usePagedRecordsQuery<EvidenceItemRevision>(
    evidenceItemKeys.history(access, controlId, item.id),
    (before, signal) => listEvidenceItemRevisions(access, controlId, item.id, before, signal),
    (failure) => { onAccessError(failure); },
  );
  const revisions = [...(list.page?.items ?? [])].sort((left, right) => right.revision - left.revision);
  return (
    <VStack gap={2}>
      {list.status === "loading" && !list.page && (
        <VStack gap={3} aria-busy>
          {[0, 1].map((row) => (
            <VStack key={row} gap={1.5}>
              <Skeleton height={20} width="60%" />
              <Skeleton height={14} width="45%" />
            </VStack>
          ))}
        </VStack>
      )}
      {list.status === "error" && (
        <Banner status="error" role="alert" title="Could not load the history."
          endContent={<Button label="Retry" variant="secondary" onClick={() => list.load()} />} />
      )}
      {revisions.length > 0 && (
        <List hasDividers aria-label={`History of ${item.name}`}>
          {revisions.map((revision) => (
            <ListItem key={revision.id}
              label={(
                <HStack gap={2} wrap="wrap" vAlign="center">
                  <Text as="span" dir="auto">{revision.definition.name}</Text>
                  <StatusMark form={revision.status === "active" ? "on" : "plain"} label={ITEM_STATUS_LABELS[revision.status]} />
                </HStack>
              )}
              description={(
                <VStack gap={1}>
                  <HStack gap={1.5} vAlign="center" wrap="wrap">
                    <HStack gap={1.5} vAlign="center">
                      <Person person={revision.revisedBy} />
                      <Text type="supporting" aria-hidden>·</Text>
                    </HStack>
                    <Text type="supporting">
                      <DateText value={revision.revisedAt} withTime /> · Revision {revision.revision}
                    </Text>
                  </HStack>
                  {revision.notApplicableReason && <Text dir="auto">Reason: {revision.notApplicableReason}</Text>}
                </VStack>
              )} />
          ))}
        </List>
      )}
      {list.page?.nextBefore && (
        <Button label="Load older revisions" variant="secondary"
          onClick={() => list.load(list.page?.nextBefore ?? null)} />
      )}
    </VStack>
  );
}

/** Every revision of one item, newest first: what changed it, who and when. */
export function ItemHistoryDrawer({ access, controlId, item, onClose, onAccessError }: {
  access: WorkspaceAccess;
  controlId: string;
  /** The item whose history is open; absent when closed. */
  item?: EvidenceItem;
  onClose: () => void;
  onAccessError: (failure: unknown) => boolean;
}) {
  return (
    <InfoDrawer title="Item history" subtitle={item?.name} isOpen={item !== undefined} onClose={onClose}>
      {item && <Revisions access={access} controlId={controlId} item={item} onAccessError={onAccessError} />}
    </InfoDrawer>
  );
}
