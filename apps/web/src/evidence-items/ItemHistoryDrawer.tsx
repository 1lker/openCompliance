import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { HStack } from "@astryxdesign/core/HStack";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import type { WorkspaceAccess } from "../api";
import { sessionScopeKey } from "../data/queryClient";
import { usePagedRecordsQuery } from "../data/usePagedRecordsQuery";
import { DateText } from "../ui/DateText";
import { InfoDrawer } from "../ui/overlay/InfoDrawer";
import { Panel } from "../ui/Panel";
import { Person } from "../ui/Person";
import { ITEM_STATUS_LABELS, listEvidenceItemRevisions, type EvidenceItem, type EvidenceItemRevision } from "./transport";

function Revisions({ access, controlId, item, onAccessError }: {
  access: WorkspaceAccess;
  controlId: string;
  item: EvidenceItem;
  onAccessError: (failure: unknown) => boolean;
}) {
  const list = usePagedRecordsQuery<EvidenceItemRevision>(
    ["evidence-items", ...sessionScopeKey(access), "history", controlId, item.id],
    (before, signal) => listEvidenceItemRevisions(access, controlId, item.id, before, signal),
    (failure) => { onAccessError(failure); },
  );
  const revisions = [...(list.page?.items ?? [])].sort((left, right) => right.revision - left.revision);
  return (
    <VStack gap={2}>
      {list.status === "loading" && !list.page && <Skeleton height={96} />}
      {list.status === "error" && (
        <Banner status="error" role="alert" title="Could not load the history."
          endContent={<Button label="Retry" variant="secondary" onClick={() => list.load()} />} />
      )}
      {revisions.length > 0 && (
        <Panel as="ol" layout="rows" aria-label={`History of ${item.name}`}>
          {revisions.map((revision) => (
            <li key={revision.id}>
              <VStack gap={1}>
                <Text as="span" weight="semibold">
                  Revision {revision.revision} · {ITEM_STATUS_LABELS[revision.status]}
                </Text>
                <Text type="supporting" dir="auto">{revision.definition.name}</Text>
                {revision.notApplicableReason && (
                  <Text type="supporting" dir="auto">Reason: {revision.notApplicableReason}</Text>
                )}
                <HStack gap={1.5} vAlign="center" wrap="wrap">
                  <Person person={revision.revisedBy} />
                  <Text type="supporting"><DateText value={revision.revisedAt} withTime /></Text>
                </HStack>
              </VStack>
            </li>
          ))}
        </Panel>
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
