import { Button } from "@astryxdesign/core/Button";
import { List, ListItem } from "@astryxdesign/core/List";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useLayoutEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import PolicyAcknowledgements from "../policy-acknowledgements/PolicyAcknowledgements";
import { ScopePageActions } from "../program-scope/ScopeRecords";
import { personInSentence } from "../program-scope/ScopeRecords";
import { useScopeRecords } from "../program-scope/useScopeRecords";
import { DateText } from "../ui/DateText";
import PolicyRevisionView from "./PolicyRevisionView";
import PolicyStatus from "./PolicyStatus";
import { listPolicyRevisions } from "./transport";

export default function PolicyHistory({ access, policyId, latestPublishedRevision, onAccessError }: {
  access: WorkspaceAccess;
  policyId: string;
  latestPublishedRevision?: number;
  onAccessError: (failure: unknown) => void;
}) {
  const selectedHeading = useRef<HTMLHeadingElement>(null);
  const [selectedId, setSelected] = useState<string>();
  const read = useCallback((before: string | null, signal: AbortSignal) =>
    listPolicyRevisions(access, policyId, before, signal), [access, policyId]);
  const records = useScopeRecords(read, onAccessError);
  const selected = records.page?.items.find(({ id }) => id === selectedId);
  const cursor = records.page?.nextBefore ?? null;
  useLayoutEffect(() => { if (selectedId) selectedHeading.current?.focus(); }, [selectedId]);

  return (
    <VStack gap={3}>
      {records.page?.items.length ? (
        <List aria-label="Policy revisions" density="compact" hasDividers>
          {records.page.items.map((revision) => (
            <ListItem key={revision.id} label={`Revision ${revision.revision}`} description={(
              <VStack gap={2} hAlign="start">
                <PolicyStatus state={revision.state} />
                <Text type="supporting" color="secondary" hasTabularNumbers>
                  Drafted by <bdi>{personInSentence(revision.createdBy ?? revision.createdByMemberId)}</bdi> · <DateText value={revision.createdAt} withTime />
                </Text>
                <Button label={`View revision ${revision.revision}`} variant="secondary"
                  aria-current={selectedId === revision.id ? "true" : undefined} onClick={() => setSelected(revision.id)} />
              </VStack>
            )} />
          ))}
        </List>
      ) : records.page && <Text as="p" color="secondary">No saved revisions in this page.</Text>}
      <ScopePageActions label="policy revisions" status={records.status} hasOlder={cursor !== null}
        load={() => void records.load(cursor)} />
      {selected && (
        <VStack as="section" aria-label={`Policy revision ${selected.revision}`} gap={3}>
          <PolicyRevisionView revision={selected} headingRef={selectedHeading} />
          {selected.publication && selected.revision !== latestPublishedRevision && (
            <PolicyAcknowledgements key={selected.revision} access={access} revision={selected} onScopeError={onAccessError} />
          )}
        </VStack>
      )}
    </VStack>
  );
}
