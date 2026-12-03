import { Button } from "@astryxdesign/core/Button";
import { Heading } from "@astryxdesign/core/Heading";
import { List, ListItem } from "@astryxdesign/core/List";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useId, useLayoutEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import PolicyAcknowledgements from "../policy-acknowledgements/PolicyAcknowledgements";
import { ScopePageActions } from "../program-scope/ScopeRecords";
import { useScopeRecords } from "../program-scope/useScopeRecords";
import PolicyRevisionView from "./PolicyRevisionView";
import { listPolicyRevisions, policyStateLabel, stateOfRevision } from "./transport";

export default function PolicyHistory({ access, policyId, latestPublishedRevision, onAccessError }: {
  access: WorkspaceAccess;
  policyId: string;
  latestPublishedRevision?: number;
  onAccessError: (failure: unknown) => void;
}) {
  const headingId = useId();
  const heading = useRef<HTMLHeadingElement>(null);
  const selectedHeading = useRef<HTMLHeadingElement>(null);
  const [selectedId, setSelected] = useState<string>();
  const read = useCallback((before: string | null, signal: AbortSignal) =>
    listPolicyRevisions(access, policyId, before, signal), [access, policyId]);
  const records = useScopeRecords(read, onAccessError);
  const selected = records.page?.items.find(({ id }) => id === selectedId);
  const cursor = records.page?.nextBefore ?? null;
  useLayoutEffect(() => { heading.current?.focus(); }, []);
  useLayoutEffect(() => { if (selectedId) selectedHeading.current?.focus(); }, [selectedId]);

  return (
    <VStack as="section" aria-labelledby={headingId} gap={3}>
      <Heading level={3} id={headingId} ref={heading} tabIndex={-1}>Policy revision history</Heading>
      {records.page?.items.length ? (
        <List aria-label="Policy revisions" density="compact" hasDividers>
          {records.page.items.map((revision) => (
            <ListItem key={revision.id} label={revision.title} description={(
              <VStack gap={2} hAlign="start">
                <Text type="supporting">Revision {revision.revision} · {policyStateLabel(stateOfRevision(revision))}</Text>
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
        <VStack as="section" aria-labelledby={`${headingId}-selected`} gap={3}>
          <Heading id={`${headingId}-selected`} ref={selectedHeading} tabIndex={-1} level={4}>Policy revision {selected.revision}</Heading>
          <PolicyRevisionView revision={selected} />
          {selected.publication && selected.revision !== latestPublishedRevision && (
            <PolicyAcknowledgements key={selected.revision} access={access} revision={selected} onScopeError={onAccessError} />
          )}
        </VStack>
      )}
    </VStack>
  );
}
