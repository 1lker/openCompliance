import { Collapsible } from "@astryxdesign/core/Collapsible";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { HStack } from "@astryxdesign/core/HStack";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback } from "react";
import type { WorkspaceAccess } from "../api";
import PolicyAcknowledgements from "../policy-acknowledgements/PolicyAcknowledgements";
import { ScopePageActions, personInSentence } from "../program-scope/ScopeRecords";
import { useScopeRecords } from "../program-scope/useScopeRecords";
import { DateText } from "../ui/DateText";
import { Panel } from "../ui/Panel";
import { Region } from "../ui/Region";
import PolicyRevisionView from "./PolicyRevisionView";
import PolicyStatus from "./PolicyStatus";
import { listPolicyRevisions } from "./transport";

export default function PolicyHistory({ access, policyId, latestPublishedRevision, onAccessError }: {
  access: WorkspaceAccess;
  policyId: string;
  latestPublishedRevision?: number;
  onAccessError: (failure: unknown) => void;
}) {
  const read = useCallback((before: string | null, signal: AbortSignal) =>
    listPolicyRevisions(access, policyId, before, signal), [access, policyId]);
  const records = useScopeRecords(read, onAccessError);
  const cursor = records.page?.nextBefore ?? null;

  return (
    <Region title="Revision history" headingId="policy-history-heading">
      {records.page?.items.length ? (
        <Panel as="ul" layout="rows" aria-label="Policy revisions">
          {records.page.items.map((revision) => (
            <li key={revision.id}>
              <Collapsible
                defaultIsOpen={false}
                trigger={(
                  <VStack as="span" gap={1} hAlign="start">
                    <HStack as="span" gap={2} wrap="wrap" vAlign="center">
                      <Text as="span" weight="semibold" hasTabularNumbers>Revision {revision.revision}</Text>
                      <PolicyStatus state={revision.state} />
                    </HStack>
                    <Text as="span" type="supporting" color="secondary" hasTabularNumbers>
                      Drafted by <bdi>{personInSentence(revision.createdBy ?? revision.createdByMemberId)}</bdi> · <DateText value={revision.createdAt} withTime />
                    </Text>
                  </VStack>
                )}
              >
                <VStack as="section" aria-label={`Policy revision ${revision.revision}`} gap={3}>
                  <PolicyRevisionView revision={revision} headingLevel={3} headingText={revision.title} showStatus={false} showDraftLine={false} />
                  {revision.publication && revision.revision !== latestPublishedRevision && (
                    <PolicyAcknowledgements key={revision.revision} access={access} revision={revision} onScopeError={onAccessError} />
                  )}
                </VStack>
              </Collapsible>
            </li>
          ))}
        </Panel>
      ) : records.page && (
        <EmptyState title="No saved revisions" headingLevel={3} isCompact
          description="Revisions appear here once this policy has been saved." />
      )}
      <ScopePageActions label="policy revisions" status={records.status} hasOlder={cursor !== null}
        load={() => void records.load(cursor)} />
    </Region>
  );
}
