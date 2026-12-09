import { Collapsible } from "@astryxdesign/core/Collapsible";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { Text } from "@astryxdesign/core/Text";
import { useCallback } from "react";
import type { WorkspaceAccess } from "../api";
import { ScopePageActions, personInSentence } from "../program-scope/ScopeRecords";
import { useScopeRecords } from "../program-scope/useScopeRecords";
import { workspaceHref } from "../routes/paths";
import { DateText } from "../ui/DateText";
import { ContentStack, DividerRows, InlineFacts, Region, TightStack } from "../ui/layout";
import PolicyRevisionView from "./PolicyRevisionView";
import PolicyStatus from "./PolicyStatus";
import { listPolicyRevisions } from "./transport";

export default function PolicyHistory({
  access,
  policyId,
  onOpenAcknowledgements,
  onOpenTimeline,
  onAccessError,
}: {
  access: WorkspaceAccess;
  policyId: string;
  onOpenAcknowledgements?: () => void;
  onOpenTimeline?: () => void;
  onAccessError: (failure: unknown) => void;
}) {
  const read = useCallback(
    (before: string | null, signal: AbortSignal) => listPolicyRevisions(access, policyId, before, signal),
    [access, policyId],
  );
  const records = useScopeRecords(read, onAccessError);
  const cursor = records.page?.nextBefore ?? null;

  return (
    <Region title="Revision history" headingId="policy-history-heading">
      {records.page?.items.length ? (
        <DividerRows aria-label="Policy revisions">
          {records.page.items.map((revision) => (
            <Collapsible
              key={revision.id}
              defaultIsOpen={false}
              trigger={
                <TightStack as="span">
                  <InlineFacts
                    tone="body"
                    items={[
                      <Text key="rev" as="span" weight="semibold" hasTabularNumbers>
                        Revision {revision.revision}
                      </Text>,
                      <PolicyStatus key="status" state={revision.state} />,
                    ]}
                  />
                  <Text as="span" type="supporting" color="secondary" hasTabularNumbers>
                    Drafted by <bdi>{personInSentence(revision.createdBy ?? revision.createdByMemberId)}</bdi> ·{" "}
                    <DateText value={revision.createdAt} withTime />
                  </Text>
                </TightStack>
              }
            >
              <ContentStack as="section" aria-label={`Policy revision ${revision.revision}`}>
                <PolicyRevisionView
                  revision={revision}
                  headingLevel={3}
                  headingText={revision.title}
                  showStatus={false}
                  showDraftLine={false}
                />
                {revision.publication && (
                  <InlineFacts
                    tone="body"
                    items={[
                      <Link
                        key="acks"
                        href={workspaceHref("policies", { policy: policyId, tab: "acknowledgements" })}
                        hasUnderline
                        onClick={(event) => {
                          if (!onOpenAcknowledgements) return;
                          if (event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
                          event.preventDefault();
                          onOpenAcknowledgements();
                        }}
                      >
                        View acknowledgements
                      </Link>,
                      <Link
                        key="timeline"
                        href={workspaceHref("policies", { policy: policyId, tab: "timeline" })}
                        hasUnderline
                        onClick={(event) => {
                          if (!onOpenTimeline) return;
                          if (event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
                          event.preventDefault();
                          onOpenTimeline();
                        }}
                      >
                        View timeline &amp; point-in-time roster
                      </Link>,
                    ]}
                  />
                )}
              </ContentStack>
            </Collapsible>
          ))}
        </DividerRows>
      ) : (
        records.page && (
          <EmptyState
            title="No saved revisions"
            headingLevel={3}
            isCompact
            description="Revisions appear here once this policy has been saved."
          />
        )
      )}
      <ScopePageActions
        label="policy revisions"
        status={records.status}
        hasOlder={cursor !== null}
        load={() => void records.load(cursor)}
      />
    </Region>
  );
}
