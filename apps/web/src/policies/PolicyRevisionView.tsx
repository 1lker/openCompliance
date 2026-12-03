import { Code } from "@astryxdesign/core/Code";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { ScopeRecordTime } from "../program-scope/ScopeRecords";
import { CheckTimestamp } from "../WorkspaceOverview";
import { policyStateLabel, stateOfRevision, type PolicyRevision } from "./transport";

export function PolicyPublication({ revision }: { revision: PolicyRevision }) {
  return revision.publication && (
    <ScopeRecordTime label="Published by" member={revision.publication.publishedByMemberId} timestamp={revision.publication.publishedAt} />
  );
}

export default function PolicyRevisionView({ revision }: { revision: PolicyRevision }) {
  return (
    <VStack gap={3}>
      <VStack gap={1}>
        <Text as="p" weight="semibold" dir="auto">{revision.title}</Text>
        <Text type="supporting">Revision {revision.revision} · {policyStateLabel(stateOfRevision(revision))}</Text>
        <ScopeRecordTime label="Draft recorded by" member={revision.createdByMemberId} timestamp={revision.createdAt} />
        {revision.review && (
          <VStack gap={1}>
            <Text type="supporting">
              Reviewed by <Code>{revision.review.reviewedByMemberId}</Code> on <CheckTimestamp value={revision.review.reviewedAt} />
            </Text>
            <Text as="p" type="supporting" style={{ whiteSpace: "pre-wrap" }}>Review reason · {revision.review.reason}</Text>
          </VStack>
        )}
        <PolicyPublication revision={revision} />
      </VStack>
      <Text as="p" dir="auto" style={{ whiteSpace: "pre-wrap", overflowWrap: "anywhere" }}>{revision.content}</Text>
    </VStack>
  );
}
