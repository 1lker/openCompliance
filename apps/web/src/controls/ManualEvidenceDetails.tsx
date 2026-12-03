import { Code } from "@astryxdesign/core/Code";
import { HStack } from "@astryxdesign/core/HStack";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { DigestValue } from "../evidence-documents/DigestValue";
import { ReferenceOnly } from "../evidence-documents/ReferenceOnly";
import { CalendarDate, CheckTimestamp } from "../WorkspaceOverview";
import type { ManualEvidence } from "./manualEvidenceTransport";

export default function ManualEvidenceDetails({ evidence }: { evidence: ManualEvidence }) {
  const { controlRevision, evidenceOn, documentReference, documentDigest, submittedByMemberId, recordedAt } = evidence;
  return (
    <VStack gap={1}>
      <Text type="supporting">Control revision {controlRevision}</Text>
      <ReferenceOnly />
      <Text type="supporting">Evidence date <CalendarDate value={evidenceOn} /></Text>
      <Text type="supporting">Document reference <Code style={{ overflowWrap: "anywhere" }}>{documentReference}</Code></Text>
      <HStack gap={2} vAlign="center" wrap="wrap">
        <Text type="supporting">SHA-256</Text>
        <DigestValue digest={documentDigest} />
      </HStack>
      <Text type="supporting">Recorded by <bdi>{submittedByMemberId}</bdi> on <CheckTimestamp value={recordedAt} compact /></Text>
    </VStack>
  );
}
