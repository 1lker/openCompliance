import { Code } from "@astryxdesign/core/Code";
import { HStack } from "@astryxdesign/core/HStack";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { Identifier } from "../ui/Identifier";
import { ReferenceOnly } from "../evidence-documents/ReferenceOnly";
import { StoredFile } from "../evidence-documents/StoredFile";
import { DateText } from "../ui/DateText";
import { LifecycleText } from "../ui/status/LifecycleText";
import { DispositionText } from "../ui/status/DispositionText";
import type { ManualEvidence, StoredEvidenceFile } from "./manualEvidenceTransport";

/** The day or period the evidence is about, and beside it when the server received it. */
export function EvidenceDates({ evidence }: {
  evidence: Pick<ManualEvidence, "evidenceOn" | "coversFrom" | "coversTo" | "validUntil" | "recordedAt">;
}) {
  const { evidenceOn, coversFrom, coversTo, validUntil, recordedAt } = evidence;
  return (
    <Text type="supporting">
      Evidence date <DateText value={evidenceOn} />
      {coversFrom && coversTo && <> · covers <DateText value={coversFrom} /> – <DateText value={coversTo} /></>}
      {validUntil && <> · valid until <DateText value={validUntil} /></>}
      {" · "}Uploaded <DateText value={recordedAt} withTime />
    </Text>
  );
}

/** Who accepted the record through an evidence request, and whether anyone other than the submitter did. */
export function EvidenceAcceptanceText({ acceptance }: { acceptance: ManualEvidence["acceptance"] | undefined }) {
  if (!acceptance) return null;
  return (
    <HStack gap={2} vAlign="center" wrap="wrap">
      <DispositionText disposition="accepted" reviewer={acceptance.reviewedBy.displayName} />
      <Text type="supporting"><DateText value={acceptance.reviewedAt} withTime /></Text>
      {!acceptance.independent && <LifecycleText kind="evidence_review" state="not_independent" />}
    </HStack>
  );
}

/** The stored file the evidence is, or the mark that it is only a reference to a document kept elsewhere. */
export function EvidenceFile({ file, canDownload }: { file: StoredEvidenceFile | null | undefined; canDownload: boolean }) {
  return file ? <StoredFile file={file} canDownload={canDownload} /> : <ReferenceOnly />;
}

type ShownEvidence = Pick<ManualEvidence, "controlRevision" | "documentReference" | "documentDigest" | "evidenceOn"
  | "coversFrom" | "coversTo" | "validUntil" | "recordedAt">
  & Partial<Pick<ManualEvidence, "submittedByMemberId" | "acceptance">>;

/**
 * Control evidence, or what a submission proposes as evidence. A submission names its submitter and
 * reviewer elsewhere, so only a control evidence record says who recorded and accepted it here.
 */
export default function ManualEvidenceDetails({ evidence, file, canDownload }: {
  evidence: ShownEvidence;
  file: StoredEvidenceFile | null | undefined;
  canDownload: boolean;
}) {
  const { controlRevision, documentReference, documentDigest, submittedByMemberId, acceptance } = evidence;
  return (
    <VStack gap={1}>
      <Text type="supporting">Control revision {controlRevision}</Text>
      <EvidenceFile file={file} canDownload={canDownload} />
      <EvidenceDates evidence={evidence} />
      <Text type="supporting">Document reference <Code style={{ overflowWrap: "anywhere" }}>{documentReference}</Code></Text>
      <HStack gap={2} vAlign="center" wrap="wrap">
        <Text type="supporting">SHA-256</Text>
        <Identifier value={documentDigest} label="SHA-256 hash" />
      </HStack>
      {submittedByMemberId && <Text type="supporting">Recorded by <bdi>{submittedByMemberId}</bdi></Text>}
      <EvidenceAcceptanceText acceptance={acceptance} />
    </VStack>
  );
}
