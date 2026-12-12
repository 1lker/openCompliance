import { Code } from "@astryxdesign/core/Code";
import { Text } from "@astryxdesign/core/Text";
import { ReferenceOnly } from "../evidence-documents/ReferenceOnly";
import { StoredFile } from "../evidence-documents/StoredFile";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { DateText } from "../ui/DateText";
import { Identifier } from "../ui/Identifier";
import { InlineFacts, InlineRow, TightStack } from "../ui/layout";
import { DispositionText } from "../ui/status/DispositionText";
import { LifecycleText } from "../ui/status/LifecycleText";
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
    <InlineRow>
      <DispositionText disposition="accepted" reviewer={acceptance.reviewedBy.displayName} />
      <Text type="supporting"><DateText value={acceptance.reviewedAt} withTime /></Text>
      {!acceptance.independent && <LifecycleText kind="evidence_review" state="not_independent" />}
    </InlineRow>
  );
}

/** The stored file the evidence is, or the mark that it is only a reference to a document kept elsewhere. */
export function EvidenceFile({ file, canDownload }: { file: StoredEvidenceFile | null | undefined; canDownload: boolean }) {
  return file ? <StoredFile file={file} canDownload={canDownload} /> : <ReferenceOnly />;
}

type ShownEvidence = Pick<ManualEvidence, "controlRevision" | "documentReference" | "documentDigest" | "evidenceOn"
  | "coversFrom" | "coversTo" | "validUntil" | "recordedAt">
  & Partial<Pick<ManualEvidence, "acceptance">>;

/**
 * Control evidence, or what a submission proposes as evidence. Who submitted and who accepted it
 * are named where the record is shown, never here.
 */
export default function ManualEvidenceDetails({
  evidence,
  file,
  canDownload,
  showReceiptDetails = false,
}: {
  evidence: ShownEvidence;
  file: StoredEvidenceFile | null | undefined;
  canDownload: boolean;
  /** When true (such as in a review drawer), also displays the document reference and SHA-256 digest. */
  showReceiptDetails?: boolean;
}) {
  const { documentReference, documentDigest, acceptance } = evidence;
  return (
    <TightStack>
      <InlineRow>
        <EvidenceFile file={file} canDownload={canDownload} />
        <InlineFacts
          items={[
            <>Evidence date <DateText value={evidence.evidenceOn} /></>,
            evidence.coversFrom && evidence.coversTo && (
              <>Covers <DateText value={evidence.coversFrom} /> – <DateText value={evidence.coversTo} /></>
            ),
            evidence.validUntil && <>Valid until <DateText value={evidence.validUntil} /></>,
          ]}
        />
      </InlineRow>
      {showReceiptDetails && (
        <>
          <Text type="supporting" color="secondary">
            Document reference{" "}
            <Code size="inherit">
              <BreakAtSeparators value={documentReference} />
            </Code>
          </Text>
          <InlineRow>
            <Text type="supporting" color="secondary">SHA-256</Text>
            <Identifier value={documentDigest} label="SHA-256 hash" />
          </InlineRow>
        </>
      )}
      <EvidenceAcceptanceText acceptance={acceptance} />
    </TightStack>
  );
}
