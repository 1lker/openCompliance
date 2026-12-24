import { useTranslation } from "react-i18next";
import { Text } from "@astryxdesign/core/Text";
import { createContext, useContext } from "react";
import { ReferenceOnly } from "../evidence-documents/ReferenceOnly";
import { StoredFile } from "../evidence-documents/StoredFile";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { DateText } from "../ui/DateText";
import { Identifier } from "../ui/Identifier";
import { InlineFacts, InlineRow, MachineText, TightStack } from "../ui/layout";
import { DispositionText } from "../ui/status/DispositionText";
import { LifecycleText } from "../ui/status/LifecycleText";
import type { ManualEvidence, StoredEvidenceFile } from "./manualEvidenceTransport";

/**
 * When true, `ManualEvidenceDetails` renders compact list rows (omitting `Control revision`,
 * `Document reference`, and raw SHA-256 hashes) so everyday Evidence tab lists stay scannable
 * while detail pages and review drawers still show full verification receipt metadata.
 */
export const ManualEvidenceCompactContext = createContext(false);

/** The day or period the evidence is about, and beside it when the server received it. */
export function EvidenceDates({ evidence }: {
  evidence: Pick<ManualEvidence, "evidenceOn" | "coversFrom" | "coversTo" | "validUntil" | "recordedAt" | "document">;
}) {
  const { t } = useTranslation("controls-frameworks");
  const { evidenceOn, coversFrom, coversTo, validUntil, recordedAt, document } = evidence;
  return (
    <InlineFacts
      separator="space"
      items={[
        <Text key="date" as="span" type="supporting">{t("evidenceDate")} <DateText value={evidenceOn} /></Text>,
        coversFrom && coversTo && (
          <Text key="covers" as="span" type="supporting">{t("covers")} <DateText value={coversFrom} /> – <DateText value={coversTo} /></Text>
        ),
        validUntil && (
          <Text key="valid" as="span" type="supporting">{t("validUntil")} <DateText value={validUntil} /></Text>
        ),
        <Text key="uploaded" as="span" type="supporting">{document ? t("uploaded") : t("recorded")} <DateText value={recordedAt} withTime /></Text>,
      ]}
    />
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
  showReceiptDetails,
  hideControlRevision = false,
}: {
  evidence: ShownEvidence;
  file: StoredEvidenceFile | null | undefined;
  canDownload: boolean;
  /** Explicitly show or hide receipt-only metadata (control revision, reference, SHA-256 hash). */
  showReceiptDetails?: boolean;
  /** Leave out the control revision where the surrounding view already names it. */
  hideControlRevision?: boolean;
}) {
  const { t } = useTranslation("controls-frameworks");
  const compact = useContext(ManualEvidenceCompactContext);
  const includeReceipt = showReceiptDetails ?? !compact;
  const { controlRevision, documentReference, documentDigest, acceptance } = evidence;
  return (
    <TightStack>
      {includeReceipt && !hideControlRevision && (
        <Text type="supporting">{t("controlRevisionNumber", { revision: controlRevision })}</Text>
      )}
      <InlineRow>
        <EvidenceFile file={file} canDownload={canDownload} />
        <InlineFacts
          items={[
            <>{t("evidenceDate")} <DateText value={evidence.evidenceOn} /></>,
            evidence.coversFrom && evidence.coversTo && (
              <>{t("covers")} <DateText value={evidence.coversFrom} /> – <DateText value={evidence.coversTo} /></>
            ),
            evidence.validUntil && <>{t("validUntil")} <DateText value={evidence.validUntil} /></>,
          ]}
        />
      </InlineRow>
      {includeReceipt && (
        <>
          <Text type="supporting" color="secondary">
            {t("documentReference")}{" "}
            <MachineText as="span" type="supporting" color="secondary">
              <BreakAtSeparators value={documentReference} />
            </MachineText>
          </Text>
          {documentDigest && (
            <InlineRow>
              <Text type="supporting" color="secondary">{t("sha256")}</Text>
              <Identifier value={documentDigest} label={t("sha256Hash")} />
            </InlineRow>
          )}
        </>
      )}
      <EvidenceAcceptanceText acceptance={acceptance} />
    </TightStack>
  );
}
