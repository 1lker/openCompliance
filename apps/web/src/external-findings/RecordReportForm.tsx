import { Button } from "@astryxdesign/core/Button";
import type { ISODateString } from "@astryxdesign/core/Calendar";
import { FileInput } from "@astryxdesign/core/FileInput";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import type { FormEvent } from "react";
import { allowedTypesText } from "../evidence-documents/DocumentUploadDrawer";
import { acceptedFiles, formatBytes, type DocumentLimits } from "../evidence-documents/transport";
import { DateField } from "../ui/DateField";
import { formatDate } from "../ui/format";
import { ReportOutcomeBadge } from "./FindingsFeedback";
import { RETEST_OUTCOMES, type RecordReportValidation, type ReportDocumentMode } from "./helpers";
import type { Report, RetestOutcome } from "./transport";

export interface RecordReportFormProps {
  isRetest: boolean;
  latestReport?: Report;
  assessedOn: string;
  onAssessedOnChange: (value: string) => void;
  /** Null when private document storage is not configured. */
  fileLimits: DocumentLimits | null;
  documentMode: ReportDocumentMode;
  onDocumentModeChange: (value: ReportDocumentMode) => void;
  file: File | null;
  onFileChange: (value: File | null) => void;
  documentReference: string;
  onDocumentReferenceChange: (value: string) => void;
  documentDigest: string;
  onDocumentDigestChange: (value: string) => void;
  summary: string;
  onSummaryChange: (value: string) => void;
  retestOutcome: RetestOutcome;
  onRetestOutcomeChange: (value: RetestOutcome) => void;
  submitted: boolean;
  busy: boolean;
  error: string;
  validation: RecordReportValidation;
  onSubmit: () => Promise<void>;
}

/** Tester form to record a finding's original report (revision 1) or dated retests (revision 2+). */
export function RecordReportForm({
  isRetest,
  latestReport,
  assessedOn,
  onAssessedOnChange,
  fileLimits,
  documentMode,
  onDocumentModeChange,
  file,
  onFileChange,
  documentReference,
  onDocumentReferenceChange,
  documentDigest,
  onDocumentDigestChange,
  summary,
  onSummaryChange,
  retestOutcome,
  onRetestOutcomeChange,
  submitted,
  busy,
  error,
  validation,
  onSubmit,
}: RecordReportFormProps) {
  function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    void onSubmit();
  }

  return (
    <VStack
      as="section"
      gap={4}
      aria-labelledby="record-report-heading"
      className="findings-form-panel"
    >
      <VStack gap={1}>
        <Heading level={3} id="record-report-heading">
          {isRetest ? "Record retest" : "Record original report"}
        </Heading>
        <Text as="p" type="supporting" color="secondary">
          {isRetest && latestReport
            ? `Appends revision ${latestReport.revisionNumber + 1}.`
            : "Records revision 1 with outcome Finding confirmed."}
        </Text>
      </VStack>

      <form noValidate onSubmit={handleSubmit}>
        <VStack gap={4}>
          {!isRetest ? (
            <HStack gap={2} vAlign="center" wrap="wrap">
              <Text type="label" weight="semibold">Outcome</Text>
              <ReportOutcomeBadge outcome="finding_confirmed" />
            </HStack>
          ) : (
            <RadioList
              label="Retest outcome"
              value={retestOutcome}
              onChange={(value) => onRetestOutcomeChange(value as RetestOutcome)}
              isRequired
              isDisabled={busy}
            >
              {RETEST_OUTCOMES.map((option) => (
                <RadioListItem
                  key={option.value}
                  value={option.value}
                  label={option.label}
                  description={option.description}
                />
              ))}
            </RadioList>
          )}

          <DateField
            label="Assessed on (UTC date)"
            presentation="native"
            value={(assessedOn || undefined) as ISODateString | undefined}
            onChange={(value) => onAssessedOnChange(value ?? "")}
            isRequired
            isDisabled={busy}
            description={
              isRetest && latestReport
                ? `On or after ${formatDate(latestReport.assessedOn)}.`
                : "The day the assessment was completed."
            }
            status={submitted && validation.assessedOnError ? { type: "error", message: validation.assessedOnError } : undefined}
          />

          <RadioList
            label="Report document"
            value={documentMode}
            onChange={(value) => onDocumentModeChange(value as ReportDocumentMode)}
            isRequired
            isDisabled={busy}
          >
            <RadioListItem
              value="file"
              label="Attach the report file"
              isDisabled={fileLimits === null}
              description={fileLimits === null
                ? "Private file storage is not set up in this workspace, so the file cannot be stored here. An operator can set it up; until then, keep the report with the custodian."
                : "Stored privately. The server records the file's SHA-256 fingerprint."}
            />
            <RadioListItem
              value="custodian"
              label="The report stays with the custodian"
              description="Record the custodian's reference and the file's SHA-256 digest instead."
            />
          </RadioList>

          {documentMode === "file" ? (
            <FileInput
              label="Report file"
              value={file}
              onChange={(next) => onFileChange(Array.isArray(next) ? next[0] ?? null : next)}
              accept={fileLimits ? acceptedFiles(fileLimits) : undefined}
              description={fileLimits ? `${allowedTypesText(fileLimits)}, up to ${formatBytes(fileLimits.maxBytes)}.` : undefined}
              status={submitted && validation.fileError ? { type: "error", message: validation.fileError } : undefined}
              isDisabled={busy}
            />
          ) : (
            <>
              <TextInput
                label="External document reference"
                value={documentReference}
                onChange={onDocumentReferenceChange}
                isRequired
                isDisabled={busy}
                autoCapitalize="none"
                hasAutoCorrect={false}
                hasSpellCheck={false}
                description="1 to 160 characters: A-Z, a-z, 0-9, period, underscore, hyphen."
                status={submitted && validation.docRefError ? { type: "error", message: validation.docRefError } : undefined}
              />

              <TextInput
                label="Document SHA-256 digest"
                value={documentDigest}
                onChange={onDocumentDigestChange}
                isRequired
                isDisabled={busy}
                autoCapitalize="none"
                hasAutoCorrect={false}
                hasSpellCheck={false}
                placeholder="sha256:..."
                description="sha256: followed by 64 lowercase hex characters."
                status={submitted && validation.docDigestError ? { type: "error", message: validation.docDigestError } : undefined}
              />
            </>
          )}

          <TextArea
            label="Report summary"
            value={summary}
            onChange={onSummaryChange}
            isRequired
            isDisabled={busy}
            rows={4}
            maxLength={2000}
            description="Key findings or retest verification notes, up to 2,000 characters."
            status={submitted && validation.summaryError ? { type: "error", message: validation.summaryError } : undefined}
          />

          {error && (
            <Text as="p" role="alert">
              <span className="workspace-action-error">{error}</span>
            </Text>
          )}

          <HStack gap={2} wrap="wrap">
            <Button
              type="submit"
              label={isRetest ? "Record retest" : "Record original report"}
              variant="primary"
              isLoading={busy}
              isDisabled={busy}
            />
          </HStack>
        </VStack>
      </form>
    </VStack>
  );
}
