import type { ISODateString } from "@astryxdesign/core/Calendar";
import { FileInput } from "@astryxdesign/core/FileInput";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { allowedTypesText } from "../evidence-documents/DocumentUploadDrawer";
import { acceptedFiles, formatBytes, type DocumentLimits } from "../evidence-documents/transport";
import { TEXT_MAX } from "../shared/limits";
import { DateField } from "../ui/DateField";
import { formatDate } from "../ui/format";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { RETEST_OUTCOMES, type RecordReportValidation, type ReportDocumentMode } from "./helpers";
import type { Report, RetestOutcome } from "./transport";

export interface RecordReportDrawerProps {
  isOpen: boolean;
  onOpenChange: (open: boolean) => void;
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
  retestOutcome: RetestOutcome | null;
  onRetestOutcomeChange: (value: RetestOutcome) => void;
  submitted: boolean;
  busy: boolean;
  error: string;
  validation: RecordReportValidation;
  onSubmit: () => Promise<void>;
}

/** Tester drawer to record a finding's original report (revision 1) or dated retests (revision 2+). */
export function RecordReportDrawer({
  isOpen,
  onOpenChange,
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
}: RecordReportDrawerProps) {
  const heading = isRetest ? "Record retest" : "Record original report";
  return (
    <FormDrawer
      isOpen={isOpen}
      title={heading}
      size="wide"
      subtitle={isRetest && latestReport
        ? `Appends revision ${latestReport.revisionNumber + 1}.`
        : "Records revision 1 with outcome Finding confirmed."}
      onClose={() => onOpenChange(false)}
      onSubmit={() => void onSubmit()}
      submitLabel={heading}
      isSubmitting={busy}
      isDirty={(isRetest && retestOutcome !== null) || assessedOn !== "" || file !== null
        || documentReference !== "" || documentDigest !== "" || summary !== ""}
      error={error || undefined}
    >
      {isRetest && (
        <RadioList
          label="Retest outcome"
          value={retestOutcome ?? ""}
          onChange={(value) => onRetestOutcomeChange(value as RetestOutcome)}
          status={submitted && validation.retestOutcomeError ? { type: "error", message: validation.retestOutcomeError } : undefined}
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
        isDisabled={busy}
        description={isRetest && latestReport
          ? `Must be on or after ${formatDate(latestReport.assessedOn)}.`
          : "Calendar date when the assessment was completed."}
        status={submitted && validation.assessedOnError ? { type: "error", message: validation.assessedOnError } : undefined}
      />

      <RadioList
        label="Report document"
        description={fileLimits === null
          ? "Private file storage is not set up in this workspace, so the file cannot be stored here. An operator can set it up; until then, keep the report with the custodian."
          : undefined}
        value={documentMode}
        onChange={(value) => onDocumentModeChange(value as ReportDocumentMode)}
        isDisabled={busy}
      >
        <RadioListItem
          value="file"
          label="Attach the report file"
          isDisabled={fileLimits === null}
          description={fileLimits === null ? undefined : "Stored privately. The server records the file's SHA-256 revision fingerprint."}
        />
        <RadioListItem
          value="custodian"
          label="The report stays with the custodian"
          description="Record the custodian's reference and the file's SHA-256 revision fingerprint instead."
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
            isDisabled={busy}
            autoCapitalize="none"
            hasAutoCorrect={false}
            hasSpellCheck={false}
            description="Custodian reference (1 to 160 characters: A-Z, a-z, 0-9, ., _, -)."
            status={submitted && validation.docRefError ? { type: "error", message: validation.docRefError } : undefined}
          />
          <TextInput
            label="Revision fingerprint"
            value={documentDigest}
            onChange={onDocumentDigestChange}
            isDisabled={busy}
            autoCapitalize="none"
            hasAutoCorrect={false}
            hasSpellCheck={false}
            placeholder="sha256:..."
            description="SHA-256 fingerprint: sha256: followed by 64 lowercase hex characters."
            status={submitted && validation.docDigestError ? { type: "error", message: validation.docDigestError } : undefined}
          />
        </>
      )}

      <TextArea
        label="Report summary"
        value={summary}
        onChange={onSummaryChange}
        isDisabled={busy}
        rows={4}
        maxLength={TEXT_MAX}
        description="Key findings or retest verification notes (1 to 2,000 characters)."
        status={submitted && validation.summaryError ? { type: "error", message: validation.summaryError } : undefined}
      />
    </FormDrawer>
  );
}
