import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import type { ISODateString } from "@astryxdesign/core/Calendar";
import { Drawer, DrawerHeader } from "@astryxdesign/core/Drawer";
import { FileInput } from "@astryxdesign/core/FileInput";
import { FormLayout } from "@astryxdesign/core/FormLayout";
import { HStack } from "@astryxdesign/core/HStack";
import { Layout, LayoutContent, LayoutFooter } from "@astryxdesign/core/Layout";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { allowedTypesText } from "../evidence-documents/DocumentUploadDrawer";
import { acceptedFiles, formatBytes, type DocumentLimits } from "../evidence-documents/transport";
import { DateField } from "../ui/DateField";
import { formatDate } from "../ui/format";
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
  retestOutcome: RetestOutcome;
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
  const close = (open: boolean) => { if (!open && !busy) onOpenChange(false); };
  return (
    <Drawer
      isOpen={isOpen}
      onOpenChange={close}
      label={heading}
      purpose="form"
      width={480}
      experimental={{ isFullWidthOnMobile: true }}
    >
      <Layout
        header={(
          <DrawerHeader
            title={heading}
            subtitle={isRetest && latestReport
              ? `Appends revision ${latestReport.revisionNumber + 1}.`
              : "Records revision 1 with outcome Finding confirmed."}
            onOpenChange={close}
          />
        )}
        content={(
          <LayoutContent>
            <form id="record-report-form" noValidate onSubmit={(event) => { event.preventDefault(); void onSubmit(); }}>
              <FormLayout defaultOptionality="required">
                {error && <Banner status="error" role="alert" title={error} />}
                {isRetest && (
                  <RadioList
                    label="Retest outcome"
                    value={retestOutcome}
                    onChange={(value) => onRetestOutcomeChange(value as RetestOutcome)}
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
                    description={fileLimits === null ? undefined : "Stored privately. The server records the file's SHA-256 fingerprint."}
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
                      isDisabled={busy}
                      autoCapitalize="none"
                      hasAutoCorrect={false}
                      hasSpellCheck={false}
                      description="Custodian reference (1 to 160 characters: A-Z, a-z, 0-9, ., _, -)."
                      status={submitted && validation.docRefError ? { type: "error", message: validation.docRefError } : undefined}
                    />
                    <TextInput
                      label="Document SHA-256 digest"
                      value={documentDigest}
                      onChange={onDocumentDigestChange}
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
                  isDisabled={busy}
                  rows={4}
                  maxLength={2000}
                  description="Key findings or retest verification notes (1 to 2,000 characters)."
                  status={submitted && validation.summaryError ? { type: "error", message: validation.summaryError } : undefined}
                />
              </FormLayout>
            </form>
          </LayoutContent>
        )}
        footer={(
          <LayoutFooter hasDivider>
            <HStack gap={2} justify="end" vAlign="center" wrap="wrap">
              <Button label="Cancel" variant="secondary" onClick={() => onOpenChange(false)} isDisabled={busy} />
              <Button label="Record" variant="primary" onClick={() => void onSubmit()} isLoading={busy} />
            </HStack>
          </LayoutFooter>
        )}
      />
    </Drawer>
  );
}
