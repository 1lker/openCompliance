import { withRegisterLocale } from "../i18n/RegisterLocale";
import { formatCount, formatDate } from "../i18n/incidents-actions-registers";
import { useTranslation } from "react-i18next";
import type { ISODateString } from "@astryxdesign/core/Calendar";
import { FileInput } from "@astryxdesign/core/FileInput";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { allowedTypesText } from "../evidence-documents/uploadText";
import { acceptedFiles, formatBytes, type DocumentLimits } from "../evidence-documents/transport";
import { TEXT_MAX } from "../shared/limits";
import { DateField } from "../ui/DateField";
import { FormSection } from "../ui/forms/FormSection";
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
  const { t } = useTranslation("incidents-actions-registers");
  const heading = isRetest ? t("recordRetest") : t("recordOriginalReport");
  return withRegisterLocale(
    <FormDrawer
      cancelLabel={t("cancel")}
      isOpen={isOpen}
      title={heading}
      size="wide"
      subtitle={isRetest && latestReport
        ? t("savedAsRevision", { value: formatCount(latestReport.revisionNumber + 1) })
        : t("savedAsRevision1FindingConfirmed")}
      onClose={() => onOpenChange(false)}
      onSubmit={() => void onSubmit()}
      submitLabel={heading}
      isSubmitting={busy}
      isDirty={(isRetest && retestOutcome !== null) || assessedOn !== "" || file !== null
        || documentReference !== "" || documentDigest !== "" || summary !== ""}
      error={error || undefined}
    >
      <FormSection title={t("assessment")}>
        {isRetest && (
          <RadioList
            label={t("retestOutcome")} status={submitted && validation.retestOutcomeError ? { type: "error", message: validation.retestOutcomeError } : undefined}
            value={retestOutcome ?? ""}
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
          label={t("assessedOnUTC")}
          presentation="native"
          value={(assessedOn || undefined) as ISODateString | undefined}
          onChange={(value) => onAssessedOnChange(value ?? "")}
          isDisabled={busy}
          labelTooltip={isRetest && latestReport ? t("onOrAfter", { value: formatDate(latestReport.assessedOn) }) : undefined}
          status={submitted && validation.assessedOnError ? { type: "error", message: validation.assessedOnError } : undefined}
        />

        <TextArea
          label={t("reportSummary")}
          value={summary}
          onChange={onSummaryChange}
          isDisabled={busy}
          rows={4}
          maxLength={TEXT_MAX}
          labelTooltip={isRetest ? t("whatTheRetestShowed") : t("whatTheTestFound")}
          status={submitted && validation.summaryError ? { type: "error", message: validation.summaryError } : undefined}
        />
      </FormSection>

      <FormSection title={t("reportDocument")}>
        <RadioList
          label={t("reportDocument")}
          isLabelHidden
          description={fileLimits === null
            ? t("fileStorageIsNotSetUpHere")
            : undefined}
          value={documentMode}
          onChange={(value) => onDocumentModeChange(value as ReportDocumentMode)}
          isDisabled={busy}
        >
          <RadioListItem
            value="file"
            label={t("attachTheFile")}
            isDisabled={fileLimits === null}
            description={fileLimits === null ? undefined : t("storedPrivately")}
          />
          <RadioListItem
            value="custodian"
            label={t("referenceADocumentKeptElsewhere")}
            description={t("giveItsReferenceAndFingerprint")}
          />
        </RadioList>

        {documentMode === "file" ? (
          <FileInput
            label={t("reportFile")}
            value={file}
            onChange={(next) => onFileChange(Array.isArray(next) ? next[0] ?? null : next)}
            accept={fileLimits ? acceptedFiles(fileLimits) : undefined}
            labelTooltip={fileLimits ? t("upTo", { value: allowedTypesText(fileLimits), value2: formatBytes(fileLimits.maxBytes) }) : undefined}
            status={submitted && validation.fileError ? { type: "error", message: validation.fileError } : undefined}
            isDisabled={busy}
          />
        ) : (
          <>
            <TextInput
              label={t("documentReference")}
              value={documentReference}
              onChange={onDocumentReferenceChange}
              isDisabled={busy}
              autoCapitalize="none"
              hasAutoCorrect={false}
              hasSpellCheck={false}
              labelTooltip={t("upTo160LettersDigitsDotsDashes")}
              status={submitted && validation.docRefError ? { type: "error", message: validation.docRefError } : undefined}
            />
            <TextInput
              label={t("revisionFingerprint")}
              value={documentDigest}
              onChange={onDocumentDigestChange}
              isDisabled={busy}
              autoCapitalize="none"
              hasAutoCorrect={false}
              hasSpellCheck={false}
              placeholder={t("fingerprintPlaceholder")}
              labelTooltip={t("theDocumentSFullSHA256Fingerprint")}
              status={submitted && validation.docDigestError ? { type: "error", message: validation.docDigestError } : undefined}
            />
          </>
        )}
      </FormSection>
    </FormDrawer>
  );
}
