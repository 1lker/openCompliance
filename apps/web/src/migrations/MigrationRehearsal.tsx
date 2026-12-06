import { Banner } from "@astryxdesign/core/Banner";
import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Button } from "@astryxdesign/core/Button";
import type { ISODateString } from "@astryxdesign/core/Calendar";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { FileInput } from "@astryxdesign/core/FileInput";
import { FormLayout } from "@astryxdesign/core/FormLayout";
import { useMediaQuery } from "@astryxdesign/core/hooks";
import { Link } from "@astryxdesign/core/Link";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Selector } from "@astryxdesign/core/Selector";
import { Step, Stepper } from "@astryxdesign/core/Stepper";
import { VStack } from "@astryxdesign/core/VStack";
import { useEffect, useRef, useState, type FormEvent } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { isControlDate } from "../controls/transport";
import { classificationLabels, formatBytes, type Classification } from "../evidence-documents/transport";
import { DateField } from "../ui/DateField";
import { useRecordTitle } from "../ui/documentTitle";
import { useActionToast } from "../ui/feedback";
import { Identifier } from "../ui/Identifier";
import { NotSetUp } from "../ui/NotSetUp";
import { PageHeaderActions, PageWithHeader } from "../ui/PageHeader";
import { Panel } from "../ui/Panel";
import { Region } from "../ui/Region";
import {
  fileInputDescription,
  formatObservationPeriod,
  migrationErrorMessage,
  PROVENANCE_BOUNDARY_NOTE,
  sourcePlatformFileAccept,
  sourcePlatformFileLabel,
  sourcePlatformLabels,
  sourcePlatformMissingFileMessage,
  totalPreserved,
  totalUnresolved,
  type MigrationLimitSettings,
} from "./labels";
import { FindingsTable, MigrationFacts, PreservedRecordsTable, WIDE_QUERY } from "./MigrationTables";
import { migrationHref } from "./route";
import {
  MigrationApiError,
  type MigrationOptions,
  type MigrationPreviewResponse,
  type MigrationReportResponse,
  type MigrationUploadProgress,
  type SourcePlatform,
} from "./transport";
import { isAbortFailure, useMigrationRehearsal } from "./useMigrations";

const CLASSIFICATION_OPTIONS = [
  { value: "internal", label: classificationLabels.internal },
  { value: "confidential", label: classificationLabels.confidential },
  { value: "restricted", label: classificationLabels.restricted },
];

const STEPS = ["Upload export", "Preview findings", "Import report"] as const;

type FieldErrors = Partial<Record<"file" | "periodFrom" | "periodUntil" | "asOfOn" | "defaultNextReviewOn", string>>;

function todayUtc(): ISODateString {
  return new Date().toISOString().slice(0, 10) as ISODateString;
}

function UploadProgressBanner({
  progress,
  onCancel,
}: {
  progress: MigrationUploadProgress;
  onCancel: () => void;
}) {
  const title = progress.phase === "uploading"
    ? `Uploading in parts (${progress.completedChunks} of ${progress.totalChunks})`
    : progress.phase === "previewing"
      ? "Previewing uploaded export"
      : "Importing uploaded export";
  const description = progress.phase === "uploading"
    ? `${formatBytes(progress.uploadedBytes)} of ${formatBytes(progress.totalBytes)} uploaded.`
    : progress.phase === "previewing"
      ? `${formatBytes(progress.totalBytes)} uploaded. Computing dry-run preview.`
      : `${formatBytes(progress.totalBytes)} uploaded. Recording migrated items.`;
  return (
    <Banner
      status="info"
      role="status"
      collapsible={false}
      title={title}
      description={description}
      endContent={progress.phase === "uploading"
        ? <Button label="Cancel upload" variant="secondary" onClick={onCancel} />
        : undefined}
    />
  );
}

/**
 * DESIGN.md pattern 3 (Multi-step setup and first run):
 * Step 1 uploads a CISO Assistant backup-full archive or Drata API v2 snapshot with observation period options,
 * Step 2 rehearses and shows all four mandatory preview buckets plus provenance rules before confirming,
 * Step 3 opens the persisted post-import report.
 */
export default function MigrationRehearsal({
  access,
  settings,
  onCancel,
  onCompleted,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  settings?: MigrationLimitSettings;
  onCancel: () => void;
  onCompleted: (report: MigrationReportResponse) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const isWide = useMediaQuery(WIDE_QUERY);
  const toast = useActionToast();
  const {
    previewMutation,
    confirmMutation,
    uploadProgress,
    cancelActiveUpload,
    clearStagedUpload,
    resetRequestId,
  } = useMigrationRehearsal(access, settings, onAccessChange);
  const headingRef = useRef<HTMLHeadingElement>(null);

  const [sourcePlatform, setSourcePlatform] = useState<SourcePlatform>("ciso_assistant");
  const [file, setFile] = useState<File | null>(null);
  const [periodMode, setPeriodMode] = useState<MigrationOptions["periodMode"]>("none");
  const [periodFrom, setPeriodFrom] = useState<ISODateString>();
  const [periodUntil, setPeriodUntil] = useState<ISODateString>();
  const [asOfOn, setAsOfOn] = useState<ISODateString>();
  const [includeOutsidePeriodEvidence, setIncludeOutsidePeriodEvidence] = useState(false);
  const [defaultClassification, setDefaultClassification] = useState<Classification>("confidential");
  const [defaultNextReviewOn, setDefaultNextReviewOn] = useState<ISODateString>(() => todayUtc());
  const [fieldErrors, setFieldErrors] = useState<FieldErrors>({});
  const [serverError, setServerError] = useState("");
  const [preview, setPreview] = useState<MigrationPreviewResponse | null>(null);

  const activeStep = preview ? 1 : 0;
  useRecordTitle(preview ? "Preview migration" : "New migration");

  useEffect(() => {
    if (preview) headingRef.current?.focus();
  }, [preview]);

  function markInputsChanged() {
    setServerError("");
    resetRequestId();
  }

  function currentOptions(): MigrationOptions {
    return {
      sourcePlatform,
      periodMode,
      periodFrom: periodMode === "period" ? (periodFrom ?? null) : null,
      periodUntil: periodMode === "period" ? (periodUntil ?? null) : null,
      asOfOn: periodMode === "as_of" ? (asOfOn ?? null) : null,
      defaultClassification,
      defaultNextReviewOn: isControlDate(defaultNextReviewOn) ? defaultNextReviewOn : todayUtc(),
      includeOutsidePeriodEvidence: periodMode === "none" ? false : includeOutsidePeriodEvidence,
    };
  }

  function validateUpload(): boolean {
    const errors: FieldErrors = {};
    if (!file) {
      errors.file = sourcePlatformMissingFileMessage(sourcePlatform);
    } else if (file.size === 0) {
      errors.file = "The chosen file is empty.";
    } else if (settings && settings.maxStagedArchiveBytes !== null && file.size > settings.maxStagedArchiveBytes) {
      errors.file = `The file exceeds the ${formatBytes(settings.maxStagedArchiveBytes)} limit.`;
    }
    if (periodMode === "period") {
      if (!isControlDate(periodFrom)) errors.periodFrom = "Enter a valid start date (UTC).";
      if (!isControlDate(periodUntil)) errors.periodUntil = "Enter a valid end date (UTC).";
      if (isControlDate(periodFrom) && isControlDate(periodUntil) && periodFrom >= periodUntil) {
        errors.periodUntil = "End date must be after the start date.";
      }
    }
    if (periodMode === "as_of" && !isControlDate(asOfOn)) {
      errors.asOfOn = "Enter a valid cutoff date (UTC).";
    }
    if (!isControlDate(defaultNextReviewOn)) {
      errors.defaultNextReviewOn = "Enter a valid review date (UTC).";
    }
    setFieldErrors(errors);
    return Object.keys(errors).length === 0;
  }

  async function runPreview() {
    if (previewMutation.isPending) return;
    setServerError("");
    if (!validateUpload() || !file) return;
    try {
      const result = await previewMutation.mutateAsync({ file, options: currentOptions() });
      setPreview(result);
    } catch (failure) {
      if (isAbortFailure(failure)) return;
      const code = failure instanceof MigrationApiError ? failure.code : undefined;
      setServerError(migrationErrorMessage(code, "preview", sourcePlatform));
    }
  }

  function handleUploadSubmit(event: FormEvent) {
    event.preventDefault();
    void runPreview();
  }

  async function runConfirm() {
    if (!preview || !file || confirmMutation.isPending) return;
    setServerError("");
    try {
      const { report } = await confirmMutation.mutateAsync({
        file,
        options: currentOptions(),
        expectedArchiveDigest: preview.archiveDigest,
      });
      toast.done(report.alreadyImported ? "Existing migration report opened." : "Migration completed.");
      onCompleted(report);
    } catch (failure) {
      if (isAbortFailure(failure)) return;
      const code = failure instanceof MigrationApiError ? failure.code : undefined;
      setServerError(migrationErrorMessage(code, "import", sourcePlatform));
    }
  }

  const storageBlockedOnPreview = Boolean(
    preview
    && settings
    && !settings.documentStorageAvailable
    && (preview.counts.evidenceDocumentsCreated > 0 || preview.counts.evidenceVersionsCreated > 0),
  );

  const breadcrumbs = (
    <Breadcrumbs label="Migration navigation">
      <BreadcrumbItem href={migrationHref({ kind: "list" })}>Migrations</BreadcrumbItem>
      <BreadcrumbItem isCurrent>{preview ? "Preview migration" : "New migration"}</BreadcrumbItem>
    </Breadcrumbs>
  );

  const stepper = (
    <Stepper
      activeStep={activeStep}
      label="Migration steps"
      orientation={isWide ? "horizontal" : "vertical"}
      density="compact"
      onStepClick={(stepIndex) => {
        if (stepIndex === 0 && preview && !confirmMutation.isPending) {
          setPreview(null);
          setServerError("");
        }
      }}
    >
      {STEPS.map((label, index) => (
        <Step key={label} step={index} label={label} isDisabled={index > activeStep} />
      ))}
    </Stepper>
  );

  if (!preview) {
    return (
      <VStack gap={5}>
        <VStack gap={2}>
          {breadcrumbs}
          <PageWithHeader
            header={{
              title: "New migration",
              description: "Upload a CISO Assistant backup or Drata snapshot to preview what carries over.",
              headingRef,
            }}
          >
            <PageHeaderActions>
              <Button
                label="Cancel"
                variant="ghost"
                isDisabled={previewMutation.isPending}
                onClick={() => {
                  clearStagedUpload();
                  onCancel();
                }}
              />
              <Button
                label="Preview migration"
                variant="primary"
                isLoading={previewMutation.isPending}
                onClick={() => void runPreview()}
              />
            </PageHeaderActions>
          </PageWithHeader>
        </VStack>

        {stepper}

        {uploadProgress ? (
          <UploadProgressBanner
            progress={uploadProgress}
            onCancel={() => {
              if (cancelActiveUpload()) setServerError("");
            }}
          />
        ) : serverError ? (
          <Banner
            status="error"
            role="alert"
            collapsible={false}
            title={serverError}
            endContent={file ? (
              <Button
                label="Retry"
                variant="secondary"
                isDisabled={previewMutation.isPending}
                onClick={() => void runPreview()}
              />
            ) : undefined}
          />
        ) : null}

        {settings && !settings.documentStorageAvailable && (
          <VStack as="section" aria-label="Document storage">
            <Panel layout="padded">
              <NotSetUp
                capability="Document storage"
                consequence="Private document storage is not set up on this server, so evidence files from an export cannot be stored yet. You can still preview an export or import controls and policies."
                access={access}
                headingLevel={2}
              />
            </Panel>
          </VStack>
        )}

        <Region
          title="Upload export"
          description="Rehearsal reads the export without changing any controls, policies, evidence, or checks."
        >
          <Panel layout="padded">
            <form noValidate onSubmit={handleUploadSubmit}>
              <FormLayout defaultOptionality="required">
                <RadioList
                  label="Source platform"
                  value={sourcePlatform}
                  onChange={(value) => {
                    if ((value === "ciso_assistant" || value === "drata") && value !== sourcePlatform) {
                      clearStagedUpload();
                      setSourcePlatform(value);
                      setFile(null);
                      setFieldErrors((current) => ({ ...current, file: undefined }));
                      markInputsChanged();
                    }
                  }}
                  isDisabled={previewMutation.isPending}
                >
                  <RadioListItem
                    value="ciso_assistant"
                    label="CISO Assistant (backup-full .tar.gz)"
                    description="Reads backup.json.gz, optional backup-manifest.jsonl, and evidence revision attachments."
                  />
                  <RadioListItem
                    value="drata"
                    label="Drata (API v2 snapshot .tar.gz or .json)"
                    description="Reads a recorded Drata v2 snapshot bundle with optional evidence files and policy HTML."
                  />
                </RadioList>

                <FileInput
                  label={sourcePlatformFileLabel[sourcePlatform]}
                  value={file}
                  accept={sourcePlatformFileAccept[sourcePlatform]}
                  description={fileInputDescription(sourcePlatform, settings)}
                  isDisabled={previewMutation.isPending}
                  status={fieldErrors.file ? { type: "error", message: fieldErrors.file } : undefined}
                  onChange={(value) => {
                    clearStagedUpload();
                    setFile(Array.isArray(value) ? value[0] ?? null : value);
                    setFieldErrors((current) => ({ ...current, file: undefined }));
                    markInputsChanged();
                  }}
                />

                <RadioList
                  label="Observation period"
                  value={periodMode}
                  orientation={isWide ? "horizontal" : "vertical"}
                  isDisabled={previewMutation.isPending}
                  onChange={(value) => {
                    const next = value === "period" || value === "as_of" ? value : "none";
                    setPeriodMode(next);
                    setFieldErrors((current) => ({ ...current, periodFrom: undefined, periodUntil: undefined, asOfOn: undefined }));
                    markInputsChanged();
                  }}
                >
                  <RadioListItem value="none" label="All dates" />
                  <RadioListItem value="period" label="Date range (UTC)" />
                  <RadioListItem value="as_of" label="Point in time (UTC)" />
                </RadioList>

                {periodMode === "period" && (
                  <>
                    <DateField
                      label="Period start (UTC)"
                      description="Included first day of the observation period."
                      value={periodFrom}
                      isDisabled={previewMutation.isPending}
                      status={fieldErrors.periodFrom ? { type: "error", message: fieldErrors.periodFrom } : undefined}
                      onChange={(value) => {
                        setPeriodFrom(value);
                        setFieldErrors((current) => ({ ...current, periodFrom: undefined }));
                        markInputsChanged();
                      }}
                    />
                    <DateField
                      label="Period end (UTC)"
                      description="First excluded UTC date (half-open interval)."
                      value={periodUntil}
                      isDisabled={previewMutation.isPending}
                      status={fieldErrors.periodUntil ? { type: "error", message: fieldErrors.periodUntil } : undefined}
                      onChange={(value) => {
                        setPeriodUntil(value);
                        setFieldErrors((current) => ({ ...current, periodUntil: undefined }));
                        markInputsChanged();
                      }}
                    />
                  </>
                )}

                {periodMode === "as_of" && (
                  <DateField
                    label="As of date (UTC)"
                    description="Evidence dated on or before this UTC date is inside the period."
                    value={asOfOn}
                    isDisabled={previewMutation.isPending}
                    status={fieldErrors.asOfOn ? { type: "error", message: fieldErrors.asOfOn } : undefined}
                    onChange={(value) => {
                      setAsOfOn(value);
                      setFieldErrors((current) => ({ ...current, asOfOn: undefined }));
                      markInputsChanged();
                    }}
                  />
                )}

                {periodMode !== "none" && (
                  <CheckboxInput
                    label="Import evidence dated outside the observation period into the workspace document register"
                    description="Outside-period evidence is still flagged in the preview and report."
                    value={includeOutsidePeriodEvidence}
                    isDisabled={previewMutation.isPending}
                    onChange={(value) => {
                      setIncludeOutsidePeriodEvidence(value);
                      markInputsChanged();
                    }}
                  />
                )}

                <Selector
                  label="Default document classification"
                  value={defaultClassification}
                  options={CLASSIFICATION_OPTIONS}
                  width="100%"
                  isDisabled={previewMutation.isPending}
                  onChange={(value) => {
                    if (value === "internal" || value === "confidential" || value === "restricted") {
                      setDefaultClassification(value);
                      markInputsChanged();
                    }
                  }}
                />

                <DateField
                  label="Default next review date (UTC)"
                  description="Used for migrated controls that do not carry a review date."
                  value={defaultNextReviewOn}
                  isDisabled={previewMutation.isPending}
                  status={fieldErrors.defaultNextReviewOn ? { type: "error", message: fieldErrors.defaultNextReviewOn } : undefined}
                  onChange={(value) => {
                    setDefaultNextReviewOn(value ?? todayUtc());
                    setFieldErrors((current) => ({ ...current, defaultNextReviewOn: undefined }));
                    markInputsChanged();
                  }}
                />
              </FormLayout>
            </form>
          </Panel>
        </Region>
      </VStack>
    );
  }

  const preservedTotal = totalPreserved(preview.counts);
  const unresolvedTotal = totalUnresolved(preview.counts);

  return (
    <VStack gap={5}>
      <VStack gap={2}>
        {breadcrumbs}
        <PageWithHeader
          header={{
            title: "Preview migration",
            description: "Review preserved records, missing links, unsupported items, and period boundaries before confirming.",
            headingRef,
          }}
        >
          <PageHeaderActions>
            <Button
              label="Back to upload"
              variant="secondary"
              isDisabled={confirmMutation.isPending}
              onClick={() => {
                setPreview(null);
                setServerError("");
              }}
            />
            <Button
              label="Confirm import"
              variant="primary"
              isLoading={confirmMutation.isPending}
              isDisabled={storageBlockedOnPreview}
              onClick={() => void runConfirm()}
            />
          </PageHeaderActions>
        </PageWithHeader>
      </VStack>

      {stepper}

      {uploadProgress ? (
        <UploadProgressBanner
          progress={uploadProgress}
          onCancel={() => {
            if (cancelActiveUpload()) setServerError("");
          }}
        />
      ) : serverError ? (
        <Banner
          status="error"
          role="alert"
          collapsible={false}
          title={serverError}
          endContent={(
            <Button
              label="Retry"
              variant="secondary"
              isDisabled={confirmMutation.isPending || storageBlockedOnPreview}
              onClick={() => void runConfirm()}
            />
          )}
        />
      ) : preview.alreadyImported ? (
        <Banner
          status="info"
          role="status"
          title="This export was already imported."
          description={(
            <>
              Confirming again reuses existing records and does not duplicate evidence.
              {preview.existingImportId && (
                <>
                  {" "}
                  <Link href={migrationHref({ kind: "report", importId: preview.existingImportId })} hasUnderline>
                    Open existing report
                  </Link>
                </>
              )}
            </>
          )}
        />
      ) : null}

      <MigrationFacts>
        <MetadataListItem label="Source">
          {preview.sourceWorkspaceName
            ? `${sourcePlatformLabels[preview.sourcePlatform]} · ${preview.sourceWorkspaceName}`
            : sourcePlatformLabels[preview.sourcePlatform]}
        </MetadataListItem>
        <MetadataListItem label="Observation period">
          {formatObservationPeriod(preview.observationPeriod)}
        </MetadataListItem>
        <MetadataListItem label="Preserved">
          {preservedTotal === 1 ? "1 record" : `${preservedTotal} records`}
        </MetadataListItem>
        <MetadataListItem label="Unresolved & provenance">
          {unresolvedTotal === 1 ? "1 item" : `${unresolvedTotal} items`}
        </MetadataListItem>
        <MetadataListItem label="Archive fingerprint">
          <Identifier value={preview.archiveDigest} label="archive fingerprint" />
        </MetadataListItem>
      </MigrationFacts>

      {storageBlockedOnPreview && (
        <VStack as="section" aria-label="Document storage">
          <Panel layout="padded">
            <NotSetUp
              capability="Document storage"
              consequence="This export includes evidence files to store, which requires private document storage before confirming."
              access={access}
              headingLevel={2}
            />
          </Panel>
        </VStack>
      )}

      <Region
        title="Preserved records"
        meta={`${preview.preservedRecords.length}`}
        description="Controls (with external codes), evidence documents and versions, plain-text policies, and links that will carry over."
      >
        {preview.preservedRecords.length > 0 ? (
          <PreservedRecordsTable items={preview.preservedRecords} />
        ) : (
          <Panel layout="padded">
            <EmptyState
              headingLevel={3}
              isCompact
              title="No preserved records"
              description="No controls, evidence files, or policies in this export passed validation for import."
            />
          </Panel>
        )}
      </Region>

      <Region
        title="Missing links"
        meta={`${preview.missingLinks.length}`}
        description="Unmapped frameworks or requirements, section headings, missing attachments, dangling IDs, and unmatched owner emails."
      >
        {preview.missingLinks.length > 0 ? (
          <FindingsTable items={preview.missingLinks} ariaLabel="Missing links" />
        ) : (
          <Panel layout="padded">
            <EmptyState
              headingLevel={3}
              isCompact
              title="No missing links"
              description="Every framework mapping, attachment reference, and link in this export resolved."
            />
          </Panel>
        )}
      </Region>

      <Region
        title="Unsupported fields and files"
        meta={`${preview.unsupportedItems.length}`}
        description="Files outside the allowed evidence formats or size limit, policies over 16,000 characters or binary-only, and unsupported source fields or models."
      >
        {preview.unsupportedItems.length > 0 ? (
          <FindingsTable items={preview.unsupportedItems} ariaLabel="Unsupported fields and files" />
        ) : (
          <Panel layout="padded">
            <EmptyState
              headingLevel={3}
              isCompact
              title="No unsupported fields or files"
              description="Every file and field in this export fits Open Compliance's supported formats."
            />
          </Panel>
        )}
      </Region>

      <Region
        title="Evidence outside the observation period"
        meta={`${preview.outsidePeriodEvidence.length}`}
        description={
          preview.observationPeriod
            ? `Evidence items whose collection date falls outside ${formatObservationPeriod(preview.observationPeriod)}.`
            : "No observation period filter was selected, so all dated evidence is inside the window."
        }
      >
        {preview.outsidePeriodEvidence.length > 0 ? (
          <FindingsTable items={preview.outsidePeriodEvidence} ariaLabel="Evidence outside the observation period" />
        ) : (
          <Panel layout="padded">
            <EmptyState
              headingLevel={3}
              isCompact
              title="No evidence outside the observation period"
              description={
                preview.observationPeriod
                  ? "Every dated evidence file in this export falls within the selected observation period."
                  : "Choose a date range or cutoff date on the upload step to filter evidence by observation period."
              }
            />
          </Panel>
        )}
      </Region>

      <Region
        title="Provenance only"
        meta={`${preview.provenanceOnlyItems.length}`}
        description={PROVENANCE_BOUNDARY_NOTE}
      >
        {preview.provenanceOnlyItems.length > 0 ? (
          <FindingsTable items={preview.provenanceOnlyItems} ariaLabel="Provenance only items" />
        ) : (
          <Panel layout="padded">
            <EmptyState
              headingLevel={3}
              isCompact
              title="No provenance-only items"
              description="No source test verdicts or completed task results were present in this export."
            />
          </Panel>
        )}
      </Region>
    </VStack>
  );
}
