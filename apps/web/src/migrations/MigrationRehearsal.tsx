import { BackLink } from "../ui/layout/BackLink";
import { formatNumber } from "../i18n";
import { formatInlineCount } from "../i18n/workspaceAdmin";
import { useTranslation } from "react-i18next";
import { Banner } from "@astryxdesign/core/Banner";
import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Button } from "@astryxdesign/core/Button";
import type { ISODateString } from "@astryxdesign/core/Calendar";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { FileInput } from "@astryxdesign/core/FileInput";
import { FormLayout } from "@astryxdesign/core/FormLayout";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Selector } from "@astryxdesign/core/Selector";
import { Step, Stepper } from "@astryxdesign/core/Stepper";
import { useEffect, useRef, useState, type FormEvent } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { isControlDate } from "../controls/transport";
import { classificationHelp, classificationLabels, type Classification } from "../evidence-documents/transport";
import { useIsCompact } from "../ui/breakpoints";
import { DateField } from "../ui/DateField";
import { useRecordTitle } from "../ui/documentTitle";
import { useActionToast } from "../ui/feedback";
import { harvestFormErrors } from "../ui/forms/FormErrorSummary";
import { Identifier } from "../ui/Identifier";
import { Actions, ContentStack, EmptyState, Facts, Page, PageFailure, ProseMeasure, Region } from "../ui/layout";
import { NotSetUp } from "../ui/NotSetUp";
import {
  fileInputDescription,
  formatMegabytes,
  formatObservationPeriod,
  migrationErrorMessage,
  sourcePlatformFileLabel,
  sourcePlatformLabels,
  sourcePlatformMissingFileMessage,
} from "./display";
import { sourcePlatformFileAccept, totalPreserved, totalUnresolved, type MigrationLimitSettings } from "./labels";
import { FindingsTable, PreservedRecordsTable } from "./MigrationTables";
import { migrationHref } from "./route";
import { apiErrorCode } from "../shared/apiError";
import {
  type MigrationOptions,
  type MigrationPreviewResponse,
  type MigrationReportResponse,
  type MigrationUploadProgress,
  type SourcePlatform,
} from "./transport";
import { isAbortFailure, useMigrationRehearsal } from "./useMigrations";
import { LONG_CONTENT_MAX } from "../shared/limits";
import { TextLink } from "../ui/layout/TextLink";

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
  const { t } = useTranslation("workspace-admin");
  const title = progress.phase === "uploading"
    ? t("migrations.parts", { current: formatInlineCount(progress.completedChunks), total: formatInlineCount(progress.totalChunks) })
    : progress.phase === "previewing"
      ? t("migrations.previewing")
      : t("migrations.importing");
  const description = progress.phase === "uploading"
    ? t("migrations.progress", { uploaded: formatMegabytes(progress.uploadedBytes), total: formatMegabytes(progress.totalBytes) })
    : progress.phase === "previewing"
      ? t("migrations.computing", { size: formatMegabytes(progress.totalBytes) })
      : t("migrations.recording", { size: formatMegabytes(progress.totalBytes) });
  return (
    <Banner
      status="info"
      role="status"
      collapsible={false}
      title={title}
      description={description}
      endContent={progress.phase === "uploading"
        ? <Button label={t("migrations.cancelUpload")} variant="secondary" onClick={onCancel} />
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
  const { t } = useTranslation("workspace-admin");
  const classificationOptions = [
    { value: "internal", label: classificationLabels.internal },
    { value: "confidential", label: classificationLabels.confidential },
    { value: "restricted", label: classificationLabels.restricted },
  ];

  const steps = [t("migrations.upload"), t("migrations.previewFindings"), t("migrations.report")] as const;

  const isWide = !useIsCompact();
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
  const formRef = useRef<HTMLFormElement>(null);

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
  const [failure, setFailure] = useState<{ code?: string; action: "preview" | "import" }>();
  const serverError = failure ? migrationErrorMessage(failure.code, failure.action, sourcePlatform) : undefined;
  const [preview, setPreview] = useState<MigrationPreviewResponse | null>(null);
  const [focusInvalidTick, setFocusInvalidTick] = useState(0);

  const activeStep = preview ? 1 : 0;
  useRecordTitle(preview ? t("migrations.preview") : t("migrations.newImport"));

  useEffect(() => {
    if (preview) headingRef.current?.focus();
  }, [preview]);

  useEffect(() => {
    if (focusInvalidTick === 0) return;
    const form = formRef.current;
    if (!form) return;
    const harvested = harvestFormErrors(form);
    if (harvested.length > 0) {
      harvested[0]!.focus();
      return;
    }
    const invalid = form.querySelector<HTMLElement>('[aria-invalid="true"]');
    invalid?.scrollIntoView({ block: "nearest" });
    invalid?.focus();
  }, [focusInvalidTick]);

  function markInputsChanged() {
    setFailure(undefined);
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

  function fieldMessage(key: string) {
    if (key === "missingFile") return sourcePlatformMissingFileMessage(sourcePlatform);
    if (key === "migrations.oversize" && settings?.maxStagedArchiveBytes != null) {
      return t(key, { limit: formatMegabytes(settings.maxStagedArchiveBytes) });
    }
    return t(key);
  }

  function validateUpload(): boolean {
    const errors: FieldErrors = {};
    if (!file) {
      errors.file = "missingFile";
    } else if (file.size === 0) {
      errors.file = "migrations.emptyFile";
    } else if (settings && settings.maxStagedArchiveBytes !== null && file.size > settings.maxStagedArchiveBytes) {
      errors.file = "migrations.oversize";
    }
    if (periodMode === "period") {
      if (!isControlDate(periodFrom)) errors.periodFrom = "migrations.invalidStart";
      if (!isControlDate(periodUntil)) errors.periodUntil = "migrations.invalidEnd";
      if (isControlDate(periodFrom) && isControlDate(periodUntil) && periodFrom >= periodUntil) {
        errors.periodUntil = "migrations.endAfterStart";
      }
    }
    if (periodMode === "as_of" && !isControlDate(asOfOn)) {
      errors.asOfOn = "migrations.invalidCutoff";
    }
    if (!isControlDate(defaultNextReviewOn)) {
      errors.defaultNextReviewOn = "migrations.invalidReview";
    }
    setFieldErrors(errors);
    if (Object.keys(errors).length > 0) {
      setFocusInvalidTick((tick) => tick + 1);
      return false;
    }
    return true;
  }

  async function runPreview() {
    if (previewMutation.isPending) return;
    setFailure(undefined);
    if (!validateUpload() || !file) return;
    try {
      const result = await previewMutation.mutateAsync({ file, options: currentOptions() });
      setPreview(result);
    } catch (failure) {
      if (isAbortFailure(failure)) return;
      const code = apiErrorCode(failure);
      setFailure({ code, action: "preview" });
    }
  }

  function handleUploadSubmit(event: FormEvent) {
    event.preventDefault();
    void runPreview();
  }

  async function runConfirm() {
    if (!preview || !file || confirmMutation.isPending) return;
    setFailure(undefined);
    try {
      const { report } = await confirmMutation.mutateAsync({
        file,
        options: currentOptions(),
        expectedArchiveDigest: preview.archiveDigest,
      });
      toast.done(report.alreadyImported ? t("migrations.existingOpened") : t("migrations.completed"));
      onCompleted(report);
    } catch (failure) {
      if (isAbortFailure(failure)) return;
      const code = apiErrorCode(failure);
      setFailure({ code, action: "import" });
    }
  }

  const storageBlockedOnPreview = Boolean(
    preview
    && settings
    && !settings.documentStorageAvailable
    && (preview.counts.evidenceDocumentsCreated > 0 || preview.counts.evidenceVersionsCreated > 0),
  );

  const breadcrumbs = (
    <Breadcrumbs label={t("migrations.navigation")}>
      <BreadcrumbItem href={migrationHref({ kind: "list" })}>{t("migrations.import")}</BreadcrumbItem>
      <BreadcrumbItem isCurrent>{preview ? t("migrations.preview") : t("migrations.newImport")}</BreadcrumbItem>
    </Breadcrumbs>
  );

  const stepper = (
    <Stepper
      activeStep={activeStep}
      label={t("migrations.steps")}
      orientation={isWide ? "horizontal" : "vertical"}
      onStepClick={(stepIndex) => {
        if (stepIndex === 0 && preview && !confirmMutation.isPending) {
          setPreview(null);
          setFailure(undefined);
        }
      }}
    >
      {steps.map((label, index) => (
        <Step key={label} step={index} label={label} isDisabled={index > activeStep} />
      ))}
    </Stepper>
  );

  if (!preview) {
    const notice = uploadProgress ? (
      <UploadProgressBanner
        progress={uploadProgress}
        onCancel={() => {
          if (cancelActiveUpload()) setFailure(undefined);
        }}
      />
    ) : serverError ? (
      <PageFailure
        kind="load"
        title={serverError}
        action={file ? (
          <Button
            label={t("migrations.retry")}
            variant="secondary"
            isDisabled={previewMutation.isPending}
            onClick={() => void runPreview()}
          />
        ) : undefined}
      />
    ) : undefined;

    return (
      <Page
        type="settings"
        title={t("migrations.newImport")}
        breadcrumbs={breadcrumbs}
        headingRef={headingRef}
        notice={notice}
      >
        {stepper}

        {settings && !settings.documentStorageAvailable && (
          <ContentStack as="section" aria-label={t("migrations.storage")}>
            <NotSetUp
              capability={t("migrations.storage")}
              consequence={t("migrations.noStorage")}
              access={access}
              headingLevel={2}
            />
          </ContentStack>
        )}

        <ContentStack>
          <ProseMeasure>
            <form ref={formRef} noValidate onSubmit={handleUploadSubmit}>
              <ContentStack>
                <FormLayout defaultOptionality="required">
                <RadioList
                  label={t("migrations.platform")}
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
                    label={t("migrations.ciso")}
                    description={t("migrations.backup")}
                  />
                  <RadioListItem
                    value="drata"
                    label={t("migrations.drata")}
                    description={t("migrations.snapshot")}
                  />
                </RadioList>

                <FileInput
                  label={sourcePlatformFileLabel[sourcePlatform]}
                  value={file}
                  accept={sourcePlatformFileAccept[sourcePlatform]}
                  labelTooltip={fileInputDescription(sourcePlatform, settings)}
                  isDisabled={previewMutation.isPending}
                  status={fieldErrors.file ? { type: "error", message: fieldMessage(fieldErrors.file) } : undefined}
                  onChange={(value) => {
                    clearStagedUpload();
                    setFile(Array.isArray(value) ? value[0] ?? null : value);
                    setFieldErrors((current) => ({ ...current, file: undefined }));
                    markInputsChanged();
                  }}
                />

                <RadioList
                  label={t("migrations.period")}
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
                  <RadioListItem value="none" label={t("migrations.allDates")} />
                  <RadioListItem value="period" label={t("migrations.range")} />
                  <RadioListItem value="as_of" label={t("migrations.point")} />
                </RadioList>

                {periodMode === "period" && (
                  <>
                    <DateField
                      label={t("migrations.start")}
                      labelTooltip={t("migrations.startHint")}
                      value={periodFrom}
                      isDisabled={previewMutation.isPending}
                      status={fieldErrors.periodFrom ? { type: "error", message: fieldMessage(fieldErrors.periodFrom) } : undefined}
                      onChange={(value) => {
                        setPeriodFrom(value);
                        setFieldErrors((current) => ({ ...current, periodFrom: undefined }));
                        markInputsChanged();
                      }}
                    />
                    <DateField
                      label={t("migrations.end")}
                      labelTooltip={t("migrations.endHint")}
                      value={periodUntil}
                      isDisabled={previewMutation.isPending}
                      status={fieldErrors.periodUntil ? { type: "error", message: fieldMessage(fieldErrors.periodUntil) } : undefined}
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
                    label={t("migrations.cutoff")}
                    labelTooltip={t("migrations.cutoffHint")}
                    value={asOfOn}
                    isDisabled={previewMutation.isPending}
                    status={fieldErrors.asOfOn ? { type: "error", message: fieldMessage(fieldErrors.asOfOn) } : undefined}
                    onChange={(value) => {
                      setAsOfOn(value);
                      setFieldErrors((current) => ({ ...current, asOfOn: undefined }));
                      markInputsChanged();
                    }}
                  />
                )}

                {periodMode !== "none" && (
                  <CheckboxInput
                    label={t("migrations.includeOutside")}
                    description={t("migrations.outsideHint")}
                    value={includeOutsidePeriodEvidence}
                    isDisabled={previewMutation.isPending}
                    onChange={(value) => {
                      setIncludeOutsidePeriodEvidence(value);
                      markInputsChanged();
                    }}
                  />
                )}

                <Selector
                  label={t("migrations.classification")}
                  value={defaultClassification}
                  description={classificationHelp(defaultClassification)}
                  options={classificationOptions}
                  isDisabled={previewMutation.isPending}
                  onChange={(value) => {
                    if (value === "internal" || value === "confidential" || value === "restricted") {
                      setDefaultClassification(value);
                      markInputsChanged();
                    }
                  }}
                />

                <DateField
                  label={t("migrations.nextReview")}
                  labelTooltip={t("migrations.nextHint")}
                  value={defaultNextReviewOn}
                  isDisabled={previewMutation.isPending}
                  status={fieldErrors.defaultNextReviewOn ? { type: "error", message: fieldMessage(fieldErrors.defaultNextReviewOn) } : undefined}
                  onChange={(value) => {
                    setDefaultNextReviewOn(value ?? todayUtc());
                    setFieldErrors((current) => ({ ...current, defaultNextReviewOn: undefined }));
                    markInputsChanged();
                  }}
                />
              </FormLayout>

              <Actions align="end" stretchBelow="narrow">
                <Button
                  type="button"
                  label={t("cancel")}
                  variant="ghost"
                  isDisabled={previewMutation.isPending}
                  onClick={() => {
                    clearStagedUpload();
                    onCancel();
                  }}
                />
                <Button
                  type="submit"
                  label={t("migrations.preview")}
                  variant="primary"
                  isLoading={previewMutation.isPending}
                />
              </Actions>
              </ContentStack>
            </form>
          </ProseMeasure>
        </ContentStack>
      </Page>
    );
  }

  const preservedTotal = totalPreserved(preview.counts);
  const unresolvedTotal = totalUnresolved(preview.counts);
  const previewNotice = uploadProgress ? (
    <UploadProgressBanner
      progress={uploadProgress}
      onCancel={() => {
        if (cancelActiveUpload()) setFailure(undefined);
      }}
    />
  ) : serverError ? (
    <PageFailure
      kind="load"
      title={serverError}
      action={(
        <Button
          label={t("migrations.retry")}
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
      title={t("migrations.alreadyImported")}
      description={(
        <>
          {t("migrations.reuse")}
          {preview.existingImportId && (
            <>
              {" "}
              <TextLink href={migrationHref({ kind: "report", importId: preview.existingImportId })}>
                {t("migrations.openReport")}
              </TextLink>
            </>
          )}
        </>
      )}
    />
  ) : undefined;

  const previewFacts = (
    <Facts
      placement="page"
      items={[
        {
          label: t("migrations.source"),
          value: preview.sourceWorkspaceName
            ? t("migrations.platformName", { platform: sourcePlatformLabels[preview.sourcePlatform], name: preview.sourceWorkspaceName })
            : sourcePlatformLabels[preview.sourcePlatform],
        },
        { label: t("migrations.period"), value: formatObservationPeriod(preview.observationPeriod) },
        { label: t("migrations.preserved"), value: t("migrations.recordCount", { count: preservedTotal, number: formatInlineCount(preservedTotal) }) },
        { label: t("migrations.unresolvedAndOrigin"), value: t("migrations.itemCount", { count: unresolvedTotal, number: formatInlineCount(unresolvedTotal) }) },
        { label: t("migrations.archivePrint"), value: <Identifier value={preview.archiveDigest} label={t("migrations.archiveLabel")} /> },
      ]}
    />
  );

  return (
    <Page
      type="settings"
      title={t("migrations.preview")}
      breadcrumbs={breadcrumbs}
      headingRef={headingRef}
      notice={previewNotice}
    >
      {stepper}

      {previewFacts}

      {storageBlockedOnPreview && (
        <ContentStack as="section" aria-label={t("migrations.storage")}>
          <NotSetUp
            capability={t("migrations.storage")}
            consequence={t("migrations.storageNeeded")}
            access={access}
            headingLevel={2}
          />
        </ContentStack>
      )}

      <Region
        title={t("migrations.records")}
        meta={formatInlineCount(preview.preservedRecords.length)}
        description={t("migrations.preservedHint")}
      >
        {preview.preservedRecords.length > 0 ? (
          <PreservedRecordsTable items={preview.preservedRecords} />
        ) : (
          <EmptyState
            variant="first-use"
            placement="region"
            hint={t("migrations.noValid")}
          >
            {t("migrations.noRecords")}
          </EmptyState>
        )}
      </Region>

      <Region
        title={t("migrations.missingLinks")}
        meta={formatInlineCount(preview.missingLinks.length)}
        description={t("migrations.missingHint")}
      >
        {preview.missingLinks.length > 0 ? (
          <FindingsTable items={preview.missingLinks} ariaLabel={t("migrations.missingLinks")} />
        ) : (
          <EmptyState
            variant="first-use"
            placement="region"
            hint={t("migrations.resolved")}
          >
            {t("migrations.noMissing")}
          </EmptyState>
        )}
      </Region>

      <Region
        title={t("migrations.unsupported")}
        meta={formatInlineCount(preview.unsupportedItems.length)}
        description={t("migrations.unsupportedHint", { limit: formatNumber(LONG_CONTENT_MAX) })}
      >
        {preview.unsupportedItems.length > 0 ? (
          <FindingsTable items={preview.unsupportedItems} ariaLabel={t("migrations.unsupported")} />
        ) : (
          <EmptyState
            variant="first-use"
            placement="region"
            hint={t("migrations.allSupported")}
          >
            {t("migrations.noUnsupported")}
          </EmptyState>
        )}
      </Region>

      <Region
        isDescriptionShown
        title={t("migrations.outside")}
        meta={formatInlineCount(preview.outsidePeriodEvidence.length)}
        description={
          preview.observationPeriod
            ? t("migrations.outsidePeriod", { period: formatObservationPeriod(preview.observationPeriod) })
            : t("migrations.noPeriod")
        }
      >
        {preview.outsidePeriodEvidence.length > 0 ? (
          <FindingsTable items={preview.outsidePeriodEvidence} ariaLabel={t("migrations.outside")} />
        ) : (
          <EmptyState
            variant="first-use"
            placement="region"
            hint={
              preview.observationPeriod
                ? t("migrations.within")
                : t("migrations.selectPeriod")
            }
          >
            {t("migrations.noOutside")}
          </EmptyState>
        )}
      </Region>

      <Region
        title={t("migrations.provenance")}
        meta={formatInlineCount(preview.provenanceOnlyItems.length)}
        description={t("migrations.boundary")}
      >
        {preview.provenanceOnlyItems.length > 0 ? (
          <FindingsTable items={preview.provenanceOnlyItems} ariaLabel={t("migrations.provenanceItems")} />
        ) : (
          <EmptyState
            variant="first-use"
            placement="region"
            hint={t("migrations.noVerdicts")}
          >
            {t("migrations.noOrigin")}
          </EmptyState>
        )}
      </Region>

      <Actions align="end" stretchBelow="narrow">
        <BackLink
          label={t("migrations.back")}
          variant="secondary"
          isDisabled={confirmMutation.isPending}
          onClick={() => {
            setPreview(null);
            setFailure(undefined);
          }}
        />
        <Button
          label={t("migrations.confirm")}
          variant="primary"
          isLoading={confirmMutation.isPending}
          isDisabled={storageBlockedOnPreview}
          onClick={() => void runConfirm()}
        />
      </Actions>
    </Page>
  );
}
