import { useTranslation } from "react-i18next";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Collapsible } from "@astryxdesign/core/Collapsible";
import { FileInput } from "@astryxdesign/core/FileInput";
import { Heading } from "@astryxdesign/core/Heading";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { useEffect, useRef, useState } from "react";
import { prowlerScanRecordHref } from "../routes/paths";
import { EVIDENCE_OBJECT_MAX_BYTES } from "../shared/limits";
import { fieldStatus, useActionToast, useServerError, type FieldProblem } from "../ui/feedback";
import { Facts, MachineText } from "../ui/layout";
import { FormSection } from "../ui/forms/FormSection";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { ProwlerExportInstructions } from "./ProwlerExportInstructions";
import {
  formatByteSize,
  formatVersionRange,
  prowlerRegisterErrorMessage,
  type ProwlerScanImportResponse,
  type ProwlerSettingsReply,
} from "./prowlerRegisterTransport";

type ImportField = "file";

function focusFirstInvalid(form: HTMLFormElement | null) {
  if (!form) return;
  requestAnimationFrame(() => {
    const target = form.querySelector<HTMLElement>("[aria-invalid='true'], [data-invalid='true']");
    target?.focus();
  });
}

export type ProwlerImportDrawerProps = {
  isOpen: boolean;
  isSubmitting: boolean;
  settingsReply?: ProwlerSettingsReply;
  onClose: () => void;
  onOpenSettings?: () => void;
  onUpload: (file: File) => Promise<ProwlerScanImportResponse>;
  onImported: (result: ProwlerScanImportResponse) => void;
};

/**
 * Form drawer for uploading a full Prowler AWS JSON-OCSF report (`POST /api/prowler-imports`).
 * Follows DESIGN.md 1.6 (`FormDrawer`) and displays every API refusal as its own plain message.
 */
export function ProwlerImportDrawer({
  isOpen,
  isSubmitting,
  settingsReply,
  onClose,
  onOpenSettings,
  onUpload,
  onImported,
}: ProwlerImportDrawerProps) {
  const { t } = useTranslation("security-operations");
  const toast = useActionToast();
  const [file, setFile] = useState<File | null>(null);
  const [missingFile, setMissingFile] = useState(false);
  const problem: FieldProblem<ImportField> | null = missingFile
    ? { field: "file", message: t("prowler.import.chooseFile") }
    : null;
  const [submitFailure, setSubmitFailure] = useState<{ error: unknown } | null>(null);
  const [focusInvalid, setFocusInvalid] = useState(0);
  const formRef = useRef<HTMLFormElement>(null);

  useEffect(() => {
    if (!isOpen) return;
    setFile(null);
    setMissingFile(false);
    setSubmitFailure(null);
  }, [isOpen]);

  useEffect(() => {
    if (focusInvalid) focusFirstInvalid(formRef.current);
  }, [focusInvalid]);

  const serverError = useServerError(
    submitFailure ? prowlerRegisterErrorMessage(submitFailure.error, t("prowler.import.failed")) : "",
    problem,
  );
  const settings = settingsReply?.settings;
  const accountMissing = Boolean(settings && !settings.expectedAccountId);
  const limit = formatByteSize(EVIDENCE_OBJECT_MAX_BYTES);
  const supportedVersionsText = t("prowler.import.versions", {
    range: formatVersionRange(settingsReply?.supportedVersionRange ?? "5.51.0..=5.54.0", settingsReply?.supportedReleases),
    schema: settingsReply?.supportedReleases[0]?.ocsfVersion ?? "1.5.0",
  });

  function handleFileChange(nextValue: File | File[] | null) {
    const chosen = Array.isArray(nextValue) ? nextValue[0] ?? null : nextValue;
    setFile(chosen);
    setMissingFile(false);
    setSubmitFailure(null);
    serverError.edited();
  }

  async function handleSubmit() {
    if (isSubmitting) return;
    if (!file) {
      setMissingFile(true);
      setFocusInvalid((count) => count + 1);
      return;
    }

    setMissingFile(false);
    setSubmitFailure(null);
    serverError.submitted();

    try {
      const result = await onUpload(file);
      toast.done(
        result.deduplicated ? t("prowler.import.duplicate") : t("prowler.import.done"),
        { href: prowlerScanRecordHref(result.import.id) },
      );
      onImported(result);
    } catch (failure) {
      setSubmitFailure({ error: failure });
    }
  }

  return (
    <FormDrawer
      title={t("prowler.import.title")}
      size="wide"
      isOpen={isOpen}
      onClose={onClose}
      onSubmit={() => void handleSubmit()}
      submitLabel={t("prowler.importScan")}
      isSubmitting={isSubmitting}
      isDirty={file !== null}
      disabledReason={
        accountMissing
          ? t("prowler.import.accountNeeded")
          : undefined
      }
      error={serverError.shown || undefined}
      onFormChange={serverError.edited}
      formRef={formRef}
    >
      {accountMissing && (
        <Banner
          status="warning"
          title={<Heading level={3} accessibilityLevel={2}>{t("prowler.import.noAccount")}</Heading>}
          description={t("prowler.import.setAccount")}
          endContent={onOpenSettings ? (
            <Button
              type="button"
              label={t("prowler.import.openSettings")}
              variant="secondary"
              onClick={onOpenSettings}
            />
          ) : undefined}
        />
      )}

      <FormSection title={t("prowler.import.target")} description={t("prowler.import.noCredentials")}>
      <Facts placement="peek" aria-label={t("prowler.import.target")}>
        <MetadataListItem label={t("prowler.awsAccount")}>
          {settings?.expectedAccountId
            ? <MachineText>{settings.expectedAccountId}</MachineText>
            : <Text color="secondary">{t("prowler.notSet")}</Text>}
        </MetadataListItem>
        <MetadataListItem label={t("prowler.import.supported")}>
          {supportedVersionsText}
        </MetadataListItem>
        <MetadataListItem label={t("prowler.import.sizeLimit")}>
          {limit}
        </MetadataListItem>
      </Facts>
      </FormSection>

      <FormSection title={t("prowler.register.report")}>
      <FileInput
        label={t("prowler.import.report")}
        value={file}
        accept=".json,application/json"
        placeholder={t("prowler.import.chooseReport")}
        labelTooltip={t("prowler.import.deduplication")}
        isRequired
        isDisabled={isSubmitting || accountMissing}
        status={fieldStatus(problem, "file")}
        onChange={handleFileChange}
      />

      <Collapsible
        defaultIsOpen={false}
        trigger={<Text as="span" type="label">{t("prowler.howToExport")}</Text>}
      >
        <ProwlerExportInstructions settings={settings} />
      </Collapsible>
      </FormSection>
    </FormDrawer>
  );
}
