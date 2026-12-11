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
import { Identifier } from "../ui/Identifier";
import { ContentStack, Facts, MachineText, TightStack } from "../ui/layout";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import {
  formatByteSize,
  formatVersionRange,
  prowlerRegisterErrorMessage,
  type ProwlerScanImportResponse,
  type ProwlerSettingsReply,
} from "./prowlerRegisterTransport";
import { formatProwlerExportCommand, PROWLER_COMPACT_COMMAND } from "./prowlerShared";

const MAX_IMPORT_SIZE_LABEL = formatByteSize(EVIDENCE_OBJECT_MAX_BYTES);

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
  const toast = useActionToast();
  const [file, setFile] = useState<File | null>(null);
  const [problem, setProblem] = useState<FieldProblem<ImportField> | null>(null);
  const [submitError, setSubmitError] = useState("");
  const [focusInvalid, setFocusInvalid] = useState(0);
  const formRef = useRef<HTMLFormElement>(null);

  useEffect(() => {
    if (!isOpen) return;
    setFile(null);
    setProblem(null);
    setSubmitError("");
  }, [isOpen]);

  useEffect(() => {
    if (focusInvalid) focusFirstInvalid(formRef.current);
  }, [focusInvalid]);

  const serverError = useServerError(submitError, problem);
  const settings = settingsReply?.settings;
  const accountMissing = Boolean(settings && !settings.expectedAccountId);
  const supportedVersionsText = settingsReply
    ? `${formatVersionRange(settingsReply.supportedVersionRange, settingsReply.supportedReleases)} (OCSF ${settingsReply.supportedReleases[0]?.ocsfVersion ?? "1.5.0"})`
    : "5.51.0 to 5.54.0 (OCSF 1.5.0)";
  const exportCommand = formatProwlerExportCommand(settings);

  function handleFileChange(nextValue: File | File[] | null) {
    const chosen = Array.isArray(nextValue) ? nextValue[0] ?? null : nextValue;
    setFile(chosen);
    setProblem(null);
    setSubmitError("");
    serverError.edited();
  }

  async function handleSubmit() {
    if (isSubmitting) return;
    if (!file) {
      setProblem({ field: "file", message: "Choose a Prowler JSON-OCSF report file to upload." });
      setFocusInvalid((count) => count + 1);
      return;
    }

    setProblem(null);
    setSubmitError("");
    serverError.submitted();

    try {
      const result = await onUpload(file);
      toast.done(
        result.deduplicated ? "Scan already imported" : "Prowler scan imported",
        { href: prowlerScanRecordHref(result.import.id) },
      );
      onImported(result);
    } catch (failure) {
      setSubmitError(prowlerRegisterErrorMessage(failure, "Could not import the Prowler scan. Try again."));
    }
  }

  return (
    <FormDrawer
      title="Import Prowler scan"
      subtitle={`Upload a Prowler AWS report up to ${MAX_IMPORT_SIZE_LABEL}. No AWS credentials are stored or called.`}
      size="wide"
      isOpen={isOpen}
      onClose={onClose}
      onSubmit={() => void handleSubmit()}
      submitLabel="Import scan"
      isSubmitting={isSubmitting}
      isDirty={file !== null}
      disabledReason={
        accountMissing
          ? "Set a 12-digit AWS account in Import settings before importing a scan."
          : undefined
      }
      error={serverError.shown || undefined}
      onFormChange={serverError.edited}
      formRef={formRef}
    >
      {accountMissing && (
        <Banner
          status="warning"
          title={<Heading level={3} accessibilityLevel={2}>Expected AWS account not set</Heading>}
          description="Set a 12-digit expected AWS account in Import settings before importing a scan."
          endContent={onOpenSettings ? (
            <Button
              type="button"
              label="Open settings"
              variant="secondary"
              onClick={onOpenSettings}
            />
          ) : undefined}
        />
      )}

      <Facts placement="peek" aria-label="Import target">
        <MetadataListItem label="AWS account">
          {settings?.expectedAccountId
            ? <MachineText>{settings.expectedAccountId}</MachineText>
            : <Text color="secondary">Not set</Text>}
        </MetadataListItem>
        <MetadataListItem label="Supported">
          {supportedVersionsText}
        </MetadataListItem>
        <MetadataListItem label="Maximum size">
          {MAX_IMPORT_SIZE_LABEL}
        </MetadataListItem>
      </Facts>

      <FileInput
        label="Prowler JSON-OCSF report"
        value={file}
        accept=".json,application/json"
        placeholder="Choose JSON-OCSF report"
        description="Re-uploading the same file creates no duplicate."
        isRequired
        isDisabled={isSubmitting || accountMissing}
        status={fieldStatus(problem, "file")}
        onChange={handleFileChange}
      />

      <Collapsible
        defaultIsOpen={false}
        trigger={<Text as="span" type="label">How to export a report from Prowler</Text>}
      >
        <ContentStack>
          <TightStack>
            <Text color="secondary">
              Run Prowler with your own read-only AWS credentials (SecurityAudit, ViewOnlyAccess, and optional prowler-additions-policy.json). Scope with checks, services, or regions to stay within {MAX_IMPORT_SIZE_LABEL}.
            </Text>
            <Identifier
              value={exportCommand}
              label="Prowler export command"
              isWhole
            />
          </TightStack>
          <TightStack>
            <Text color="secondary">
              If an export exceeds {MAX_IMPORT_SIZE_LABEL}, compact whitespace before uploading:
            </Text>
            <Identifier
              value={PROWLER_COMPACT_COMMAND}
              label="jq compact command"
              isWhole
            />
          </TightStack>
        </ContentStack>
      </Collapsible>
    </FormDrawer>
  );
}
