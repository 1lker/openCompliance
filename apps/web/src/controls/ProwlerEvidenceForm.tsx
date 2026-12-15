import { FileInput } from "@astryxdesign/core/FileInput";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Text } from "@astryxdesign/core/Text";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import {
  PROWLER_CHECK_ID,
  PROWLER_SCANNER_VERSION_RANGE,
  type ReportedCoverage,
} from "./prowlerEvidenceTransport";
import type { PreparedProwlerPayload } from "./useControlProwlerEvidence";
import { MachineText } from "../ui/layout";

export default function ProwlerEvidenceForm({
  revision,
  configuredAccountId,
  file,
  prepared,
  readingFile,
  fileError,
  coverage,
  submitting,
  submitError,
  onSelectFile,
  onSelectCoverage,
  onSubmit,
  onCancel,
}: {
  revision: number;
  configuredAccountId: string;
  file: File | null;
  prepared: PreparedProwlerPayload | null;
  readingFile: boolean;
  fileError: string;
  coverage: ReportedCoverage;
  submitting: boolean;
  submitError: string;
  onSelectFile: (file: File | null) => void;
  onSelectCoverage: (coverage: ReportedCoverage) => void;
  onSubmit: () => void;
  onCancel: () => void;
}) {
  function handleSubmit() {
    if (submitting || readingFile) return;
    onSubmit();
  }

  return (
    <FormDrawer
      title="Attach Prowler report"
      subtitle={`Target control revision ${revision}`}
      size="wide"
      onClose={onCancel}
      onSubmit={handleSubmit}
      submitLabel="Attach Prowler report"
      isSubmitting={submitting}
      isSubmitDisabled={readingFile || Boolean(fileError)}
      isDirty={Boolean(file) || coverage !== "unknown"}
      error={submitError || undefined}
    >
      <Text as="p" color="secondary">
        Configured AWS account <MachineText as="span" color="secondary">{configuredAccountId}</MachineText> · Prowler{" "}
        {PROWLER_SCANNER_VERSION_RANGE} <MachineText as="span" color="secondary">{PROWLER_CHECK_ID}</MachineText>
      </Text>
      <FileInput
        label="Prowler JSON-OCSF report file"
        description="Choose one unmodified UTF-8 JSON-OCSF file up to 256 KiB (262,144 bytes). On AWS accounts with no S3 buckets, run Prowler with --scan-unused-services so Block Public Access is reported. Exact file bytes are preserved and hashed on import; raw report text is not stored."
        value={file}
        onChange={(selected) => {
          const single = Array.isArray(selected) ? (selected[0] ?? null) : selected;
          onSelectFile(single);
        }}
        accept=".json,application/json"
        isMultiple={false}
        mode="input"
        placeholder="Choose Prowler JSON-OCSF file"
        isDisabled={submitting}
        isLoading={readingFile}
        status={fileError ? { type: "error", message: fileError } : undefined}
      />
      {prepared && !fileError && (
        <Text as="p" color="secondary" role="status">
          UTF-8 file ready ({prepared.byteLength.toLocaleString("en-US")} bytes). Original file
          bytes will be submitted unchanged.
        </Text>
      )}
      <RadioList
        label="Operator-reported collection coverage"
        description="State whether collection covered the full configured scope, or leave unknown. Recorded separately from scanner verdict, control readiness, and reviewer disposition."
        value={coverage}
        onChange={(value) => {
          if (value === "complete" || value === "partial" || value === "unknown") {
            onSelectCoverage(value);
          }
        }}
        isDisabled={submitting}
      >
        <RadioListItem
          value="unknown"
          label="Unknown (omit completeness claim)"
          description="Use when collection completeness was not verified."
        />
        <RadioListItem
          value="complete"
          label="Complete"
          description="Operator reports full configured scope was collected."
        />
        <RadioListItem
          value="partial"
          label="Partial"
          description="Operator reports collection was partial or incomplete."
        />
      </RadioList>
    </FormDrawer>
  );
}
