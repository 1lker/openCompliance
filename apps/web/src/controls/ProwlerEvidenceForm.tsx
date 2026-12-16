import { useTranslation } from "react-i18next";
import { formatCount } from "../ui/format";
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
  const { t } = useTranslation("controls-frameworks");
  function handleSubmit() {
    if (submitting || readingFile) return;
    onSubmit();
  }

  return (
    <FormDrawer
      title={t("attachProwlerReport")}
      subtitle={t("targetControlRevision1", { value: revision })}
      size="wide"
      onClose={onCancel}
      onSubmit={handleSubmit}
      submitLabel={t("attachProwlerReport")}
      isSubmitting={submitting}
      isSubmitDisabled={readingFile || Boolean(fileError)}
      isDirty={Boolean(file) || coverage !== "unknown"}
      error={submitError || undefined}
    >
      <Text as="p" color="secondary">
        {t("configuredAWSAccount")} <MachineText as="span" color="secondary">{configuredAccountId}</MachineText> {t("prowlerText")}{" "}
        {PROWLER_SCANNER_VERSION_RANGE} <MachineText as="span" color="secondary">{PROWLER_CHECK_ID}</MachineText>
      </Text>
      <FileInput
        label={t("prowlerJSONOCSFReportFile")}
        description={t("chooseOneUnmodifiedUTF8JSONOCSFFile")}
        value={file}
        onChange={(selected) => {
          const single = Array.isArray(selected) ? (selected[0] ?? null) : selected;
          onSelectFile(single);
        }}
        accept=".json,application/json"
        isMultiple={false}
        mode="input"
        placeholder={t("chooseProwlerJSONOCSFFile")}
        isDisabled={submitting}
        isLoading={readingFile}
        status={fileError ? { type: "error", message: fileError } : undefined}
      />
      {prepared && !fileError && (
        <Text as="p" color="secondary" role="status">
          {t("utf8FileReady")}{formatCount(prepared.byteLength)} {t("bytesOriginalFileBytesWillBeSubmittedUnchanged")}
        </Text>
      )}
      <RadioList
        label={t("operatorReportedCollectionCoverage")}
        description={t("stateWhetherCollectionCoveredTheFullConfiguredScope")}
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
          label={t("unknownOmitCompletenessClaim")}
          description={t("useWhenCollectionCompletenessWasNotVerified")}
        />
        <RadioListItem
          value="complete"
          label={t("complete")}
          description={t("operatorReportsFullConfiguredScopeWasCollected")}
        />
        <RadioListItem
          value="partial"
          label={t("partial")}
          description={t("operatorReportsCollectionWasPartialOrIncomplete")}
        />
      </RadioList>
    </FormDrawer>
  );
}
