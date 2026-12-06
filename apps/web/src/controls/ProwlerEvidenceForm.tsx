import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Code } from "@astryxdesign/core/Code";
import { FileInput } from "@astryxdesign/core/FileInput";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useLayoutEffect, useRef, type FormEvent } from "react";
import {
  PROWLER_CHECK_ID,
  PROWLER_SCANNER_VERSION,
  type ReportedCoverage,
} from "./prowlerEvidenceTransport";
import type { PreparedProwlerPayload } from "./useControlProwlerEvidence";
import { useControlSubsectionLevel } from "./outline";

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
  const level = useControlSubsectionLevel();
  const headingRef = useRef<HTMLHeadingElement>(null);

  useLayoutEffect(() => {
    headingRef.current?.focus();
  }, []);

  function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (submitting || readingFile) return;
    onSubmit();
  }

  return (
    <VStack as="section" aria-labelledby="attach-prowler-report-heading" gap={3}>
      <Heading
        level={level}
        id="attach-prowler-report-heading"
        ref={headingRef}
        tabIndex={-1}
      >
        Attach Prowler report
      </Heading>
      <form noValidate onSubmit={handleSubmit}>
        <VStack gap={4} maxWidth="42rem">
          <Text as="p" color="secondary">
            Target control revision {revision} · Configured AWS account{" "}
            <Code className="prowler-code">{configuredAccountId}</Code> · Prowler{" "}
            {PROWLER_SCANNER_VERSION} <Code className="prowler-code">{PROWLER_CHECK_ID}</Code>
          </Text>
          <FileInput
            label="Prowler JSON-OCSF report file"
            description="Choose one unmodified UTF-8 JSON-OCSF file up to 256 KiB (262,144 bytes). Exact file bytes are preserved and hashed on import; raw report text is not stored."
            value={file}
            onChange={(selected) => {
              const single = Array.isArray(selected) ? (selected[0] ?? null) : selected;
              onSelectFile(single);
            }}
            accept=".json,application/json"
            isMultiple={false}
            mode="input"
            placeholder="Choose Prowler JSON-OCSF file"
            isRequired
            isDisabled={submitting}
            isLoading={readingFile}
            status={fileError ? { type: "error", message: fileError } : undefined}
            width="100%"
          />
          {prepared && !fileError && (
            <Text as="p" type="supporting" role="status">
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
          {submitError && <Banner status="error" role="alert" title={submitError} />}
          <HStack gap={2} wrap="wrap">
            <Button
              type="submit"
              label="Attach Prowler report"
              variant="primary"
              isDisabled={submitting || readingFile || Boolean(fileError)}
              isLoading={submitting}
            />
            <Button
              type="button"
              label="Cancel"
              variant="ghost"
              isDisabled={submitting}
              onClick={onCancel}
            />
          </HStack>
        </VStack>
      </form>
    </VStack>
  );
}
