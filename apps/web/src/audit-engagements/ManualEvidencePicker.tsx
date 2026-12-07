import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Divider } from "@astryxdesign/core/Divider";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Spinner } from "@astryxdesign/core/Spinner";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { Fragment, useMemo, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import type { ManualEvidence } from "../controls/manualEvidenceTransport";
import { useIsNarrow } from "../my-work/useIsNarrow";
import { PeriodAnswerText, PeriodCheckFailure, reviewBlockedReason } from "./EngagementStates";
import ManualEvidenceMetadata from "./ManualEvidenceMetadata";
import type { PeriodRecord, SelectedManualEvidence } from "./types";
import { useManualEvidenceCandidates } from "./useManualEvidenceCandidates";
import { usePeriodPreview } from "./usePeriodPreview";

export default function ManualEvidencePicker({
  access,
  periodFrom,
  periodUntil,
  selected,
  atLimit,
  disabled,
  onPin,
  onAuthFailure,
}: {
  access: WorkspaceAccess;
  periodFrom: string;
  periodUntil: string;
  selected: readonly SelectedManualEvidence[];
  atLimit: boolean;
  disabled: boolean;
  onPin: (item: SelectedManualEvidence) => void;
  onAuthFailure: (failure?: ApiError) => void;
}) {
  const narrow = useIsNarrow();
  const candidates = useManualEvidenceCandidates(access, onAuthFailure);
  const [inspect, setInspect] = useState<ManualEvidence>();
  const control = candidates.selectedControl;
  const records = useMemo<PeriodRecord[]>(() => control
    ? (candidates.records?.evidence ?? []).map((item) => ({
      kind: "manual_evidence", controlId: control.id, manualEvidenceId: item.id,
    })) : [], [candidates.records, control]);
  const preview = usePeriodPreview({ periodFrom, periodUntil, records, onAuthFailure });
  const answerOf = (item: ManualEvidence) => control && preview.periodValid
    ? preview.answerFor({ kind: "manual_evidence", controlId: control.id, manualEvidenceId: item.id }) : undefined;
  const canPin = (item: ManualEvidence) =>
    !disabled && !atLimit && answerOf(item)?.status === "in_period"
    && !selected.some(({ selection }) => selection.controlId === control?.id && selection.manualEvidenceId === item.id);

  return (
    <VStack as="section" aria-label="Manual evidence choices" gap={3}>
      {preview.failed && <PeriodCheckFailure onRetry={preview.retry} />}
      {candidates.loadingControls && <Spinner label="Loading controls" />}
      {candidates.controlsError && (
        <Banner status="error" role="alert" title={candidates.controlsError}
          endContent={<Button label="Retry" variant="secondary" onClick={() => void candidates.loadControls(candidates.controls?.nextBefore)} />} />
      )}
      {!candidates.loadingControls && candidates.controls?.controls.length === 0 && (
        <Text as="p" color="secondary">No controls are available.</Text>
      )}
      {candidates.controls && candidates.controls.controls.length > 0 && (
        <VStack gap={0}>
          {candidates.controls.controls.map((item, index) => (
            <Fragment key={item.id}>
              {index > 0 && <Divider />}
              <VStack gap={2} className="engagements-picker-row">
                <HStack gap={2} wrap="wrap" justify="between" vAlign="center">
                  <Text weight="semibold">{item.title}</Text>
                  <Button
                    label={`Browse manual evidence for ${item.title}`}
                    variant="secondary"
                    className="engagements-wrap-action"
                    width={narrow ? "100%" : undefined}
                    aria-current={control?.id === item.id ? "true" : undefined}
                    isDisabled={disabled}
                    onClick={() => { setInspect(undefined); void candidates.loadRecords(item); }}
                  />
                </HStack>
              </VStack>
            </Fragment>
          ))}
        </VStack>
      )}
      {candidates.controls?.nextBefore && !candidates.controlsError && (
        <VStack hAlign={narrow ? "stretch" : "start"}>
          <Button label="Load older controls" variant="secondary" width={narrow ? "100%" : undefined}
            isDisabled={disabled || candidates.loadingControls}
            onClick={() => void candidates.loadControls(candidates.controls?.nextBefore)} />
        </VStack>
      )}
      {candidates.loadingRecords && <Spinner label="Loading manual evidence" />}
      {candidates.recordsError && control && (
        <Banner status="error" role="alert" title={candidates.recordsError}
          endContent={<Button label="Retry" variant="secondary" onClick={() => void candidates.loadRecords(control, candidates.records?.nextBefore)} />} />
      )}
      {!candidates.loadingRecords && candidates.records?.evidence.length === 0 && (
        <Text as="p" color="secondary">No manual evidence has been recorded for this control.</Text>
      )}
      {candidates.records && candidates.records.evidence.length > 0 && (
        <VStack gap={0}>
          {candidates.records.evidence.map((item, index) => (
            <Fragment key={item.id}>
              {index > 0 && <Divider />}
              <VStack gap={2} className="engagements-picker-row">
                <HStack gap={2} wrap="wrap" justify="between" vAlign="center">
                  <VStack gap={1}>
                    <Text weight="semibold">{item.title}</Text>
                    {preview.periodValid && <PeriodAnswerText answer={answerOf(item)} failed={preview.failed} />}
                  </VStack>
                  <Button label={`Review ${item.title}`} variant="secondary" className="engagements-wrap-action"
                    width={narrow ? "100%" : undefined} isDisabled={!canPin(item)} onClick={() => setInspect(item)}
                    tooltip={preview.periodValid && !disabled ? reviewBlockedReason(answerOf(item), preview.failed) : undefined} />
                </HStack>
              </VStack>
            </Fragment>
          ))}
        </VStack>
      )}
      {candidates.records?.nextBefore && !candidates.recordsError && control && (
        <VStack hAlign={narrow ? "stretch" : "start"}>
          <Button label="Load older manual evidence" variant="secondary" width={narrow ? "100%" : undefined}
            isDisabled={disabled || candidates.loadingRecords}
            onClick={() => void candidates.loadRecords(control, candidates.records?.nextBefore)} />
        </VStack>
      )}
      {inspect && control && (
        <>
          <Divider />
          <VStack as="section" aria-labelledby="pin-manual-evidence-heading" gap={3}>
            <Heading level={3} accessibilityLevel={3} id="pin-manual-evidence-heading">Confirm manual evidence</Heading>
            <ManualEvidenceMetadata evidence={inspect} canDownload={access.role === "operator"} />
            <VStack hAlign={narrow ? "stretch" : "start"}>
              <Button
                label="Pin manual evidence"
                variant="secondary"
                width={narrow ? "100%" : undefined}
                isDisabled={!canPin(inspect)}
                onClick={() => {
                  if (!canPin(inspect)) return;
                  onPin({ selection: { controlId: control.id, manualEvidenceId: inspect.id }, evidence: inspect });
                  setInspect(undefined);
                }}
              />
            </VStack>
          </VStack>
        </>
      )}
    </VStack>
  );
}
