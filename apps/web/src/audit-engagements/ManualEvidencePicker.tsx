import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Spinner } from "@astryxdesign/core/Spinner";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useMemo, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import type { ManualEvidence } from "../controls/manualEvidenceTransport";
import { PeriodAnswerText, PeriodCheckFailure, reviewBlockedReason } from "./EngagementStates";
import ManualEvidenceMetadata from "./ManualEvidenceMetadata";
import type { SelectedManualEvidence } from "./types";
import { useManualEvidenceCandidates } from "./useManualEvidenceCandidates";
import { usePeriodPreview } from "./usePeriodPreview";
import type { PeriodRecord } from "./types";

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
    <VStack as="section" aria-label="Manual evidence choices" gap={3} className="engagements-subpanel">
      {preview.failed && <PeriodCheckFailure onRetry={preview.retry} />}
      {candidates.loadingControls && <Spinner label="Loading controls" />}
      {candidates.controlsError && (
        <Banner status="error" role="alert" title={candidates.controlsError}
          endContent={<Button label="Retry loading controls" variant="secondary" onClick={() => void candidates.loadControls(candidates.controls?.nextBefore)} />} />
      )}
      {!candidates.loadingControls && candidates.controls?.controls.length === 0 && (
        <Text as="p" color="secondary">No controls are available.</Text>
      )}
      {candidates.controls?.controls.map((item) => (
        <HStack key={item.id} gap={2} wrap="wrap" justify="between" className="engagements-picker-row">
          <Text weight="semibold">{item.title}</Text>
          <Button
            label={`Browse manual evidence for ${item.title}`}
            variant="secondary"
            className="engagements-touch-action"
            aria-current={control?.id === item.id ? "true" : undefined}
            isDisabled={disabled}
            onClick={() => { setInspect(undefined); void candidates.loadRecords(item); }}
          />
        </HStack>
      ))}
      {candidates.controls?.nextBefore && !candidates.controlsError && (
        <Button label="Load older controls" variant="secondary" isDisabled={disabled || candidates.loadingControls}
          onClick={() => void candidates.loadControls(candidates.controls?.nextBefore)} />
      )}
      {candidates.loadingRecords && <Spinner label="Loading manual evidence" />}
      {candidates.recordsError && control && (
        <Banner status="error" role="alert" title={candidates.recordsError}
          endContent={<Button label="Retry loading manual evidence" variant="secondary" onClick={() => void candidates.loadRecords(control, candidates.records?.nextBefore)} />} />
      )}
      {!candidates.loadingRecords && candidates.records?.evidence.length === 0 && (
        <Text as="p" color="secondary">No manual evidence has been recorded for this control.</Text>
      )}
      {candidates.records?.evidence.map((item) => (
        <HStack key={item.id} gap={2} wrap="wrap" justify="between" className="engagements-picker-row">
          <VStack gap={1}>
            <Text weight="semibold">{item.title}</Text>
            {preview.periodValid && <PeriodAnswerText answer={answerOf(item)} failed={preview.failed} />}
          </VStack>
          <Button label={`Review ${item.title}`} variant="secondary" className="engagements-touch-action"
            isDisabled={!canPin(item)} onClick={() => setInspect(item)}
            tooltip={preview.periodValid && !disabled ? reviewBlockedReason(answerOf(item), preview.failed) : undefined} />
        </HStack>
      ))}
      {candidates.records?.nextBefore && !candidates.recordsError && control && (
        <Button label="Load older manual evidence" variant="secondary" isDisabled={disabled || candidates.loadingRecords}
          onClick={() => void candidates.loadRecords(control, candidates.records?.nextBefore)} />
      )}
      {inspect && control && (
        <VStack as="section" aria-labelledby="pin-manual-evidence-heading" gap={3} className="engagements-card-surface">
          <Heading level={4} id="pin-manual-evidence-heading">Confirm manual evidence</Heading>
          <ManualEvidenceMetadata evidence={inspect} canDownload={access.role === "operator"} />
          <Button
            label="Pin manual evidence"
            className="engagements-touch-action"
            isDisabled={!canPin(inspect)}
            onClick={() => {
              if (!canPin(inspect)) return;
              onPin({ selection: { controlId: control.id, manualEvidenceId: inspect.id }, evidence: inspect });
              setInspect(undefined);
            }}
          />
        </VStack>
      )}
    </VStack>
  );
}
